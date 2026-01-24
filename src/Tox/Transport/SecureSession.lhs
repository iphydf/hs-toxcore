\begin{code}
{-# LANGUAGE ConstraintKinds     #-}
{-# LANGUAGE DeriveGeneric       #-}
{-# LANGUAGE FlexibleContexts    #-}
{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StrictData          #-}

module Tox.Transport.SecureSession where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM, guard, unless, void,
                                                     when)
import           Control.Monad.State                (MonadState, execStateT,
                                                     get, gets, modify, put,
                                                     runStateT, state)
import           Control.Monad.Validate             (runValidate)
import qualified Crypto.Saltine.Class               as Sodium
import           Data.Binary                        (Binary)
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import           Data.Bits                          (setBit, shiftL, testBit,
                                                     (.|.))
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Foldable                      (forM_)
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (catMaybes, fromMaybe,
                                                     isJust, isNothing)
import qualified Data.Set                           as Set
import           Data.Text                          (pack)
import           Data.Word                          (Word16, Word32, Word64,
                                                     Word8)
import           GHC.Generics                       (Generic)

import           Tox.Core.Log                       (MonadLog, logDebug,
                                                     logInfo)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp (..))
import           Tox.Core.Timed                     (Timed (..))
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (CipherText, PlainText (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Hash               as Hash
import           Tox.Crypto.Core.Key                (CombinedKey, Nonce,
                                                     PublicKey, SecretKey)
import           Tox.Crypto.Core.Keyed              (Keyed (..))
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..),
                                                     randomNonce, randomWord64)
import qualified Tox.Crypto.Core.Noise              as Noise
import qualified Tox.Crypto.Core.Nonce              as Nonce
import           Tox.Network.Core.Networked         (Networked (..), linkBusy,
                                                     maxLinkQueue)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Transport.Reliability          as Reliability
import qualified Tox.Transport.Stream               as Stream
\end{code}

\chapter{Net crypto}

The Tox transport protocol is what Tox uses to establish and send data securely
to friends and provides encryption, ordered delivery, and perfect forward
secrecy.  It is a UDP protocol but it is also used when 2 friends connect over
TCP relays.

The reason the protocol for connections to friends over TCP relays and direct
UDP is the same is for simplicity and so the connection can switch between both
without the peers needing to disconnect and reconnect.  For example two Tox
friends might first connect over TCP and a few seconds later switch to UDP when
a direct UDP connection becomes possible.  The opening up of the UDP route or
'hole punching' is done by the DHT module and the opening up of a relayed TCP
connection is done by the \texttt{TCP\_connection} module.  The Tox transport
protocol has the job of connecting two peers (tox friends) safely once a route
or communications link between both is found.  Direct UDP is preferred over TCP
because it is direct and isn't limited by possibly congested TCP relays.  Also,
a peer can only connect to another using the Tox transport protocol if they
know the real public key and DHT public key of the peer they want to connect
to.  However, both the DHT and TCP connection modules require this information
in order to find and open the route to the peer which means we assume this
information is known by toxcore and has been passed to \texttt{net\_crypto} when
the \texttt{net\_crypto} connection was created.

Because this protocol has to work over UDP it must account for possible packet
loss, packets arriving in the wrong order and has to implement some kind of
congestion control.  This is implemented above the level at which the packets
are encrypted.  This prevents a malicious TCP relay from disrupting the
connection by modifying the packets that go through it.  The packet loss
prevention makes it work very well on TCP relays that we assume may go down at
any time as the connection will stay strong even if there is need to switch to
another TCP relay which will cause some packet loss.

Before sending the actual handshake packet the peer must obtain a cookie.  This
cookie step serves as a way for the receiving peer to confirm that the peer
initiating the connection can receive the responses in order to prevent certain
types of DoS attacks.

The peer receiving a cookie request packet must not allocate any resources to
the connection.  They will simply respond to the packet with a cookie response
packet containing the cookie that the requesting peer must then use in the
handshake to initiate the actual connection.

The cookie response must be sent back using the exact same link the cookie
request packet was sent from.  The reason for this is that if it is sent back
using another link, the other link might not work and the peer will not be
expecting responses from another link.  For example, if a request is sent from
UDP with ip port X, it must be sent back by UDP to ip port X.  If it was
received from a TCP OOB packet it must be sent back by a TCP OOB packet via the
same relay with the destination being the peer who sent the request.  If it was
received from an established TCP relay connection it must be sent back via that
same exact connection.

When a cookie request is received, the peer must not use the information in the
request packet for anything, he must not store it, he must only create a cookie
and cookie response from it, then send the created cookie response packet and
forget them.  The reason for this is to prevent possible attacks.  For example
if a peer would allocate long term memory for each cookie request packet
received then a simple packet flood would be enough to achieve an effective
denial of service attack by making the program run out of memory.

cookie request packet (145 bytes):

\begin{verbatim}
[uint8_t 24]
[Sender's DHT Public key (32 bytes)]
[Random nonce (24 bytes)]
[Encrypted message containing:
    [Sender's real public key (32 bytes)]
    [padding (32 bytes)]
    [uint64_t echo id (must be sent back untouched in cookie response)]
]
\end{verbatim}

Encrypted message is encrypted with sender's DHT private key, receiver's DHT
public key and the nonce.

\begin{code}
-- | Cookie Request Packet (0x18 / 24).
data CookieRequest = CookieRequest
  { crSenderDhtPk      :: PublicKey
  , crNonce            :: Nonce
  , crEncryptedMessage :: CipherText -- ^ Decrypts to crInnerMessage
  } deriving (Eq, Show, Generic)

instance Binary CookieRequest where
  put cr = do
    Binary.put $ crSenderDhtPk cr
    Binary.put $ crNonce cr
    Binary.put $ crEncryptedMessage cr
  get = CookieRequest <$> Binary.get <*> Binary.get <*> Binary.get

-- | Inner message of a Cookie Request.
data CookieRequestInner = CookieRequestInner
  { criSenderRealPk :: PublicKey
  , criPadding      :: BS.ByteString -- ^ 32 bytes
  , criEchoId       :: Word64
  } deriving (Eq, Show, Generic)

instance Binary CookieRequestInner where
  put cri = do
    Binary.put $ criSenderRealPk cri
    Put.putByteString $ criPadding cri
    Put.putWord64be $ criEchoId cri
  get = CookieRequestInner <$> Binary.get <*> Get.getByteString 32 <*> Get.getWord64be
\end{code}

The packet id for cookie request packets is 24.  The request contains the DHT
public key of the sender which is the key used (The DHT private key) (along
with the DHT public key of the receiver) to encrypt the encrypted part of the
cookie packet and a nonce also used to encrypt the encrypted part of the
packet.  Padding is used to maintain backwards-compatibility with previous
versions of the protocol.  The echo id in the cookie request must be sent back
untouched in the cookie response.  This echo id is how the peer sending the
request can be sure that the response received was a response to the packet
that he sent.

The reason for sending the DHT public key and real public key in the cookie
request is that both are contained in the cookie sent back in the response.

We answer every valid request. With a limit for all of them together, a
stranger could keep friends from connecting to us with a few packets per
second. An answer costs us about as much as the one to a DHT ping, which has no
limit either.

Toxcore currently sends 1 cookie request packet every second 8 times before it
kills the connection if there are no responses.

cookie response packet (161 bytes):

\begin{verbatim}
[uint8_t 25]
[Random nonce (24 bytes)]
[Encrypted message containing:
    [Cookie]
    [uint64_t echo id (that was sent in the request)]
]
\end{verbatim}

Encrypted message is encrypted with the exact same symmetric key as the cookie
request packet it responds to but with a different nonce.

\begin{code}
-- | Cookie Response Packet (0x19 / 25).
data CookieResponse = CookieResponse
  { rsNonce            :: Nonce
  , rsEncryptedMessage :: CipherText -- ^ Decrypts to rsInnerMessage
  } deriving (Eq, Show, Generic)

instance Binary CookieResponse where
  put rs = do
    Binary.put $ rsNonce rs
    Binary.put $ rsEncryptedMessage rs
  get = CookieResponse <$> Binary.get <*> Binary.get

-- | Inner message of a Cookie Response.
data CookieResponseInner = CookieResponseInner
  { rsiCookie :: Cookie
  , rsiEchoId :: Word64
  } deriving (Eq, Show, Generic)

instance Binary CookieResponseInner where
  put rsi = do
    Binary.put $ rsiCookie rsi
    Put.putWord64be $ rsiEchoId rsi
  get = CookieResponseInner <$> Binary.get <*> Get.getWord64be
\end{code}

The packet id for cookie request packets is 25.  The response contains a nonce
and an encrypted part encrypted with the nonce.  The encrypted part is
encrypted with the same key used to decrypt the encrypted part of the request
meaning the expensive shared key generation needs to be called only once in
order to handle and respond to a cookie request packet with a cookie response.

The Cookie (see below) and the echo id that was sent in the request are the
contents of the encrypted part.

The Cookie should be (112 bytes):

\begin{verbatim}
[nonce]
[encrypted data:
    [uint64_t time]
    [Sender's real public key (32 bytes)]
    [Sender's DHT public key (32 bytes)]
]
\end{verbatim}

The cookie is a 112 byte piece of data that is created and sent to the
requester as part of the cookie response packet.  A peer who wants to connect
to another must obtain a cookie packet from the peer they are trying to connect
to.  The only way to send a valid handshake packet to another peer is to first
obtain a cookie from them.

\begin{code}
-- | Cookie structure (112 bytes).
data Cookie = Cookie
  { cookieNonce            :: Nonce
  , cookieEncryptedPayload :: CipherText -- ^ Decrypts to cookieInner
  } deriving (Eq, Show, Generic)

instance Binary Cookie where
  put c = do
    Binary.put $ cookieNonce c
    Binary.put $ cookieEncryptedPayload c
  get = do
    nonce <- Binary.get
    -- Cookie payload is 88 bytes (72 bytes payload, 16 bytes MAC).
    payload <- Get.getByteString (cookieLength - 24) >>= Box.cipherText
    return $ Cookie nonce payload

-- | Inner payload of a Cookie.
data CookieInner = CookieInner
  { ciTime         :: Word64
  , ciSenderRealPk :: PublicKey
  , ciSenderDhtPk  :: PublicKey
  } deriving (Eq, Show, Generic)

instance Binary CookieInner where
  put ci = do
    Put.putWord64be $ ciTime ci
    Binary.put $ ciSenderRealPk ci
    Binary.put $ ciSenderDhtPk ci
  get = CookieInner <$> Get.getWord64be <*> Binary.get <*> Binary.get
\end{code}

The cookie contains information that will both prove to the receiver of the
handshake that the peer has received a cookie response and contains encrypted
info that tell the receiver of the handshake packet enough info to both decrypt
and validate the handshake packet and accept the connection.

When toxcore is started it generates a symmetric encryption key that it uses to
encrypt and decrypt all cookie packets (using NaCl authenticated encryption
exactly like encryption everywhere else in toxcore).  Only the instance of
toxcore that create the packets knows the encryption key meaning any cookie it
successfully decrypts and validates were created by it.

The time variable in the cookie is used to prevent cookie packets that are too
old from being used.  Toxcore has a time out of 15 seconds for cookie packets.
If a cookie packet is used more than 15 seconds after it is created toxcore
will see it as invalid.

When responding to a cookie request packet the sender's real public key is the
known key sent by the peer in the encrypted part of the cookie request packet
and the senders DHT public key is the key used to encrypt the encrypted part of
the cookie request packet.

When generating a cookie to put inside the encrypted part of the handshake: One
of the requirements to connect successfully to someone else is that we know
their DHT public key and their real long term public key meaning there is
enough information to construct the cookie.

Handshake packet:

\begin{verbatim}
[uint8_t 26]
[Cookie]
[nonce (24 bytes)]
[Encrypted message containing:
    [24 bytes base nonce]
    [session public key of the peer (32 bytes)]
    [sha512 hash of the entire Cookie sitting outside the encrypted part]
    [Other Cookie (used by the other to respond to the handshake packet)]
]
\end{verbatim}

\begin{code}
-- | Handshake Packet (0x1a / 26).
data Handshake = Handshake
  { hCookie           :: Cookie
  , hNonce            :: Nonce
  , hEncryptedMessage :: CipherText -- ^ Decrypts to hInnerMessage
  } deriving (Eq, Show, Generic)

instance Binary Handshake where
  put h = do
    Binary.put $ hCookie h
    Binary.put $ hNonce h
    Binary.put $ hEncryptedMessage h
  get = do
    cookie <- Binary.get
    nonce <- Binary.get
    payload <- Get.getRemainingLazyByteString >>= Box.cipherText . LBS.toStrict
    return $ Handshake cookie nonce payload

-- | Inner message of a Handshake.
data HandshakeInner = HandshakeInner
  { hiBaseNonce   :: Nonce
  , hiSessionPk   :: PublicKey
  , hiCookieHash  :: BS.ByteString -- ^ 64 bytes (SHA512)
  , hiOtherCookie :: Cookie
  } deriving (Eq, Show, Generic)

instance Binary HandshakeInner where
  put hi = do
    Binary.put $ hiBaseNonce hi
    Binary.put $ hiSessionPk hi
    Put.putByteString $ hiCookieHash hi
    Binary.put $ hiOtherCookie hi
  get = HandshakeInner <$> Binary.get <*> Binary.get <*> Get.getByteString 64 <*> Binary.get
\end{code}

The packet id for handshake packets is 26.  The cookie is a cookie obtained by
sending a cookie request packet to the peer and getting a cookie response
packet with a cookie in it.  It may also be obtained in the handshake packet by
a peer receiving a handshake packet (Other Cookie).

The nonce is a nonce used to encrypt the encrypted part of the handshake
packet.  The encrypted part of the handshake packet is encrypted with the long
term keys of both peers.  This is to prevent impersonation.

Inside the encrypted part of the handshake packet there is a 'base nonce' and a
session public key.  The 'base nonce' is a nonce that the other should use to
encrypt each data packet, adding + 1 to it for each data packet sent.  (first
packet is 'base nonce' + 0, next is 'base nonce' + 1, etc.  Note that for
mathematical operations the nonce is considered to be a 24 byte number in big
endian format).  The session key is the temporary connection public key that
the peer has generated for this connection and it sending to the other.  This
session key is used so that the connection has perfect forward secrecy.  It is
important to save the private key counterpart of the session public key sent in
the handshake, the public key received by the other and both the received and
sent base nonces as they are used to encrypt/decrypt the data packets.

The hash of the cookie in the encrypted part is used to make sure that an
attacker has not taken an older valid handshake packet and then replaced the
cookie packet inside with a newer one which would be bad as they could replay
it and might be able to make a mess.

The 'Other Cookie' is a valid cookie that we put in the handshake so that the
other can respond with a valid handshake without having to make a cookie
request to obtain one.

The handshake packet is sent by both sides of the connection.  If a peer
receives a handshake it will check if the cookie is valid, if the encrypted
section decrypts and validates, if the cookie hash is valid, if long term
public key belongs to a known friend.  If all these are true then the
connection is considered 'Accepted' but not 'Confirmed'.

If there is no existing connection to the peer identified by the long term
public key to set to 'Accepted', one will be created with that status.  If a
connection to such peer with a not yet 'Accepted' status to exists, this
connection is set to accepted.  If a connection with a 'Confirmed' status
exists for this peer, the handshake packet will be ignored and discarded (The
reason for discarding it is that we do not want slightly late handshake packets
to kill the connection) except if the DHT public key in the cookie contained in
the handshake packet is different from the known DHT public key of the peer.
If this happens the connection will be immediately killed because it means it
is no longer valid and a new connection will be created immediately with the
'Accepted' status.

Sometimes toxcore might receive the DHT public key of the peer first with a
handshake packet so it is important that this case is handled and that the
implementation passes the DHT public key to the other modules (DHT,
\texttt{TCP\_connection}) because this does happen.

Handshake packets must be created only once during the connection but must be
sent in intervals until we are sure the other received them.  This happens when
a valid encrypted data packet is received and decrypted.

The states of a connection:

\begin{enumerate}
  \item Not accepted: Send handshake packets.

  \item Accepted: A handshake packet has been received from the other peer but
    no encrypted packets: continue (or start) sending handshake packets because
    the peer can't know if the other has received them.

  \item Confirmed: A valid encrypted packet has been received from the other
    peer: Connection is fully established: stop sending handshake packets.
\end{enumerate}

Toxcore sends handshake packets every second 8 times and times out the
connection if the connection does not get confirmed (no encrypted packet is
received) within this time.

Perfect handshake scenario:

\begin{verbatim}
Peer 1                Peer 2
Cookie request   ->
                      <- Cookie response
Handshake packet ->
                      * accepts connection
                      <- Handshake packet
*accepts connection
Encrypted packet ->   <- Encrypted packet
*confirms connection  *confirms connection
       Connection successful.
Encrypted packets -> <- Encrypted packets

More realistic handshake scenario:
Peer 1                Peer 2
Cookie request   ->   *packet lost*
Cookie request   ->
                      <- Cookie response
                      *Peer 2 randomly starts new connection to peer 1
                      <- Cookie request
Cookie response  ->
Handshake packet ->   <- Handshake packet
*accepts connection   * accepts connection
Encrypted packet ->   <- Encrypted packet
*confirms connection  *confirms connection
       Connection successful.
Encrypted packets -> <- Encrypted packets
\end{verbatim}

The reason why the handshake is like this is because of certain design
requirements:

\begin{enumerate}
  \item The handshake must not leak the long term public keys of the peers to a
     possible attacker who would be looking at the packets but each peer must know
     for sure that they are connecting to the right peer and not an impostor.
  \item A connection must be able of being established if only one of the peers has
     the information necessary to initiate a connection (DHT public key of the
     peer and a link to the peer).
  \item If both peers initiate a connection to each other at the same time the
     connection must succeed without issues.
  \item There must be perfect forward secrecy.
  \item Must be resistant to any possible attacks.
\end{enumerate}

Due to how it is designed only one connection is possible at a time between 2
peers.

\section{Noise IK handshake}

A peer may instead use the IK pattern of the Noise protocol framework
(\url{https://noiseprotocol.org/noise.html}, revision 34), instantiated as
\texttt{Noise\_IK\_25519\_ChaChaPoly\_BLAKE2b}, with packet id 28.  The static
keys are the peers' long term keys.  Cookie requests and responses are the same
as for the handshake above.  The peer that got a cookie sends the first message
(\texttt{-> e, es, s, ss}) and the other peer answers with the second
(\texttt{<- e, ee, se}).

Initiator packet (322 bytes):

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x1c) \\
  \texttt{1}         & \texttt{uint8\_t} Noise version (1) \\
  \texttt{112}       & Cookie from the responder \\
  \texttt{32}        & Ephemeral public key \\
  \texttt{48}        & Encrypted static public key \\
  \texttt{128}       & Encrypted payload: a cookie for the responder to send back \\
\end{tabular}

Responder packet (162 bytes):

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x1c) \\
  \texttt{1}         & \texttt{uint8\_t} Noise version (1) \\
  \texttt{32}        & Ephemeral public key \\
  \texttt{128}       & Encrypted payload: the cookie from the initiator's payload \\
\end{tabular}

The prologue is the version and the cookie of the initiator packet, so the
responder can check its cookie before any X25519.  Every key that MixKey makes
encrypts only once, so the ChaChaPoly nonce is always 0.  The responder accepts
the initiator packet only if the decrypted static key is the long term key in
its cookie.  The initiator accepts the answer only if the cookie it gets back is
its own, unexpired, and made for the responder's long term key.  As for the
handshake above, the DHT public key of the peer is the one in the cookie.

After the second message both peers run Split.  The initiator sends with the
first key and the responder with the second.  Data packets are encrypted with
XChaCha20-Poly1305, these keys, no associated data, and a nonce that starts at
0 in both directions.  The 2 bytes of the nonce in each packet and the way the
receiver finds the full nonce are as above.

If both peers send an initiator packet, the one whose long term public key is
greater (compared as bytes) stays the initiator and the other answers.  A peer
that supports both handshakes answers a legacy handshake with one, so an older
peer can still connect, though only the older peer can start such a connection.
Older peers ignore packet id 28.

\begin{code}
noiseVersion :: Word8
noiseVersion = 1

-- | Noise Handshake Packet (0x1c / 28) from the initiator: @-> e, es, s, ss@.
data NoiseInitiation = NoiseInitiation
  { nInitVersion   :: Word8
  , nInitCookie    :: Cookie
  , nInitEphemeral :: PublicKey
  , nInitStatic    :: BS.ByteString -- ^ 48 bytes
  , nInitPayload   :: BS.ByteString -- ^ 128 bytes
  } deriving (Eq, Show, Generic)

instance Binary NoiseInitiation where
  put n = do
    Put.putWord8 $ nInitVersion n
    Binary.put $ nInitCookie n
    Binary.put $ nInitEphemeral n
    Put.putByteString $ nInitStatic n
    Put.putByteString $ nInitPayload n
  get = NoiseInitiation <$> Get.getWord8 <*> Binary.get <*> Binary.get
    <*> Get.getByteString (32 + 16) <*> Get.getByteString (cookieLength + 16)

-- | Noise Handshake Packet (0x1c / 28) from the responder: @<- e, ee, se@.
data NoiseResponse = NoiseResponse
  { nRespVersion   :: Word8
  , nRespEphemeral :: PublicKey
  , nRespPayload   :: BS.ByteString -- ^ 128 bytes
  } deriving (Eq, Show, Generic)

instance Binary NoiseResponse where
  put n = do
    Put.putWord8 $ nRespVersion n
    Binary.put $ nRespEphemeral n
    Put.putByteString $ nRespPayload n
  get = NoiseResponse <$> Get.getWord8 <*> Binary.get <*> Get.getByteString (cookieLength + 16)
\end{code}

Encrypted packets:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x1b) \\
  \texttt{2}         & \texttt{uint16\_t} The last 2 bytes of the nonce used to encrypt this \\
  variable           & Payload \\
\end{tabular}

\begin{code}
-- | Encrypted Packet (0x1b / 27).
data CryptoDataPacket = CryptoDataPacket
  { cdNonceShort :: Word16 -- ^ Last 2 bytes of the nonce
  , cdPayload    :: CipherText
  } deriving (Eq, Show, Generic)

instance Binary CryptoDataPacket where
  put cd = do
    Put.putWord16be $ cdNonceShort cd
    Binary.put $ cdPayload cd
  get = CryptoDataPacket <$> Get.getWord16be <*> Binary.get
\end{code}

The payload is encrypted with the session key and 'base nonce' set by the
receiver in their handshake + packet number (starting at 0, big endian math).

The packet id for encrypted packets is 27.  Encrypted packets are the packets
used to send data to the other peer in the connection.  Since these packets can
be sent over UDP the implementation must assume that they can arrive out of
order or even not arrive at all.

To get the key used to encrypt/decrypt each packet in the connection a peer
takes the session public key received in the handshake and the private key
counterpart of the key it sent it the handshake and generates a shared key from
it.  This shared key will be identical for both peers.  It is important to note
that connection keys must be wiped when the connection is killed.

To create an encrypted packet to be sent to the other peer, the data is
encrypted with the shared key for this connection and the base nonce that the
other peer sent in the handshake packet with the total number of encrypted
packets sent in the connection added to it ('base nonce' + 0 for the first
encrypted data packet sent, 'base nonce' + 1 for the second, etc.  Note that
the nonce is treated as a big endian number for mathematical operations like
additions).  The 2 byte (\texttt{uint16\_t}) number at the beginning of the
encrypted packet is the last 2 bytes of this 24 byte nonce.

To decrypt a received encrypted packet, the nonce the packet was encrypted with
is calculated using the base nonce that the peer sent to the other and the 2
byte number at the beginning of the packet.  First we assume that packets will
most likely arrive out of order and that some will be lost but that packet loss
and out of orderness will never be enough to make the 2 byte number need an
extra byte.  The packet is decrypted using the shared key for the connection
and the calculated nonce.

Toxcore uses the following method to calculate the nonce for each packet:

\begin{enumerate}
  \item \texttt{diff} = (2 byte number on the packet) - (last 2 bytes of the current saved
     base nonce) NOTE: treat the 3 variables as 16 bit unsigned ints, the result
     is expected to sometimes roll over.
  \item copy \texttt{saved\_base\_nonce} to \texttt{temp\_nonce}.
  \item \texttt{temp\_nonce = temp\_nonce + diff}.  \texttt{temp\_nonce} is the correct nonce that
     can be used to decrypt the packet.
  \item \texttt{DATA\_NUM\_THRESHOLD} = (1/3 of the maximum number that can be stored in an
     unsigned 2 bit integer)
  \item if decryption succeeds and \texttt{diff > (DATA\_NUM\_THRESHOLD * 2)} then:
    \begin{itemize}
      \item \texttt{saved\_base\_nonce = saved\_base\_nonce + DATA\_NUM\_THRESHOLD}
    \end{itemize}
\end{enumerate}

First it takes the difference between the 2 byte number on the packet and the
last.  Because the 3 values are unsigned 16 bit ints and rollover is part of
the math something like diff = (10 - 65536) means diff is equal to 11.

Then it copies the saved base nonce to a temp nonce buffer.

Then it adds diff to the nonce (the nonce is in big endian format).

After if decryption was successful it checks if diff was bigger than 2/3 of the
value that can be contained in a 16 bit unsigned int and increases the saved
base nonce by 1/3 of the maximum value if it succeeded.

This is only one of many ways that the nonce for each encrypted packet can be
calculated.

Encrypted packets that cannot be decrypted are simply dropped.

The reason for exchanging base nonces is because since the key for encrypting
packets is the same for received and sent packets there must be a cryptographic
way to make it impossible for someone to do an attack where they would replay
packets back to the sender and the sender would think that those packets came
from the other peer.

\section{More than one way}

There can be several ways to a peer: the direct one, and one through each TCP
relay that connects us.  We send data on one of them, and accept it from all of
them.

Nobody tells us when our way stops working.  This happens when one of us leaves
the Wi-Fi, for example.  Then we have to find another way ourselves:

\begin{itemize}
  \item When the peer is silent for too long, we send the oldest and the newest
    packet on the way again.  We do that on all ways, because we don't know which
    one still works.
  \item When we get a lossless packet on another way than ours, we send a request
    packet back there.  Maybe the peer can't hear us on our way.  One request packet
    every 50 milliseconds is enough.
  \item When the peer answers on another way, we wait for two average round trips
    and 0.1 seconds.  If our own way is still silent then, we take the other one.  All
    packets on the way are lost, so we send them again.
  \item When we get any packet directly, we take the direct way at once.
\end{itemize}

The peer may always use another relay than we do, because toxcore takes the first one in
its list.  So while we use a relay, packets on other relays say nothing about ours.
When the peer is silent for too long, we also send it a cookie request through each relay.
It answers these at once.  If we get an answer through our relay, that one works, and
the peer only needs longer than we thought.  Otherwise, we take the relay with the first
answer after the same time as above, or at once if ours is closer.

We wait before we take another way, because after an outage, all of them work
again.  Then the direct answer often comes a bit later than the first one.

The connections to our relays can be dead as well, and we don't get an error.  This
happens when the router at home gets a new address, for example.  So when the peer
is silent, we also check the relays:

\begin{itemize}
  \item We ping each relay that has been silent for as long as the peer.  We wait for
    the answer just as long, but at least a second.  Without one, we connect again.
  \item If fewer than two relays connect us, we try those again that failed earlier,
    but at most every 10 seconds.  If none of our relays works at all, the problem is
    our own network.  Then we try again after 2 seconds, or after twice the time for
    an answer if that's longer.
  \item When a relay connects us to the peer again, we send the two packets there at
    once.  A relay can say this as often as it likes, so we do it at most once a
    second for each of them.
\end{itemize}

One relay can be much closer than another.  A packet that gets lost on a long way holds
up all others, so calls get worse there.  When we use a relay, we send the peer a cookie
request through each relay that connects us, and again every 2 minutes.  The peer
answers it at once, and no relay can forge the answer.  So we know how long the whole way
takes, and that the relay delivers our packets.  We take another one if this saves at
least a quarter of the time and 20 milliseconds.  When a relay goes silent, we forget
its time.  While other packets wait for our relay, we don't ask, because our question
would have to wait behind them.

Nobody has to answer sound and video.  So if we send them and don't hear anything
on our way for half a second, we send a ping.  While we use a relay, we also send
each ping directly, to find out when that works again.

toxcore only leaves the direct way when it hasn't heard anything there for 8
seconds.  Until then, it disconnects from all relays that it only needs for us.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Constants.
 -
 ------------------------------------------------------------------------------}

-- | Handshake packet payload lengths excluding the packet kind byte.
cookieRequestLength, cookieResponseLength, handshakeLength :: Int
cookieRequestLength  = 32 + 24 + 32 + 32 + 8 + 16
cookieResponseLength = 24 + cookieLength + 8 + 16
handshakeLength      = cookieLength + 24 + 24 + 32 + 64 + cookieLength + 16

noiseInitiationLength, noiseResponseLength :: Int
noiseInitiationLength = 1 + cookieLength + 32 + 32 + 16 + cookieLength + 16
noiseResponseLength   = 1 + 32 + cookieLength + 16

cookieLength :: Int
cookieLength = 24 + 8 + 32 + 32 + 16

-- | Cookie validity duration in seconds.
cookieTimeout :: Word64
cookieTimeout = 15

packetIdKill :: Word8
packetIdKill = 2

isLossless, isLossy :: Word8 -> Bool
isLossless ident = ident >= 16 && ident <= 191
isLossy ident = ident >= 192 && ident <= 254

-- | The interval for resending the cookie request or handshake, and for sending
-- request packets.
sendPacketInterval :: TimeDiff
sendPacketInterval = Time.seconds 1

-- | Cookie request or handshake tries before we give up.
maxSendTries :: Int
maxSendTries = 8

-- | toxcore moves us off UDP when it hears nothing from us there for 8 seconds,
-- counted in whole seconds. Two can be lost in a row with a second to spare.
keepaliveInterval :: TimeDiff
keepaliveInterval = Time.seconds 2

-- | A link can appear more often than this. We only ask a silent peer there once
-- in this time.
appearedInterval :: TimeDiff
appearedInterval = Time.seconds 1

-- | The interval for questions to the peer on each relay.
askInterval :: TimeDiff
askInterval = Time.seconds 120

-- | Threshold for base nonce rotation (1/3 of 65536).
dataNumThreshold :: Word16
dataNumThreshold = 21845

-- | The interval at which we measure the receive rate, and the rate below which
-- request packets are sent at 'sendPacketInterval'.
packetCounterInterval :: TimeDiff
packetCounterInterval = Time.milliseconds 50

minPacketRate :: Double
minPacketRate = 4

-- | toxcore REQUEST_PACKETS_COMPARE_CONSTANT constant.
requestCompareConstant :: Double
requestCompareConstant = 12.5


{-------------------------------------------------------------------------------
 -
 - :: State Definitions.
 -
 ------------------------------------------------------------------------------}

data SessionStatus
  = CookieRequesting Word64 -- ^ Echo ID of our cookie request.
  | HandshakeSent
  | NotConfirmed            -- ^ Handshakes exchanged, no data packet yet.
  | Established
  deriving (Eq, Show)

-- | Allowed handshake protocols for sessions.
data HandshakeMode
  = NoiseAndLegacy -- ^ Noise, and legacy with peers that only have that.
  | NoiseOnly
  | LegacyOnly
  deriving (Eq, Show, Read, Enum, Bounded)

-- | The encryption of data packets.
data TransportCipher
  = LegacyCipher CombinedKey
  | NoiseCipher Noise.CipherKey Noise.CipherKey -- ^ Our sending key, then the peer's.
  deriving (Eq, Show)

-- | Session keys from peer handshake.
data SessionKeys = SessionKeys
  { skCipher    :: TransportCipher
  , skRecvNonce :: Nonce -- ^ Peer's base nonce, advanced as packets arrive.
  , skHighNonce :: Maybe Nonce
  , skSeenMask  :: Word64
  } deriving (Eq, Show)

newSessionKeys :: TransportCipher -> Nonce -> SessionKeys
newSessionKeys cipher base = SessionKeys cipher base Nothing 0

-- | Record a decrypted nonce in a 64-packet sliding window modulo
-- 'Nonce.nonceLimit'. Return whether the nonce has not been seen yet.
recordNonce :: Nonce -> SessionKeys -> (Bool, SessionKeys)
recordNonce nonce keys = case skHighNonce keys of
  Nothing -> (True, keys { skHighNonce = Just nonce, skSeenMask = 1 })
  Just high
    | delta == 0 -> (False, keys)
    | delta < halfLimit ->
        let mask = if delta >= 64 then 1 else (skSeenMask keys `shiftL` fromInteger delta) .|. 1
        in (True, keys { skHighNonce = Just nonce, skSeenMask = mask })
    | back < 64 ->
        let bit = fromInteger back
        in if testBit (skSeenMask keys) bit
           then (False, keys)
           else (True, keys { skSeenMask = setBit (skSeenMask keys) bit })
    | otherwise -> (False, keys)
    where
      delta = (Nonce.nonceToInteger nonce - Nonce.nonceToInteger high) `mod` Nonce.nonceLimit
      back = Nonce.nonceLimit - delta
      halfLimit = Nonce.nonceLimit `div` 2

-- | Local initiator state for an in-progress Noise handshake.
data NoiseInitiator = NoiseInitiator
  { niEphemeral :: KeyPair
  , niSymmetric :: Noise.Symmetric
  , niCookie    :: Cookie
  } deriving (Eq, Show)

data SessionEvent
  = SessionEstablished
  | SessionKilled -- ^ The peer said so.
  | SessionGaveUp -- ^ The peer never finished the handshake.
  | SessionLossyData ByteString
  | SessionDhtPkChanged PublicKey
  | SessionMoved -- ^ Between UDP and a relay.
  | SessionSilent TimeDiff -- ^ Something has been on the way for longer than this.
  | SessionRoom -- ^ The peer acknowledged packets, or our send budget grew.
  deriving (Eq, Show)

-- | A cookie request on a relay. It shows how far away the peer is there.
data Question = Question
  { quAsked :: Timestamp
  , quEcho  :: Word64
  , quTook  :: Maybe TimeDiff -- ^ The time until the answer.
  } deriving (Eq, Show)

data SecureSessionState = SecureSessionState
  { ssOurRealKeyPair    :: KeyPair
  , ssPeerRealPk        :: PublicKey
  , ssOurDhtKeyPair     :: KeyPair
  , ssPeerDhtPk         :: PublicKey
  , ssPeerNodeInfo      :: NodeInfo
  , ssOtherLinks        :: [NodeInfo]
    -- ^ The other ways to the peer. We also send handshakes to the first one, and
    -- ask on all of them when the peer is silent.
  , ssUnheard           :: Maybe Timestamp
    -- ^ Since when we wait to hear from the peer on this link.
  , ssAnswered          :: Maybe (Timestamp, NodeInfo)
    -- ^ When and where it answered on another link since then.
  , ssReportOn          :: Maybe NodeInfo -- ^ Another link where the peer sent something.
  , ssReportedOn        :: Maybe Timestamp -- ^ The time of our last request on another link.
  , ssAppeared          :: [(NodeInfo, Timestamp)]
    -- ^ The time when we asked on a link that appeared.
  , ssAsked             :: Map NodeInfo Question
    -- ^ The last question on each relay. We look for the closest one.
  , ssChecks            :: Map Word64 NodeInfo
    -- ^ Cookie requests on all relays since the peer is silent. The keys are the echo IDs.
  , ssStatus            :: SessionStatus
  , ssMode              :: HandshakeMode
  , ssNoise             :: Bool -- ^ False with 'LegacyOnly' or after falling back to the legacy handshake.
  , ssNoiseInitiator    :: Maybe NoiseInitiator
  , ssOurSessionKeyPair :: KeyPair
  , ssKeys              :: Maybe SessionKeys
  , ssSentNonce         :: Nonce -- ^ Nonce for our next data packet.
  , ssTempPacket        :: Maybe (Packet RawPayload) -- ^ Cookie request or handshake.
  , ssTempSent          :: Int
  , ssTempLastSent      :: Maybe Timestamp
  , ssLastRequestSent   :: Maybe Timestamp
  , ssPacketCounter     :: Int             -- ^ Lossless packets since 'ssCounterSince'.
  , ssCounterSince      :: Maybe Timestamp -- ^ 'Nothing' while it rests.
  , ssRecvRate          :: Double          -- ^ Lossless packets per second.
  , ssReliability       :: Reliability.ReliabilityState
  , ssCongestion        :: Stream.Congestion
  , ssInCall            :: Bool            -- ^ We send sound or video, maybe to somebody else.
  , ssOtherFiles        :: Bool            -- ^ We send files to somebody else.
  , ssRoom              :: Word32          -- ^ How far ahead we keep packets from the peer.
  , ssLastTcpSent       :: Maybe Timestamp
  , ssLastUdpSent       :: Maybe Timestamp
  , ssLastRecv          :: Maybe Timestamp -- ^ The time a data packet from the peer last decrypted, on any link.
  , ssAckSent           :: Word32          -- ^ The receive buffer start we last told the peer.
  } deriving (Eq, Show)

type SessionMonad m =
  (MonadState SecureSessionState m, Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m)

data OpenedHandshake = OpenedHandshake
  { ohPeerRealPk  :: PublicKey
  , ohPeerDhtPk   :: PublicKey
  , ohBaseNonce   :: Nonce
  , ohSessionPk   :: PublicKey
  , ohOtherCookie :: Cookie
  } deriving (Eq, Show)

-- | A valid Noise initiator packet, before we answer it.
data OpenedNoise = OpenedNoise
  { onPeerRealPk    :: PublicKey
  , onPeerDhtPk     :: PublicKey
  , onPeerEphemeral :: PublicKey
  , onOtherCookie   :: Cookie
  , onSymmetric     :: Noise.Symmetric
  } deriving (Eq, Show)


{-------------------------------------------------------------------------------
 -
 - :: Cookie Logic.
 -
 ------------------------------------------------------------------------------}

-- | Convert timestamp to seconds. Any monotonic clock works for local cookies.
cookieTime :: Timestamp -> Word64
cookieTime (Timestamp t) = fromIntegral $ t `div` 1000000000

createCookie :: MonadRandomBytes m => CombinedKey -> Word64 -> PublicKey -> PublicKey -> m Cookie
createCookie cookieKey time peerRealPk peerDhtPk = do
  nonce <- randomNonce
  let inner = CookieInner time peerRealPk peerDhtPk
      plain = Box.encode inner
      encrypted = Box.encrypt cookieKey nonce plain
  return $ Cookie nonce encrypted

decryptCookie :: CombinedKey -> Cookie -> Maybe CookieInner
decryptCookie cookieKey (Cookie nonce encrypted) =
  Box.decrypt cookieKey nonce encrypted >>= Box.decode

-- | Nothing if it expired.
openCookie :: CombinedKey -> Timestamp -> Cookie -> Maybe CookieInner
openCookie cookieKey now cookie = do
  ci <- decryptCookie cookieKey cookie
  let t = cookieTime now
  guard $ t >= ciTime ci && t - ciTime ci <= cookieTimeout
  return ci

cookieHash :: Cookie -> ByteString
cookieHash = Hash.hash . LBS.toStrict . Binary.encode


{-------------------------------------------------------------------------------
 -
 - :: Packet Helpers.
 -
 ------------------------------------------------------------------------------}

rawPacket :: Binary a => PacketKind.PacketKind -> a -> Packet RawPayload
rawPacket kind = Packet kind . RawPayload . LBS.toStrict . Binary.encode

decodeExact :: Binary a => Int -> ByteString -> Maybe a
decodeExact len payload = do
  guard $ BS.length payload == len
  Box.decode $ PlainText payload

nonceShort :: Nonce -> Word16
nonceShort n = fromIntegral $ Nonce.nonceToInteger n `mod` 65536

addNonce :: Integral a => Nonce -> a -> Nonce
addNonce n k = Nonce.integerToNonce $ Nonce.nonceToInteger n + toInteger k

-- | Compute the packet decryption nonce and the updated peer base nonce after
-- successful decryption.
packetNonce :: Nonce -> Word16 -> (Nonce, Nonce)
packetNonce base short =
  ( addNonce base diff
  , if diff > dataNumThreshold * 2 then addNonce base dataNumThreshold else base
  )
  where
    diff = short - nonceShort base

getDhtSharedKey :: Keyed m => SecureSessionState -> m (Maybe CombinedKey)
getDhtSharedKey ss = getCombinedKey (KeyPair.secretKey $ ssOurDhtKeyPair ss) (ssPeerDhtPk ss)

getRealSharedKey :: Keyed m => SecureSessionState -> m (Maybe CombinedKey)
getRealSharedKey ss = getCombinedKey (KeyPair.secretKey $ ssOurRealKeyPair ss) (ssPeerRealPk ss)


{-------------------------------------------------------------------------------
 -
 - :: Session Creation.
 -
 ------------------------------------------------------------------------------}

newSessionState :: (Timed m, MonadRandomBytes m)
                => HandshakeMode -> KeyPair -> PublicKey -> KeyPair -> PublicKey -> NodeInfo -> SessionStatus -> m SecureSessionState
newSessionState mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode status = do
  ourSessionKp <- newKeyPair
  sentNonce <- randomNonce
  now <- askTime
  return SecureSessionState
    { ssOurRealKeyPair    = ourRealKp
    , ssPeerRealPk        = peerRealPk
    , ssOurDhtKeyPair     = ourDhtKp
    , ssPeerDhtPk         = peerDhtPk
    , ssPeerNodeInfo      = peerNode
    , ssOtherLinks        = []
    , ssUnheard           = Nothing
    , ssAnswered          = Nothing
    , ssReportOn          = Nothing
    , ssReportedOn        = Nothing
    , ssAppeared          = []
    , ssAsked             = Map.empty
    , ssChecks            = Map.empty
    , ssStatus            = status
    , ssMode              = mode
    , ssNoise             = mode /= LegacyOnly
    , ssNoiseInitiator    = Nothing
    , ssOurSessionKeyPair = ourSessionKp
    , ssKeys              = Nothing
    , ssSentNonce         = sentNonce
    , ssTempPacket        = Nothing
    , ssTempSent          = 0
    , ssTempLastSent      = Nothing
    , ssLastRequestSent   = Nothing
    , ssPacketCounter     = 0
    , ssCounterSince      = Nothing
    , ssRecvRate          = 0
    , ssReliability       = Reliability.initState
    , ssCongestion        = Stream.initState now
    , ssInCall            = False
    , ssOtherFiles        = False
    , ssRoom              = Reliability.bufferSize
    , ssLastTcpSent       = Nothing
    , ssLastUdpSent       = Nothing
    , ssLastRecv          = Nothing
    , ssAckSent           = 0
    }

-- | 'maintainSession' sends the cookie request.
initSession :: (Timed m, MonadRandomBytes m, Keyed m)
            => HandshakeMode -> KeyPair -> PublicKey -> KeyPair -> PublicKey -> NodeInfo -> m (Maybe SecureSessionState)
initSession mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode = do
  echoId <- randomWord64
  ss <- newSessionState mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode (CookieRequesting echoId)
  fmap (\pkt -> ss { ssTempPacket = Just pkt }) <$> createCookieRequest echoId ss

createCookieRequest :: (MonadRandomBytes m, Keyed m) => Word64 -> SecureSessionState -> m (Maybe (Packet RawPayload))
createCookieRequest echoId ss = do
  nonce <- randomNonce
  mDhtSharedKey <- getDhtSharedKey ss
  let cri = CookieRequestInner (KeyPair.publicKey $ ssOurRealKeyPair ss) (BS.replicate 32 0) echoId
      cr dhtSharedKey = CookieRequest (KeyPair.publicKey $ ssOurDhtKeyPair ss) nonce (Box.encrypt dhtSharedKey nonce (Box.encode cri))
  return $ rawPacket PacketKind.CookieRequest . cr <$> mDhtSharedKey

validHandshakeFor :: CombinedKey -> SecureSessionState -> OpenedHandshake -> Bool
validHandshakeFor cookieKey ss oh =
  ohSessionPk oh /= KeyPair.publicKey (ssOurSessionKeyPair ss)
    && ohBaseNonce oh /= ssSentNonce ss
    && isNothing (decryptCookie cookieKey (ohOtherCookie oh))

sessionCookieAllowed :: SecureSessionState -> CookieInner -> Bool
sessionCookieAllowed ss ci =
  ciSenderRealPk ci == ssPeerRealPk ss
    && ciSenderRealPk ci /= KeyPair.publicKey (ssOurRealKeyPair ss)
    && ciSenderDhtPk ci /= KeyPair.publicKey (ssOurDhtKeyPair ss)

-- | Accept a validated incoming peer handshake and reply with a local
-- handshake.
-- | The key for our data. We don't cache this one, because nobody should be able to find
-- it after the session.
sessionKey :: Applicative m => SecureSessionState -> OpenedHandshake -> m (Maybe CombinedKey)
sessionKey ss = pure . CombinedKey.precompute (KeyPair.secretKey $ ssOurSessionKeyPair ss) . ohSessionPk

acceptSession :: (Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m)
              => HandshakeMode -> CombinedKey -> KeyPair -> KeyPair -> NodeInfo -> OpenedHandshake -> m (Maybe SecureSessionState)
acceptSession mode cookieKey ourRealKp ourDhtKp from oh = do
  ss <- newSessionState mode ourRealKp (ohPeerRealPk oh) ourDhtKp (ohPeerDhtPk oh) from NotConfirmed
  if not (validHandshakeFor cookieKey ss oh)
    then return Nothing
    else do
      mSharedKey <- sessionKey ss oh
      case mSharedKey of
        Nothing -> return Nothing
        Just sharedKey -> do
          let ss0 = ss { ssNoise = False, ssKeys = Just $ newSessionKeys (LegacyCipher sharedKey) (ohBaseNonce oh) }
          (mPkt, ss1) <- runStateT (createHandshake cookieKey (ohOtherCookie oh)) ss0
          case mPkt of
            Nothing  -> return Nothing
            Just pkt -> Just <$> execStateT (setTempPacket pkt) ss1

-- | Answer an incoming Noise initiator packet.
acceptNoiseSession :: (Timed m, MonadRandomBytes m, Networked m)
                   => HandshakeMode -> KeyPair -> KeyPair -> NodeInfo -> OpenedNoise -> m (Maybe SecureSessionState)
acceptNoiseSession mode ourRealKp ourDhtKp from on = do
  ss <- newSessionState mode ourRealKp (onPeerRealPk on) ourDhtKp (onPeerDhtPk on) from NotConfirmed
  (answered, ss') <- runStateT (respondNoise on) ss
  return $ if answered then Just ss' else Nothing

-- | A valid handshake carries an unexpired cookie that we made, signs the hash
-- of that cookie, and is encrypted with the real key named in the cookie.
openHandshake :: (Timed m, Keyed m)
              => CombinedKey -> SecretKey -> ByteString -> m (Maybe OpenedHandshake)
openHandshake = openHandshakeFor (const True)

-- | Like 'openHandshake', checking the cookie predicate before any X25519.
openHandshakeFor :: (Timed m, Keyed m)
                 => (CookieInner -> Bool) -> CombinedKey -> SecretKey -> ByteString -> m (Maybe OpenedHandshake)
openHandshakeFor allow cookieKey ourRealSk payload = do
  now <- askTime
  case decodeExact handshakeLength payload of
    Nothing -> return Nothing
    Just h -> case openCookie cookieKey now (hCookie h) of
      Just ci | allow ci -> do
        mRealSharedKey <- getCombinedKey ourRealSk (ciSenderRealPk ci)
        return $ do
          realSharedKey <- mRealSharedKey
          hi <- Box.decrypt realSharedKey (hNonce h) (hEncryptedMessage h) >>= Box.decode
          guard $ hiCookieHash hi == cookieHash (hCookie h)
          return OpenedHandshake
            { ohPeerRealPk  = ciSenderRealPk ci
            , ohPeerDhtPk   = ciSenderDhtPk ci
            , ohBaseNonce   = hiBaseNonce hi
            , ohSessionPk   = hiSessionPk hi
            , ohOtherCookie = hiOtherCookie hi
            }
      _ -> return Nothing

createHandshake :: (MonadState SecureSessionState m, Timed m, MonadRandomBytes m, Keyed m)
                => CombinedKey -> Cookie -> m (Maybe (Packet RawPayload))
createHandshake cookieKey cookie
  | isJust (decryptCookie cookieKey cookie) = return Nothing
  | otherwise = do
      ss <- get
      now <- askTime
      otherCookie <- createCookie cookieKey (cookieTime now) (ssPeerRealPk ss) (ssPeerDhtPk ss)
      nonce <- randomNonce
      mRealSharedKey <- getRealSharedKey ss
      let hi = HandshakeInner (ssSentNonce ss) (KeyPair.publicKey $ ssOurSessionKeyPair ss) (cookieHash cookie) otherCookie
      return $ (\realSharedKey -> rawPacket PacketKind.CryptoHandshake $
        Handshake cookie nonce (Box.encrypt realSharedKey nonce (Box.encode hi))) <$> mRealSharedKey

encodeBytes :: Binary a => a -> ByteString
encodeBytes = LBS.toStrict . Binary.encode

zeroNonce :: Nonce
zeroNonce = Nonce.integerToNonce 0

-- | @-> e, es, s, ss@ with the cookie of the peer, carrying a cookie we made.
createNoiseInitiation :: (MonadState SecureSessionState m, Timed m, MonadRandomBytes m)
                      => CombinedKey -> Cookie -> m (Maybe (NoiseInitiator, Packet RawPayload))
createNoiseInitiation cookieKey cookie
  | isJust (decryptCookie cookieKey cookie) = return Nothing
  | otherwise = do
      ss <- get
      now <- askTime
      ourCookie <- createCookie cookieKey (cookieTime now) (ssPeerRealPk ss) (ssPeerDhtPk ss)
      eph <- newKeyPair
      let ourKp = ssOurRealKeyPair ss
          peerPk = ssPeerRealPk ss
          ephPk = KeyPair.publicKey eph
          s0 = Noise.mixHash (encodeBytes ephPk) $
            Noise.initialize (BS.cons noiseVersion (encodeBytes cookie)) peerPk
      return $ do
        (s1, k1) <- Noise.mixKey (KeyPair.secretKey eph) peerPk s0
        let (static, s2) = Noise.encryptAndHash k1 (encodeBytes $ KeyPair.publicKey ourKp) s1
        (s3, k2) <- Noise.mixKey (KeyPair.secretKey ourKp) peerPk s2
        let (payload, s4) = Noise.encryptAndHash k2 (encodeBytes ourCookie) s3
        return ( NoiseInitiator eph s4 ourCookie
               , rawPacket PacketKind.NoiseHandshake $ NoiseInitiation noiseVersion cookie ephPk static payload )

-- | A valid initiation carries an unexpired cookie that we made for the static
-- key it carries. We check the cookie first, as it costs no X25519.
openNoiseInitiation :: CombinedKey -> KeyPair -> Timestamp -> ByteString -> Maybe OpenedNoise
openNoiseInitiation = openNoiseInitiationFor (const True)

-- | Like 'openNoiseInitiation', checking the cookie predicate before any X25519.
openNoiseInitiationFor :: (CookieInner -> Bool) -> CombinedKey -> KeyPair -> Timestamp -> ByteString -> Maybe OpenedNoise
openNoiseInitiationFor allow cookieKey ourKp now payload = do
  n <- decodeExact noiseInitiationLength payload
  guard $ nInitVersion n == noiseVersion
  ci <- openCookie cookieKey now (nInitCookie n)
  guard $ ciSenderRealPk ci /= KeyPair.publicKey ourKp && allow ci
  let ourSk = KeyPair.secretKey ourKp
      eph = nInitEphemeral n
      s0 = Noise.mixHash (encodeBytes eph) $
        Noise.initialize (BS.take (1 + cookieLength) payload) (KeyPair.publicKey ourKp)
  (s1, k1) <- Noise.mixKey ourSk eph s0
  (static, s2) <- Noise.decryptAndHash k1 (nInitStatic n) s1
  peerPk <- Sodium.decode static
  guard $ peerPk == ciSenderRealPk ci
  (s3, k2) <- Noise.mixKey ourSk peerPk s2
  (cookieBytes, s4) <- Noise.decryptAndHash k2 (nInitPayload n) s3
  otherCookie <- decodeExact cookieLength cookieBytes
  return $ OpenedNoise peerPk (ciSenderDhtPk ci) eph otherCookie s4

-- | @<- e, ee, se@, sending back the initiator's cookie. We have the
-- session keys once it's sent.
respondNoise :: (MonadState SecureSessionState m, Timed m, MonadRandomBytes m, Networked m)
             => OpenedNoise -> m Bool
respondNoise on = do
  eph <- newKeyPair
  let ephPk = KeyPair.publicKey eph
      s5 = Noise.mixHash (encodeBytes ephPk) (onSymmetric on)
      answered = do
        (s6, _) <- Noise.mixKey (KeyPair.secretKey eph) (onPeerEphemeral on) s5
        (s7, k) <- Noise.mixKey (KeyPair.secretKey eph) (onPeerRealPk on) s6
        return $ Noise.encryptAndHash k (encodeBytes $ onOtherCookie on) s7
  case answered of
    Nothing -> return False
    Just (payload, s8) -> do
      let (initiatorKey, responderKey) = Noise.split s8
      modify $ \s -> s
        { ssKeys = Just $ newSessionKeys (NoiseCipher responderKey initiatorKey) zeroNonce
        , ssSentNonce = zeroNonce
        , ssNoiseInitiator = Nothing
        , ssStatus = NotConfirmed
        }
      setTempPacket . rawPacket PacketKind.NoiseHandshake $ NoiseResponse noiseVersion ephPk payload
      return True

-- | Decrypt the Noise responder payload using the peer DHT key from cookie.
openNoiseResponse :: CombinedKey -> Timestamp -> SecureSessionState -> NoiseInitiator -> ByteString
                  -> Maybe (PublicKey, SessionKeys)
openNoiseResponse cookieKey now ss ni payload = do
  n <- decodeExact noiseResponseLength payload
  guard $ nRespVersion n == noiseVersion
  let eph = nRespEphemeral n
      s5 = Noise.mixHash (encodeBytes eph) (niSymmetric ni)
  (s6, _) <- Noise.mixKey (KeyPair.secretKey $ niEphemeral ni) eph s5
  (s7, k) <- Noise.mixKey (KeyPair.secretKey $ ssOurRealKeyPair ss) eph s6
  (cookieBytes, s8) <- Noise.decryptAndHash k (nRespPayload n) s7
  cookie <- decodeExact cookieLength cookieBytes
  guard $ cookie == niCookie ni
  ci <- openCookie cookieKey now cookie
  guard $ ciSenderRealPk ci == ssPeerRealPk ss
  let (initiatorKey, responderKey) = Noise.split s8
  return (ciSenderDhtPk ci, newSessionKeys (NoiseCipher initiatorKey responderKey) zeroNonce)

encryptData :: TransportCipher -> Nonce -> PlainText -> CipherText
encryptData (LegacyCipher key) nonce plain = Box.encrypt key nonce plain
encryptData (NoiseCipher key _) nonce (PlainText bytes) =
  -- This cannot fail because AEAD always appends a tag.
  either (error . show) id . runValidate . Box.cipherText $ Noise.encryptTransport key nonce bytes

decryptData :: TransportCipher -> Nonce -> CipherText -> Maybe PlainText
decryptData (LegacyCipher key) nonce cipher = Box.decrypt key nonce cipher
decryptData (NoiseCipher _ key) nonce cipher =
  PlainText <$> Noise.decryptTransport key nonce (Box.unCipherText cipher)

setTempPacket :: (MonadState SecureSessionState m, Timed m, Networked m)
              => Packet RawPayload -> m ()
setTempPacket pkt = do
  modify $ \s -> s { ssTempPacket = Just pkt, ssTempSent = 0, ssTempLastSent = Nothing }
  sendTempPacket

-- | If the peer didn't answer the first one within a second, we also try the
-- other way.
sendTempPacket :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendTempPacket = do
  ss <- get
  forM_ (ssTempPacket ss) $ \pkt -> do
    now <- askTime
    sendPacket (ssPeerNodeInfo ss) pkt
    when (ssTempSent ss > 0) $ mapM_ (`sendPacket` pkt) (take 1 $ ssOtherLinks ss)
    modify $ \s -> s { ssTempSent = ssTempSent s + 1, ssTempLastSent = Just now }


{-------------------------------------------------------------------------------
 -
 - :: Session Handlers.
 -
 ------------------------------------------------------------------------------}

-- | Handle cookie requests without state.
handleCookieRequest :: (Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m)
                    => CombinedKey -> PublicKey -> KeyPair -> NodeInfo -> ByteString -> m ()
handleCookieRequest cookieKey ourRealPk ourDhtKp from payload =
  case decodeExact cookieRequestLength payload of
    Nothing -> logDebug "Failed to decode CookieRequest"
    Just (cr :: CookieRequest)
      | crSenderDhtPk cr == KeyPair.publicKey ourDhtKp -> return ()
      | otherwise -> do
          mSharedKey <- getCombinedKey (KeyPair.secretKey ourDhtKp) (crSenderDhtPk cr)
          case mSharedKey >>= \k -> (,) k <$> (Box.decrypt k (crNonce cr) (crEncryptedMessage cr) >>= Box.decode) of
            Nothing -> logDebug "Failed to decrypt CookieRequest"
            Just (sharedKey, cri :: CookieRequestInner)
              | criSenderRealPk cri == ourRealPk -> return ()
              | otherwise -> do
                  now <- askTime
                  cookie <- createCookie cookieKey (cookieTime now) (criSenderRealPk cri) (crSenderDhtPk cr)
                  nonce <- randomNonce
                  let rsi = CookieResponseInner cookie (criEchoId cri)
                  sendPacket from $ rawPacket PacketKind.CookieResponse $
                    CookieResponse nonce (Box.encrypt sharedKey nonce (Box.encode rsi))

-- | Cookie response, handshake or data packet from the peer.
handlePacket :: SessionMonad m => CombinedKey -> NodeInfo -> Packet ByteString -> m [SessionEvent]
handlePacket cookieKey from (Packet kind payload) = case kind of
  PacketKind.CookieResponse  -> [] <$ handleCookieResponse cookieKey from payload
  PacketKind.CryptoHandshake -> handleHandshake cookieKey payload
  PacketKind.NoiseHandshake  -> handleNoiseHandshake cookieKey from payload
  PacketKind.CryptoData      -> handleCryptoData from payload
  _                          -> return []

-- | We go on where the response came from. The other way may not work.
handleCookieResponse :: SessionMonad m => CombinedKey -> NodeInfo -> ByteString -> m ()
handleCookieResponse cookieKey from payload = do
  ss <- get
  let decrypted = do
        mDhtSharedKey <- getDhtSharedKey ss
        return $ do
          dhtSharedKey <- mDhtSharedKey
          rs <- decodeExact cookieResponseLength payload
          Box.decrypt dhtSharedKey (rsNonce rs) (rsEncryptedMessage rs) >>= Box.decode
  case ssStatus ss of
    CookieRequesting echoId -> do
      answer <- decrypted
      case answer of
        Just rsi | rsiEchoId rsi == echoId, isNothing (decryptCookie cookieKey (rsiCookie rsi)) -> do
          modify $ \s -> s { ssPeerNodeInfo = from }
          if not (ssNoise ss)
          then createHandshake cookieKey (rsiCookie rsi) >>= mapM_ (\pkt -> do
            setTempPacket pkt
            modify $ \s -> s { ssStatus = HandshakeSent })
          else createNoiseInitiation cookieKey (rsiCookie rsi) >>= mapM_ (\(ni, pkt) -> do
            modify $ \s -> s { ssNoiseInitiator = Just ni, ssStatus = HandshakeSent }
            setTempPacket pkt)
        _ -> logDebug "Invalid CookieResponse"
    Established | not (Map.null $ ssChecks ss) || any (isNothing . quTook) (ssAsked ss) -> decrypted >>= mapM_ (answeredOn . rsiEchoId)
    _ -> return ()

handleHandshake :: SessionMonad m => CombinedKey -> ByteString -> m [SessionEvent]
handleHandshake cookieKey payload = do
  ss <- get
  -- Reject legacy handshakes after a Noise session completes the initial
  -- handshake.
  if ssStatus ss == Established || ssMode ss == NoiseOnly || (ssNoise ss && not (awaitsHandshake ss)) then return [] else do
    opened <- openHandshakeFor (sessionCookieAllowed ss) cookieKey (KeyPair.secretKey $ ssOurRealKeyPair ss) payload
    case opened of
      Just oh | ohPeerRealPk oh == ssPeerRealPk ss ->
        if ohPeerDhtPk oh /= ssPeerDhtPk ss
        then return [SessionDhtPkChanged $ ohPeerDhtPk oh]
        else if not (validHandshakeFor cookieKey ss oh)
        then return []
        else do
          mSharedKey <- sessionKey ss oh
          forM_ mSharedKey $ \sharedKey -> do
            let fallback = ssNoise ss
                needReply = case ssStatus ss of
                  CookieRequesting _ -> True
                  -- We may have sent a Noise packet, which the peer ignored.
                  _                  -> fallback
                install = modify $ \s -> s
                  { ssKeys = Just $ newSessionKeys (LegacyCipher sharedKey) (ohBaseNonce oh)
                  , ssStatus = NotConfirmed
                  }
            if needReply
              then createHandshake cookieKey (ohOtherCookie oh) >>= mapM_ (\pkt -> do
                when fallback fallBack
                setTempPacket pkt
                install)
              else install
          return []
      _ -> [] <$ logDebug ("Invalid Handshake in the session with " <> pack (show (ssPeerRealPk ss)))

-- | Fall back to the legacy handshake protocol.
fallBack :: (MonadState SecureSessionState m, MonadLog m) => m ()
fallBack = do
  logInfo "SecureSession falls back to the legacy handshake"
  modify $ \s -> s { ssNoise = False, ssNoiseInitiator = Nothing }

handleNoiseHandshake :: SessionMonad m => CombinedKey -> NodeInfo -> ByteString -> m [SessionEvent]
handleNoiseHandshake cookieKey from payload = do
  ss <- get
  now <- askTime
  if not (ssNoise ss) || not (awaitsHandshake ss) then return [] else
    if BS.length payload == noiseResponseLength
    then case ssNoiseInitiator ss >>= \ni -> openNoiseResponse cookieKey now ss ni payload of
      Nothing -> [] <$ logDebug ("Invalid Noise response in the session with " <> pack (show (ssPeerRealPk ss)))
      Just (dhtPk, keys)
        | dhtPk /= ssPeerDhtPk ss -> return [SessionDhtPkChanged dhtPk]
        | otherwise -> [] <$ modify (\s -> s
            { ssKeys = Just keys, ssSentNonce = zeroNonce, ssNoiseInitiator = Nothing, ssStatus = NotConfirmed })
    else case openNoiseInitiationFor (sessionCookieAllowed ss) cookieKey (ssOurRealKeyPair ss) now payload of
      Just on | onPeerRealPk on == ssPeerRealPk ss -> adoptNoise from on
      _ -> [] <$ logDebug ("Invalid Noise handshake in the session with " <> pack (show (ssPeerRealPk ss)))

-- | The peer's initiator packet for a session that 'awaitsHandshake' with
-- Noise. Both of us started, so the greater long term key stays the
-- initiator and the other answers.
adoptNoise :: SessionMonad m => NodeInfo -> OpenedNoise -> m [SessionEvent]
adoptNoise from on = do
  ss <- get
  if onPeerDhtPk on /= ssPeerDhtPk ss
    then return [SessionDhtPkChanged $ onPeerDhtPk on]
    else case compare (KeyPair.publicKey $ ssOurRealKeyPair ss) (onPeerRealPk on) of
      EQ -> return []
      GT -> [] <$ modify (\s -> s { ssPeerNodeInfo = from })
      LT -> do
        modify $ \s -> s { ssPeerNodeInfo = from }
        [] <$ respondNoise on

awaitsHandshake :: SecureSessionState -> Bool
awaitsHandshake ss = case ssStatus ss of
  CookieRequesting _ -> True
  HandshakeSent      -> True
  _                  -> False

-- | Handle a handshake arriving on a different route when 'awaitsHandshake' is
-- true. Match toxcore by retaining the existing session key and replying with a
-- handshake over the incoming route.
adoptHandshake :: SessionMonad m => CombinedKey -> NodeInfo -> OpenedHandshake -> m ()
adoptHandshake cookieKey from oh = do
  ss <- get
  when (validHandshakeFor cookieKey ss oh) $ do
    mSharedKey <- sessionKey ss oh
    forM_ mSharedKey $ \sharedKey ->
      createHandshake cookieKey (ohOtherCookie oh) >>= mapM_ (\pkt -> do
        when (ssNoise ss) fallBack
        modify $ \s -> s { ssPeerNodeInfo = from }
        setTempPacket pkt
        modify $ \s -> s
          { ssKeys = Just $ newSessionKeys (LegacyCipher sharedKey) (ohBaseNonce oh)
          , ssStatus = NotConfirmed
          })

handleCryptoData :: SessionMonad m => NodeInfo -> ByteString -> m [SessionEvent]
handleCryptoData from payload = do
  ss <- get
  case ssKeys ss of
    Just keys | ssStatus ss `elem` [NotConfirmed, Established]
              , BS.length payload < Reliability.maxCryptoPacketSize ->
      case Box.decode (PlainText payload) of
        Nothing -> return []
        Just (cd :: CryptoDataPacket) -> do
          let (nonce, recvNonce) = packetNonce (skRecvNonce keys) (cdNonceShort cd)
          case decryptData (skCipher keys) nonce (cdPayload cd) >>= Reliability.decodeData . unPlainText of
            -- Old session keys still arrive for a while after a restart.
            Nothing -> [] <$ logDebug ("Failed to decrypt CryptoData from " <> pack (show (ssPeerRealPk ss)) <> " at " <> pack (show from))
            Just (bufferStart, num, bytes) -> do
              now <- askTime
              let (fresh, keys') = recordNonce nonce keys
              modify $ \s -> s { ssKeys = Just keys' { skRecvNonce = recvNonce }
                               , ssLastRecv = if fresh then Just now else ssLastRecv s }
              moved <- if fresh then heardOn from else return []
              events <- handleDataContents bufferStart num bytes
              when (fresh && isLossless (BS.head bytes)) . modify $ \s -> s { ssReportOn = from <$ guard (from /= ssPeerNodeInfo s) }
              return (moved ++ events)
    _ -> return []

-- | Handle a sign of life on this link. A direct link always wins. We only remember
-- other links while we wait for an answer. If we use a relay, 'answeredOn' does this,
-- because the peer may always prefer another one.
heardOn :: (MonadState SecureSessionState m, Timed m, MonadLog m) => NodeInfo -> m [SessionEvent]
heardOn from = do
  link <- gets ssPeerNodeInfo
  now <- askTime
  if from == link || protocol from == UDP
    then modify (\s -> s { ssUnheard = Nothing, ssAnswered = Nothing }) >> useLink from
    else [] <$ when (protocol link == UDP) (modify $ \s -> s { ssAnswered = ssAnswered s <|> (now, from) <$ ssUnheard s })

-- | Stop waiting if our link works. The peer confirmed a packet that we only sent there,
-- after we started to wait.
arrivedOnOurs :: Stream.News -> SecureSessionState -> SecureSessionState
arrivedOnOurs news s
  | Just departure <- Stream.nwOnce news, Just since <- ssUnheard s, Stream.dpTime departure >= since =
      s { ssUnheard = Nothing, ssAnswered = Nothing }
  | otherwise = s

-- | Send through this link from now on.
useLink :: (MonadState SecureSessionState m, Timed m, MonadLog m) => NodeInfo -> m [SessionEvent]
useLink to = do
  from <- gets ssPeerNodeInfo
  now <- askTime
  let moved = protocol to /= protocol from
  when moved $
    logInfo $ "SecureSession moved to " <> pack (show to)
  when (to /= from) $
    modify $ \s -> s { ssPeerNodeInfo = to, ssUnheard = Nothing, ssAnswered = Nothing, ssChecks = Map.empty, ssReportOn = Nothing, ssCongestion = Stream.changeWay now (ssCongestion s) }
  return [SessionMoved | moved]

handleDataContents :: SessionMonad m => Word32 -> Word32 -> ByteString -> m [SessionEvent]
handleDataContents bufferStart num bytes = do
  rel <- gets ssReliability
  case Reliability.clearSentUntil bufferStart rel of
    Nothing -> return []
    Just (rel', news) -> do
      before <- gets freeSendSlots
      modify $ \s -> s { ssReliability = rel' }
      let ident = BS.head bytes
          acked = [ SessionRoom | Reliability.paStart (Reliability.rsSend rel') /= Reliability.paStart (Reliability.rsSend rel) ]
      if ident == packetIdKill then return [SessionKilled] else do
        confirmed <- confirm
        delivered <- dispatch news ident
        after <- gets freeSendSlots
        return $ (if null acked && after > before then [SessionRoom] else acked) ++ confirmed ++ delivered
  where
    confirm = do
      status <- gets ssStatus
      if status /= NotConfirmed then return [] else do
        logInfo "SecureSession established"
        modify $ \s -> s { ssStatus = Established, ssTempPacket = Nothing }
        return [SessionEstablished]

    -- Tell the congestion control everything that this packet says at once.
    hear news = do
      now <- askTime
      modify $ \s -> arrivedOnOurs news s { ssCongestion = Stream.hear now news (ssCongestion s) }
      refill now

    dispatch news ident
      | ident == Reliability.packetIdRequest = do
          now <- askTime
          s <- get
          let cc = ssCongestion s
          case Reliability.handleRequest now (Stream.lostSince now cc) (`Stream.resendAfter` cc) bufferStart bytes (ssReliability s) of
            Nothing -> hear news
            Just (rel', more) -> do
              setReliability $ fromMaybe rel' (Reliability.setReceivedEnd num rel')
              hear (news <> more)
              sendUnsent
          return []
      | otherwise = hear news >> receive ident

    receive ident
      | isLossless ident = do
          rel <- gets ssReliability
          room <- gets ssRoom
          case Reliability.addReceived room num bytes rel of
            -- Tell the peer again that we have it.
            Nothing -> [] <$ modify (\s -> s { ssPacketCounter = ssPacketCounter s + 1, ssAckSent = num })
            Just rel' -> do
              modify $ \s -> s { ssPacketCounter = ssPacketCounter s + 1 }
              [] <$ setReliability rel'
      | isLossy ident = do
          rel <- gets ssReliability
          forM_ (Reliability.setReceivedEnd num rel) setReliability
          return [SessionLossyData bytes]
      | otherwise = return []

    setReliability rel = modify $ \s -> s { ssReliability = rel }


{-------------------------------------------------------------------------------
 -
 - :: Sending Data.
 -
 ------------------------------------------------------------------------------}

-- | Encrypt and send with next nonce.
sendDataPacket :: (MonadState SecureSessionState m, Timed m, Networked m)
               => Word32 -> ByteString -> m ()
sendDataPacket num bytes = gets ssPeerNodeInfo >>= \to -> sendDataPacketTo to num bytes

sendDataPacketTo :: (MonadState SecureSessionState m, Timed m, Networked m)
                 => NodeInfo -> Word32 -> ByteString -> m ()
sendDataPacketTo to num bytes = do
  ss <- get
  forM_ (ssKeys ss) $ \keys -> do
    let bufferStart = Reliability.paStart . Reliability.rsRecv $ ssReliability ss
        plain = PlainText $ Reliability.encodeData bufferStart num bytes
        cd = CryptoDataPacket (nonceShort $ ssSentNonce ss) (encryptData (skCipher keys) (ssSentNonce ss) plain)
    sendPacket to $ rawPacket PacketKind.CryptoData cd
    now <- askTime
    let tcp = protocol to == TCP
    modify $ \s -> s
      { ssSentNonce = Nonce.increment (ssSentNonce s)
      , ssLastTcpSent = if tcp then Just now else ssLastTcpSent s
      , ssLastUdpSent = if tcp then ssLastUdpSent s else Just now
      , ssAckSent = bufferStart
      }

-- | The data starts with the packet ID. This returns the packet number, or
-- 'Nothing' if the session isn't established or the send buffer is full. If the
-- link is busy, the packet waits for 'sendUnsent'.
sendLossless :: (MonadState SecureSessionState m, Timed m, Networked m)
             => ByteString -> m (Maybe Word32)
sendLossless bytes
  | BS.null bytes || BS.length bytes > Reliability.maxCryptoDataSize = return Nothing
  | otherwise = do
      ss <- get
      case Reliability.addSent bytes (ssReliability ss) of
        Just (num, rel) | ssStatus ss == Established -> do
          modify $ \s -> s { ssReliability = rel }
          busy <- linkBusy (ssPeerNodeInfo ss)
          unless busy $ sendNumbered num bytes
          return $ Just num
        _ -> return Nothing

-- | Send a packet from the send buffer.
sendNumbered :: (MonadState SecureSessionState m, Timed m, Networked m) => Word32 -> ByteString -> m ()
sendNumbered num bytes = do
  sendDataPacket num bytes
  now <- askTime
  modify $ \s ->
    let (departure, congestion) = Stream.depart now (sentWay s) (ssCongestion s)
    in s { ssCongestion = congestion, ssReliability = Reliability.markSent departure num (ssReliability s) }
  awaitAnswer

-- | The data starts with the packet ID. It is dropped if the session isn't
-- established or the link is stuck. A file can fill the queue all the time, so
-- calls get some more room.
sendLossy :: (MonadState SecureSessionState m, Timed m, Networked m) => ByteString -> m Bool
sendLossy bytes = do
  ss <- get
  queue <- linkQueue (ssPeerNodeInfo ss)
  case BS.uncons bytes of
    Just (ident, _)
      | isLossy ident && BS.length bytes <= Reliability.maxCryptoDataSize
      && ssStatus ss == Established && queue <= 2 * maxLinkQueue -> do
          sendDataPacket (Reliability.sentEnd $ ssReliability ss) bytes
          True <$ awaitAnswer
    _ -> return False

-- | We sent something on our link, so we should hear the peer there.
awaitAnswer :: (MonadState SecureSessionState m, Timed m) => m ()
awaitAnswer = askTime >>= \now -> modify $ \s -> s { ssUnheard = ssUnheard s <|> Just now }

-- | Since when we wait to hear from the peer on our link, although nothing on the way
-- needs an answer. This happens with sound and video.
unheardSince :: SecureSessionState -> Maybe Timestamp
unheardSince ss = ssUnheard ss <* guard (Stream.wyPackets (sentWay ss) == 0)

sentWay :: SecureSessionState -> Stream.Way
sentWay = Reliability.sentWay . ssReliability

-- | Save up credit for more packets.
refill :: MonadState SecureSessionState m => Timestamp -> m ()
refill now = modify $ \s -> s { ssCongestion = Stream.refill now (load s) (sentWay s) (ssCongestion s) }
  where
    load s
      | ssInCall s = Stream.Call
      | ssOtherFiles s = Stream.SeveralFiles
      | otherwise = Stream.Normal

-- | Slots of the send buffer that we keep for data other than files (as toxcore
-- does).
reservedSlots :: Int
reservedSlots = 16

-- | How many packets of a file we may send now. Other packets are small, so they
-- don't have to wait.
freeSendSlots :: SecureSessionState -> Int
freeSendSlots ss =
  min (Stream.room (sentWay ss) (ssCongestion ss)) (fromIntegral Reliability.bufferSize - sendQueueLength ss - reservedSlots)

sendQueueLength :: SecureSessionState -> Int
sendQueueLength = fromIntegral . Reliability.arrayLength . Reliability.rsSend . ssReliability

-- | The number of lossless packets from the peer that wait in the receive buffer.
packetsWaiting :: SecureSessionState -> Int
packetsWaiting = Reliability.receivedCount . ssReliability

-- | The number of lossless packets in the session, in both directions.
packetsHeld :: SecureSessionState -> Int
packetsHeld ss = sendQueueLength ss + fromIntegral (Reliability.arrayLength . Reliability.rsRecv $ ssReliability ss)

maxPacketsHeld :: Int
maxPacketsHeld = 2 * fromIntegral Reliability.bufferSize

-- | Dequeue at most N ordered lossless packets. Remaining packets stay queued
-- while the client lags behind.
takeLossless :: MonadState SecureSessionState m => Int -> m [ByteString]
takeLossless n = state $ \ss ->
  let (taken, rel) = Reliability.takeReceived n (ssReliability ss)
  in (taken, ss { ssReliability = rel })

-- | True if we could send more, but the link is busy.
heldBack :: SecureSessionState -> Bool
heldBack ss = not (Set.null . Reliability.rsUnsent $ ssReliability ss) && Stream.credit (ssCongestion ss) > 0

losslessReady :: SecureSessionState -> Bool
losslessReady = Reliability.receivedReady . ssReliability

isDelivered :: Word32 -> SecureSessionState -> Bool
isDelivered num ss = num - Reliability.paStart send >= Reliability.arrayLength send
  where
    send = Reliability.rsSend (ssReliability ss)

sendKill :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendKill = do
  ss <- get
  sendDataPacket (Reliability.sentEnd $ ssReliability ss) (BS.singleton packetIdKill)

sendRequest :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendRequest = do
  gets ssPeerNodeInfo >>= sendRequestTo
  now <- askTime
  modify $ \s -> s { ssLastRequestSent = Just now }

sendRequestTo :: (MonadState SecureSessionState m, Timed m, Networked m) => NodeInfo -> m ()
sendRequestTo link = do
  ss <- get
  let rel = ssReliability ss
  sendDataPacketTo link (Reliability.sentEnd rel) $ Reliability.requestPacket (ssRoom ss) Reliability.maxCryptoDataSize rel

-- | Transmit queued and retransmission-requested lossless packets up to the
-- congestion control and link window limits.
sendUnsent :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendUnsent = do
  budget <- gets (Stream.credit . ssCongestion)
  gets (take budget . Reliability.unsentPackets . ssReliability) >>= go
  where
    go [] = return ()
    go ((num, bytes) : rest) = do
      busy <- gets ssPeerNodeInfo >>= linkBusy
      unless busy $ sendNumbered num bytes >> go rest

-- | How fast packets arrive. It stops sampling while it rests, and counts from when
-- that ends.
updateRecvRate :: MonadState SecureSessionState m => Timestamp -> m ()
updateRecvRate now = modify $ \s -> case ssCounterSince s of
  Just since | Time.addTime since packetCounterInterval > now -> s
  Just since -> rest $ s
    { ssRecvRate = fromIntegral (ssPacketCounter s) * 1000 / millis (Time.diffTime now since)
    , ssPacketCounter = 0
    , ssCounterSince = Just now
    }
  Nothing | resting s -> s
  Nothing -> s { ssCounterSince = Just now }
  where
    rest s = if resting s then s { ssCounterSince = Nothing } else s
    millis d = max 1 (fromIntegral (Time.toMilliseconds d))

-- | During high throughput, toxcore requests missing packets every 50 ms. These
-- requests also acknowledge received packets to the sender. If only few arrive, we
-- acknowledge them at once.
requestInterval :: SecureSessionState -> TimeDiff
requestInterval ss
  | ssStatus ss /= Established = sendPacketInterval
  | rate <= minPacketRate = if unacknowledged ss then packetCounterInterval else sendPacketInterval
  | otherwise = Time.milliseconds . round . max counterMs . min sendMs $ min byBacklog byRate
  where
    rate = ssRecvRate ss
    backlog = fromIntegral . Reliability.arrayLength . Reliability.rsRecv $ ssReliability ss
    counterMs = fromIntegral $ Time.toMilliseconds packetCounterInterval
    sendMs = fromIntegral $ Time.toMilliseconds sendPacketInterval
    byBacklog = requestCompareConstant / ((backlog + 1) / (rate + 1)) :: Double
    byRate = (minPacketRate / rate) * sendMs + counterMs

-- | True if no packets arrived in the last sample or since. If so, sampling would
-- change nothing.
resting :: SecureSessionState -> Bool
resting ss = ssPacketCounter ss == 0 && ssRecvRate ss == 0

-- | We haven't told the peer yet which packets we have from it (or that we have
-- its handshake), or how many we sent.
untold :: SecureSessionState -> Bool
untold ss = case ssStatus ss of
  NotConfirmed -> True
  Established ->
    unacknowledged ss || Reliability.arrayLength recv > 0
      || Reliability.arrayLength (Reliability.rsSend rel) > 0
  _ -> False
  where
    rel = ssReliability ss
    recv = Reliability.rsRecv rel

-- | We haven't told the peer up to where we have everything from it.
unacknowledged :: SecureSessionState -> Bool
unacknowledged ss = Reliability.paStart (Reliability.rsRecv $ ssReliability ss) /= ssAckSent ss

-- | A request tells the peer what it doesn't know yet, at most every
-- 'requestInterval'. Over UDP, we send one every 'keepaliveInterval' anyway.
requestDue :: Timestamp -> SecureSessionState -> Maybe Timestamp
requestDue now ss = fmap minimum . nonEmpty . catMaybes $
  [ after (requestInterval ss) (ssLastRequestSent ss) <$ guard (untold ss)
  , after keepaliveInterval (ssLastUdpSent ss) <$ guard (ssStatus ss == Established && protocol (ssPeerNodeInfo ss) == UDP)
  ]
  where
    after interval = maybe now (`Time.addTime` interval)

-- | Return the next timestamp when 'maintainSession' must resend a cookie
-- request, resend a handshake, sample throughput or send more.
nextDue :: Timestamp -> SecureSessionState -> Maybe Timestamp
nextDue now ss = fmap minimum . nonEmpty . catMaybes $
  [ maybe now (`Time.addTime` sendPacketInterval) (ssTempLastSent ss) <$ guard (ssStatus ss /= Established && isJust (ssTempPacket ss))
  , requestDue now ss
  , reportAt now ss
  , leaveAt ss
  , maybe (now <$ guard (not $ resting ss)) (Just . (`Time.addTime` packetCounterInterval)) (ssCounterSince ss)
  , guard (ssStatus ss == Established) >> roomAt
  , guard (ssStatus ss == Established) >> Stream.silentAt (sentWay ss) (ssCongestion ss)
  ]
  where
    roomAt
      | Set.null . Reliability.rsUnsent $ ssReliability ss = Stream.nextRoom (sentWay ss) (ssCongestion ss)
      -- Try again soon if the link is busy.
      | otherwise = Just . fromMaybe (Time.addTime (Stream.ccRefilled $ ssCongestion ss) packetCounterInterval) $ Stream.nextCredit (ssCongestion ss)

-- | When to send a request on another link. The peer may not hear us on the one we
-- use.
reportAt :: Timestamp -> SecureSessionState -> Maybe Timestamp
reportAt now ss = maybe now (`Time.addTime` packetCounterInterval) (ssReportedOn ss) <$ ssReportOn ss

reportElsewhere :: SessionMonad m => Timestamp -> m ()
reportElsewhere now = do
  ss <- get
  when (maybe False (<= now) $ reportAt now ss) $ do
    forM_ (ssReportOn ss) $ \link -> sendRequestTo link
    modify $ \s -> s { ssReportOn = Nothing, ssReportedOn = Just now }

-- | When to take the link where the peer answered. A closer relay would have answered
-- first, so we don't wait for that one.
leaveAt :: SecureSessionState -> Maybe Timestamp
leaveAt ss = (\(answered, link) -> if closer link then answered else Time.addTime answered $ Stream.patience (ssCongestion ss)) <$> ssAnswered ss
  where closer link = fromMaybe False $ (<) <$> tookOn ss (ssPeerNodeInfo ss) <*> tookOn ss link

-- | How many seconds the peer usually needs to answer on this relay.
tookOn :: SecureSessionState -> NodeInfo -> Maybe Double
tookOn ss relay = Time.toSeconds <$> (quTook =<< Map.lookup relay (ssAsked ss))

-- | Take the link where the peer answered. All packets on the way are lost. The peer
-- may also wait for a request.
leaveLink :: SessionMonad m => m [SessionEvent]
leaveLink = do
  now <- askTime
  leaves <- gets $ maybe False (<= now) . leaveAt
  answered <- gets ssAnswered
  case answered of
    Just (_, link) | leaves -> do
      silent <- gets ssPeerNodeInfo
      moved <- useLink link
      modify $ \s -> s
        { ssReliability = Reliability.sendAllAgain (ssReliability s)
        , ssAsked = Map.adjust (\q -> q { quTook = Nothing }) silent (ssAsked s)
        }
      moved <$ sendRequest
    _ -> return []

-- | Send the oldest and the newest packet on the way again, on all links. We can't
-- know which one still works.
askEverywhere :: SessionMonad m => Timestamp -> m ()
askEverywhere now = do
  ss <- get
  forM_ (ssOtherLinks ss) $ \link -> mapM_ (uncurry $ sendDataPacketTo link) (Reliability.ends $ ssReliability ss)
  checks <- forM (sharedRelays ss) $ \relay -> (\echoId -> (echoId, relay)) <$> askOn relay
  let first = Stream.ccSilences (ssCongestion ss) == 0
  modify $ \s -> s
    { ssChecks = Map.fromList checks <> (if first then Map.empty else ssChecks s), ssReliability = Reliability.sendEndsAgain (ssReliability s), ssCongestion = Stream.silent now (sentWay s) (ssCongestion s) }

-- | All relays that connect us to the peer, if we use one and have a choice.
sharedRelays :: SecureSessionState -> [NodeInfo]
sharedRelays ss = case filter ((== TCP) . protocol) (ssPeerNodeInfo ss : ssOtherLinks ss) of
  relays@(first : _ : _) | first == ssPeerNodeInfo ss -> relays
  _                                                   -> []

-- | Send the peer a cookie request on this relay. Returns the echo ID.
askOn :: SessionMonad m => NodeInfo -> m Word64
askOn relay = do
  echoId <- randomWord64
  echoId <$ (get >>= createCookieRequest echoId >>= mapM_ (sendPacket relay))

-- | Ask on each relay, now and then. We need the time until the answer without a queue in
-- front, so we don't ask while other packets wait for our relay.
askRelays :: SessionMonad m => m ()
askRelays = do
  ss <- get
  now <- askTime
  let asked = Map.restrictKeys (ssAsked ss) (Set.fromList $ sharedRelays ss)
      due relay = Time.due now askInterval (quAsked <$> Map.lookup relay asked)
  -- Up to half of this may have left already. We don't hear that for each packet.
  waiting <- (>= maxLinkQueue `div` 2) <$> linkQueue (ssPeerNodeInfo ss)
  when (ssStatus ss == Established && not waiting) $ do
    questions <- forM (filter due $ sharedRelays ss) $ \relay -> do
      echoId <- askOn relay
      return (relay, Question now echoId Nothing)
    modify $ \s -> s { ssAsked = Map.fromList questions <> asked }

-- | The peer answered on a relay, so this one works. If the peer was silent, the first
-- answer decides if we leave our relay.
answeredOn :: SessionMonad m => Word64 -> m ()
answeredOn echoId = do
  ss <- get
  now <- askTime
  case Map.lookup echoId (ssChecks ss) of
    Just relay
      -- The peer needs longer to confirm our packets than we thought.
      | relay == ssPeerNodeInfo ss -> put ss
          { ssChecks = Map.empty, ssUnheard = Nothing, ssAnswered = Nothing, ssCongestion = Stream.bePatient (ssCongestion ss) }
      | otherwise -> put ss { ssAnswered = ssAnswered ss <|> Just (now, relay) }
    Nothing -> do
      let answered q
            | quEcho q == echoId = q { quTook = quTook q <|> Just (Time.diffTime now (quAsked q)) }
            | otherwise = q
      put ss { ssAsked = answered <$> ssAsked ss }
      takeCloser

-- | Take the closest relay if the way through the current one takes much longer.
takeCloser :: SessionMonad m => m ()
takeCloser = do
  ss <- get
  let closest = minimum <$> nonEmpty [ (time, relay) | relay <- ssOtherLinks ss, Just time <- [tookOn ss relay] ]
  case (tookOn ss (ssPeerNodeInfo ss), closest) of
    (Just ours, Just (theirs, relay)) | theirs <= 0.75 * ours, theirs + 0.02 <= ours -> do
      logInfo $ "SecureSession takes a closer relay, " <> pack (show relay)
      void $ useLink relay
    _ -> return ()

-- | A relay connects us to the peer again. If the peer is silent, ask there at once.
linkAppeared :: SessionMonad m => NodeInfo -> m [SessionEvent]
linkAppeared link = do
  ss <- get
  now <- askTime
  let recent = filter ((> now) . (`Time.addTime` appearedInterval) . snd) (ssAppeared ss)
  when (ssStatus ss == Established && Stream.ccSilences (ssCongestion ss) > 0 && link `notElem` map fst recent) $ do
    modify $ \s -> s { ssAppeared = (link, now) : recent }
    mapM_ (uncurry $ sendDataPacketTo link) (Reliability.ends $ ssReliability ss)
  return []

-- | Resend the cookie request or handshake until established, and send
-- request packets and requested packets.
maintainSession :: SessionMonad m => m [SessionEvent]
maintainSession = do
  ss <- get
  now <- askTime
  let due = Time.due now sendPacketInterval
  if ssStatus ss /= Established && due (ssTempLastSent ss) && ssTempSent ss >= maxSendTries
  then do
    logDebug $ "SecureSession timed out with " <> pack (show $ ssPeerNodeInfo ss)
    return [SessionGaveUp]
  else do
    when (ssStatus ss /= Established && due (ssTempLastSent ss)) sendTempPacket
    moved <- leaveLink
    reportElsewhere now
    updateRecvRate now
    requesting <- gets (maybe False (<= now) . requestDue now)
    when requesting sendRequest
    if ssStatus ss /= Established then return moved else do
      before <- gets freeSendSlots
      refill now
      silent <- gets $ \s -> maybe False (<= now) (Stream.silentAt (sentWay s) (ssCongestion s))
      patience <- gets (Stream.patience . ssCongestion)
      when silent $ askEverywhere now
      sendUnsent
      after <- gets freeSendSlots
      return $ moved ++ [ SessionSilent patience | silent ] ++ [ SessionRoom | after > before ]
\end{code}
