\begin{code}
{-# LANGUAGE ConstraintKinds     #-}
{-# LANGUAGE DeriveGeneric       #-}
{-# LANGUAGE FlexibleContexts    #-}
{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StrictData          #-}

module Tox.Transport.SecureSession where

import           Control.Monad                      (guard, unless, when)
import           Control.Monad.State                (MonadState, execStateT,
                                                     get, gets, modify,
                                                     runStateT, state)
import           Control.Monad.Validate             (runValidate)
import qualified Crypto.Saltine.Class               as Sodium
import           Data.Binary                        (Binary)
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Foldable                      (forM_)
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Maybe                         (catMaybes, fromMaybe,
                                                     isJust)
import qualified Data.Set                           as Set
import           Data.Text                          (pack)
import           Data.Word                          (Word16, Word32, Word64,
                                                     Word8)
import           GHC.Generics                       (Generic)
import qualified System.Clock                       as Clock

import           Tox.Core.Log                       (MonadLog, logDebug,
                                                     logInfo, logWarn)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp (..))
import           Tox.Core.Timed                     (Timed (..))
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (CipherText, PlainText (..))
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
import           Tox.Network.Core.Networked         (Networked (..))
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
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

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Constants.
 -
 ------------------------------------------------------------------------------}

-- | Payload lengths of the handshake packets, without the packet kind.
cookieRequestLength, cookieResponseLength, handshakeLength :: Int
cookieRequestLength  = 32 + 24 + 32 + 32 + 8 + 16
cookieResponseLength = 24 + cookieLength + 8 + 16
handshakeLength      = cookieLength + 24 + 24 + 32 + 64 + cookieLength + 16

noiseInitiationLength, noiseResponseLength :: Int
noiseInitiationLength = 1 + cookieLength + 32 + 32 + 16 + cookieLength + 16
noiseResponseLength   = 1 + 32 + cookieLength + 16

cookieLength :: Int
cookieLength = 24 + 8 + 32 + 32 + 16

-- | Seconds a cookie stays valid.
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

-- | Don't resend requested packets sent less than a round trip ago. These
-- are the round trips toxcore assumes over UDP (until it measures one) and
-- over TCP.
resendDelay, tcpResendDelay :: TimeDiff
resendDelay    = Time.seconds 1
tcpResendDelay = Time.milliseconds 500

-- | If we heard from the friend over UDP this recently, packets over TCP don't
-- move the session to TCP, because toxcore sends a lot both ways.
udpDirectTimeout :: TimeDiff
udpDirectTimeout = Time.seconds 8

-- | toxcore also moves us off UDP when it hears nothing from us there for
-- 'udpDirectTimeout', counted in whole seconds. Two can be lost in a row with
-- a second to spare.
keepaliveInterval :: TimeDiff
keepaliveInterval = Time.seconds 2

-- | Threshold for base nonce rotation (1/3 of 65536).
dataNumThreshold :: Word16
dataNumThreshold = 21845

-- | The interval at which we measure the receive rate, and the rate below which
-- request packets are sent at 'sendPacketInterval'.
packetCounterInterval :: TimeDiff
packetCounterInterval = Stream.sampleInterval

minPacketRate :: Double
minPacketRate = Stream.minRate

-- | toxcore's REQUEST_PACKETS_COMPARE_CONSTANT.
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

-- | The handshakes we make and accept.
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

-- | Keys from the peer's handshake.
data SessionKeys = SessionKeys
  { skCipher    :: TransportCipher
  , skRecvNonce :: Nonce -- ^ Peer's base nonce, advanced as packets arrive.
  } deriving (Eq, Show)

-- | Our side of a Noise handshake we started, until the response.
data NoiseInitiator = NoiseInitiator
  { niEphemeral :: KeyPair
  , niSymmetric :: Noise.Symmetric
  } deriving (Eq, Show)

data SessionEvent
  = SessionEstablished
  | SessionKilled -- ^ The peer said so.
  | SessionGaveUp -- ^ The peer never finished the handshake.
  | SessionLossyData ByteString
  | SessionDhtPkChanged PublicKey
  | SessionMoved -- ^ Between UDP and a relay.
  | SessionRoom -- ^ The peer acknowledged packets, or our send budget grew.
  deriving (Eq, Show)

data SecureSessionState = SecureSessionState
  { ssOurRealKeyPair    :: KeyPair
  , ssPeerRealPk        :: PublicKey
  , ssOurDhtKeyPair     :: KeyPair
  , ssPeerDhtPk         :: PublicKey
  , ssPeerNodeInfo      :: NodeInfo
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
  , ssRtt               :: TimeDiff        -- ^ Shortest round trip seen.
  , ssCongestion        :: Stream.Congestion
  , ssLastTcpSent       :: Maybe Timestamp
  , ssLastUdpSent       :: Maybe Timestamp
  , ssLastUdpRecv       :: Maybe Timestamp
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

-- | In seconds. Any clock works, as only we read our cookies.
cookieTime :: Timestamp -> Word64
cookieTime (Timestamp t) = fromIntegral $ Clock.sec t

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
  guard $ ciTime ci + cookieTimeout >= cookieTime now && cookieTime now >= ciTime ci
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

-- | Nonce the data packet was encrypted with, and the peer's base nonce to
-- keep if it decrypts.
packetNonce :: Nonce -> Word16 -> (Nonce, Nonce)
packetNonce base short =
  ( addNonce base diff
  , if diff > dataNumThreshold * 2 then addNonce base dataNumThreshold else base
  )
  where
    diff = short - nonceShort base

getDhtSharedKey :: Keyed m => SecureSessionState -> m CombinedKey
getDhtSharedKey ss = getCombinedKey (KeyPair.secretKey $ ssOurDhtKeyPair ss) (ssPeerDhtPk ss)

getRealSharedKey :: Keyed m => SecureSessionState -> m CombinedKey
getRealSharedKey ss = getCombinedKey (KeyPair.secretKey $ ssOurRealKeyPair ss) (ssPeerRealPk ss)


{-------------------------------------------------------------------------------
 -
 - :: Session Creation.
 -
 ------------------------------------------------------------------------------}

newSessionState :: MonadRandomBytes m
                => HandshakeMode -> KeyPair -> PublicKey -> KeyPair -> PublicKey -> NodeInfo -> SessionStatus -> m SecureSessionState
newSessionState mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode status = do
  ourSessionKp <- newKeyPair
  sentNonce <- randomNonce
  return SecureSessionState
    { ssOurRealKeyPair    = ourRealKp
    , ssPeerRealPk        = peerRealPk
    , ssOurDhtKeyPair     = ourDhtKp
    , ssPeerDhtPk         = peerDhtPk
    , ssPeerNodeInfo      = peerNode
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
    , ssRtt               = resendDelay
    , ssCongestion        = Stream.initState
    , ssLastTcpSent       = Nothing
    , ssLastUdpSent       = Nothing
    , ssLastUdpRecv       = Nothing
    , ssLastRecv          = Nothing
    , ssAckSent           = 0
    }

-- | 'maintainSession' sends the cookie request.
initSession :: (MonadRandomBytes m, Keyed m)
            => HandshakeMode -> KeyPair -> PublicKey -> KeyPair -> PublicKey -> NodeInfo -> m SecureSessionState
initSession mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode = do
  echoId <- randomWord64
  ss <- newSessionState mode ourRealKp peerRealPk ourDhtKp peerDhtPk peerNode (CookieRequesting echoId)
  nonce <- randomNonce
  dhtSharedKey <- getDhtSharedKey ss
  let cri = CookieRequestInner (KeyPair.publicKey ourRealKp) (BS.replicate 32 0) echoId
      cr = CookieRequest (KeyPair.publicKey ourDhtKp) nonce (Box.encrypt dhtSharedKey nonce (Box.encode cri))
  return ss { ssTempPacket = Just $ rawPacket PacketKind.CookieRequest cr }

-- | Accept a session the peer started with a handshake we validated, and answer
-- with our own handshake.
acceptSession :: (Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m)
              => HandshakeMode -> CombinedKey -> KeyPair -> KeyPair -> NodeInfo -> OpenedHandshake -> m SecureSessionState
acceptSession mode cookieKey ourRealKp ourDhtKp from oh = do
  ss <- newSessionState mode ourRealKp (ohPeerRealPk oh) ourDhtKp (ohPeerDhtPk oh) from NotConfirmed
  sharedKey <- getCombinedKey (KeyPair.secretKey $ ssOurSessionKeyPair ss) (ohSessionPk oh)
  flip execStateT ss { ssNoise = False, ssKeys = Just $ SessionKeys (LegacyCipher sharedKey) (ohBaseNonce oh) } $
    createHandshake cookieKey (ohOtherCookie oh) >>= setTempPacket

-- | Answers the peer's Noise initiator packet.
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
openHandshake cookieKey ourRealSk payload = do
  now <- askTime
  case decodeExact handshakeLength payload of
    Nothing -> return Nothing
    Just h -> case openCookie cookieKey now (hCookie h) of
      Nothing -> return Nothing
      Just ci -> do
        realSharedKey <- getCombinedKey ourRealSk (ciSenderRealPk ci)
        return $ do
          hi <- Box.decrypt realSharedKey (hNonce h) (hEncryptedMessage h) >>= Box.decode
          guard $ hiCookieHash hi == cookieHash (hCookie h)
          return OpenedHandshake
            { ohPeerRealPk  = ciSenderRealPk ci
            , ohPeerDhtPk   = ciSenderDhtPk ci
            , ohBaseNonce   = hiBaseNonce hi
            , ohSessionPk   = hiSessionPk hi
            , ohOtherCookie = hiOtherCookie hi
            }

createHandshake :: (MonadState SecureSessionState m, Timed m, MonadRandomBytes m, Keyed m)
                => CombinedKey -> Cookie -> m (Packet RawPayload)
createHandshake cookieKey cookie = do
  ss <- get
  now <- askTime
  otherCookie <- createCookie cookieKey (cookieTime now) (ssPeerRealPk ss) (ssPeerDhtPk ss)
  nonce <- randomNonce
  realSharedKey <- getRealSharedKey ss
  let hi = HandshakeInner (ssSentNonce ss) (KeyPair.publicKey $ ssOurSessionKeyPair ss) (cookieHash cookie) otherCookie
  return $ rawPacket PacketKind.CryptoHandshake $
    Handshake cookie nonce (Box.encrypt realSharedKey nonce (Box.encode hi))

encodeBytes :: Binary a => a -> ByteString
encodeBytes = LBS.toStrict . Binary.encode

zeroNonce :: Nonce
zeroNonce = Nonce.integerToNonce 0

-- | @-> e, es, s, ss@ with the cookie of the peer, carrying a cookie we made.
createNoiseInitiation :: (MonadState SecureSessionState m, Timed m, MonadRandomBytes m)
                      => CombinedKey -> Cookie -> m (Maybe (NoiseInitiator, Packet RawPayload))
createNoiseInitiation cookieKey cookie = do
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
    return ( NoiseInitiator eph s4
           , rawPacket PacketKind.NoiseHandshake $ NoiseInitiation noiseVersion cookie ephPk static payload )

-- | A valid initiation carries an unexpired cookie that we made for the static
-- key it carries. We check the cookie first, as it costs no X25519.
openNoiseInitiation :: CombinedKey -> KeyPair -> Timestamp -> ByteString -> Maybe OpenedNoise
openNoiseInitiation cookieKey ourKp now payload = do
  n <- decodeExact noiseInitiationLength payload
  guard $ nInitVersion n == noiseVersion
  ci <- openCookie cookieKey now (nInitCookie n)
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
        { ssKeys = Just $ SessionKeys (NoiseCipher responderKey initiatorKey) zeroNonce
        , ssSentNonce = zeroNonce
        , ssNoiseInitiator = Nothing
        , ssStatus = NotConfirmed
        }
      setTempPacket . rawPacket PacketKind.NoiseHandshake $ NoiseResponse noiseVersion ephPk payload
      return True

-- | Open the answer of the responder, with the DHT key of the peer from our
-- cookie.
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
  ci <- decodeExact cookieLength cookieBytes >>= openCookie cookieKey now
  guard $ ciSenderRealPk ci == ssPeerRealPk ss
  let (initiatorKey, responderKey) = Noise.split s8
  return (ciSenderDhtPk ci, SessionKeys (NoiseCipher initiatorKey responderKey) zeroNonce)

encryptData :: TransportCipher -> Nonce -> PlainText -> CipherText
encryptData (LegacyCipher key) nonce plain = Box.encrypt key nonce plain
encryptData (NoiseCipher key _) nonce (PlainText bytes) =
  -- Never fails: an AEAD result always has its tag.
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

sendTempPacket :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendTempPacket = do
  ss <- get
  forM_ (ssTempPacket ss) $ \pkt -> do
    now <- askTime
    sendPacket (ssPeerNodeInfo ss) pkt
    modify $ \s -> s { ssTempSent = ssTempSent s + 1, ssTempLastSent = Just now }


{-------------------------------------------------------------------------------
 -
 - :: Session Handlers.
 -
 ------------------------------------------------------------------------------}

-- | Keeps no state.
handleCookieRequest :: (Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m)
                    => CombinedKey -> KeyPair -> NodeInfo -> ByteString -> m ()
handleCookieRequest cookieKey ourDhtKp from payload =
  case decodeExact cookieRequestLength payload of
    Nothing -> logWarn "Failed to decode CookieRequest"
    Just (cr :: CookieRequest) -> do
      sharedKey <- getCombinedKey (KeyPair.secretKey ourDhtKp) (crSenderDhtPk cr)
      case Box.decrypt sharedKey (crNonce cr) (crEncryptedMessage cr) >>= Box.decode of
        Nothing -> logWarn "Failed to decrypt CookieRequest"
        Just (cri :: CookieRequestInner) -> do
          now <- askTime
          cookie <- createCookie cookieKey (cookieTime now) (criSenderRealPk cri) (crSenderDhtPk cr)
          nonce <- randomNonce
          let rsi = CookieResponseInner cookie (criEchoId cri)
          sendPacket from $ rawPacket PacketKind.CookieResponse $
            CookieResponse nonce (Box.encrypt sharedKey nonce (Box.encode rsi))

-- | Cookie response, handshake or data packet from the peer.
handlePacket :: SessionMonad m => CombinedKey -> NodeInfo -> Packet ByteString -> m [SessionEvent]
handlePacket cookieKey from (Packet kind payload) = case kind of
  PacketKind.CookieResponse  -> [] <$ handleCookieResponse cookieKey payload
  PacketKind.CryptoHandshake -> handleHandshake cookieKey payload
  PacketKind.NoiseHandshake  -> handleNoiseHandshake cookieKey from payload
  PacketKind.CryptoData      -> handleCryptoData from payload
  _                          -> return []

handleCookieResponse :: SessionMonad m => CombinedKey -> ByteString -> m ()
handleCookieResponse cookieKey payload = do
  ss <- get
  case ssStatus ss of
    CookieRequesting echoId -> do
      dhtSharedKey <- getDhtSharedKey ss
      let decrypted = do
            rs <- decodeExact cookieResponseLength payload
            Box.decrypt dhtSharedKey (rsNonce rs) (rsEncryptedMessage rs) >>= Box.decode
      case decrypted of
        Just rsi | rsiEchoId rsi == echoId ->
          if not (ssNoise ss)
          then do
            createHandshake cookieKey (rsiCookie rsi) >>= setTempPacket
            modify $ \s -> s { ssStatus = HandshakeSent }
          else createNoiseInitiation cookieKey (rsiCookie rsi) >>= mapM_ (\(ni, pkt) -> do
            modify $ \s -> s { ssNoiseInitiator = Just ni, ssStatus = HandshakeSent }
            setTempPacket pkt)
        _ -> logWarn "Invalid CookieResponse"
    _ -> return ()

handleHandshake :: SessionMonad m => CombinedKey -> ByteString -> m [SessionEvent]
handleHandshake cookieKey payload = do
  ss <- get
  -- Once a Noise session is past its handshake, it doesn't accept a legacy one.
  if ssStatus ss == Established || ssMode ss == NoiseOnly || (ssNoise ss && not (awaitsHandshake ss)) then return [] else do
    opened <- openHandshake cookieKey (KeyPair.secretKey $ ssOurRealKeyPair ss) payload
    case opened of
      Just oh | ohPeerRealPk oh == ssPeerRealPk ss ->
        if ohPeerDhtPk oh /= ssPeerDhtPk ss
        then return [SessionDhtPkChanged $ ohPeerDhtPk oh]
        else do
          let fallback = ssNoise ss
          when fallback fallBack
          case ssStatus ss of
            CookieRequesting _ -> createHandshake cookieKey (ohOtherCookie oh) >>= setTempPacket
            -- We may have sent a Noise packet, which the peer ignored.
            _ | fallback       -> createHandshake cookieKey (ohOtherCookie oh) >>= setTempPacket
            _                  -> return ()
          [] <$ takeHandshake oh
      _ -> [] <$ logWarn ("Invalid Handshake in the session with " <> pack (show (ssPeerRealPk ss)))

-- | The peer only has the legacy handshake.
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
      Nothing -> [] <$ logWarn ("Invalid Noise response in the session with " <> pack (show (ssPeerRealPk ss)))
      Just (dhtPk, keys)
        | dhtPk /= ssPeerDhtPk ss -> return [SessionDhtPkChanged dhtPk]
        | otherwise -> [] <$ modify (\s -> s
            { ssKeys = Just keys, ssSentNonce = zeroNonce, ssNoiseInitiator = Nothing, ssStatus = NotConfirmed })
    else case openNoiseInitiation cookieKey (ssOurRealKeyPair ss) now payload of
      Just on | onPeerRealPk on == ssPeerRealPk ss -> adoptNoise from on
      _ -> [] <$ logWarn ("Invalid Noise handshake in the session with " <> pack (show (ssPeerRealPk ss)))

-- | The peer's initiator packet for a session that 'awaitsHandshake' with
-- Noise. Both of us started, so the greater long term key stays the
-- initiator and the other answers.
adoptNoise :: SessionMonad m => NodeInfo -> OpenedNoise -> m [SessionEvent]
adoptNoise from on = do
  ss <- get
  case compare (KeyPair.publicKey $ ssOurRealKeyPair ss) (onPeerRealPk on) of
    EQ -> return []
    GT -> [] <$ modify (\s -> s { ssPeerNodeInfo = from })
    LT
      | onPeerDhtPk on /= ssPeerDhtPk ss -> return [SessionDhtPkChanged $ onPeerDhtPk on]
      | otherwise -> do
          modify $ \s -> s { ssPeerNodeInfo = from }
          [] <$ respondNoise on

awaitsHandshake :: SecureSessionState -> Bool
awaitsHandshake ss = case ssStatus ss of
  CookieRequesting _ -> True
  HandshakeSent      -> True
  _                  -> False

-- | For a session that 'awaitsHandshake', when the handshake came by another
-- route than the session. As in toxcore, keep our session key (the peer may use
-- it already) and answer with our handshake by the route the peer used.
adoptHandshake :: SessionMonad m => CombinedKey -> NodeInfo -> OpenedHandshake -> m ()
adoptHandshake cookieKey from oh = do
  noise <- gets ssNoise
  when noise fallBack
  modify $ \s -> s { ssPeerNodeInfo = from }
  createHandshake cookieKey (ohOtherCookie oh) >>= setTempPacket
  takeHandshake oh

takeHandshake :: SessionMonad m => OpenedHandshake -> m ()
takeHandshake oh = do
  ss <- get
  sharedKey <- getCombinedKey (KeyPair.secretKey $ ssOurSessionKeyPair ss) (ohSessionPk oh)
  modify $ \s -> s { ssKeys = Just $ SessionKeys (LegacyCipher sharedKey) (ohBaseNonce oh), ssStatus = NotConfirmed }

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
              let udp = protocol from == UDP
                  moves = udp || protocol (ssPeerNodeInfo ss) /= UDP
                    || Time.due now udpDirectTimeout (ssLastUdpRecv ss)
                  to = if moves then from else ssPeerNodeInfo ss
                  moved = protocol to /= protocol (ssPeerNodeInfo ss)
              when moved $
                logInfo $ "SecureSession moved to " <> pack (show to)
              modify $ \s -> s { ssKeys = Just keys { skRecvNonce = recvNonce }, ssPeerNodeInfo = to
                               , ssLastUdpRecv = if udp then Just now else ssLastUdpRecv s
                               , ssLastRecv = Just now }
              ([SessionMoved | moved] ++) <$> handleDataContents bufferStart num bytes
    _ -> return []

handleDataContents :: SessionMonad m => Word32 -> Word32 -> ByteString -> m [SessionEvent]
handleDataContents bufferStart num bytes = do
  rel <- gets ssReliability
  case Reliability.clearSentUntil bufferStart rel of
    Nothing -> return []
    Just rel' -> do
      now <- askTime
      -- toxcore only measures round trips with request packets, which name
      -- no packets (and measure nothing) on a link that loses nothing.
      forM_ (Reliability.latestSentBefore bufferStart rel) $ \sent ->
        modify $ \s -> s { ssRtt = min (ssRtt s) (Time.diffTime now sent) }
      modify $ \s -> s { ssReliability = rel' }
      let ident = BS.head bytes
          acked = [ SessionRoom | Reliability.paStart (Reliability.rsSend rel') /= Reliability.paStart (Reliability.rsSend rel) ]
      if ident == packetIdKill then return [SessionKilled] else do
        confirmed <- confirm
        delivered <- dispatch ident
        return $ acked ++ confirmed ++ delivered
  where
    confirm = do
      status <- gets ssStatus
      if status /= NotConfirmed then return [] else do
        logInfo "SecureSession established"
        modify $ \s -> s { ssStatus = Established, ssTempPacket = Nothing }
        return [SessionEstablished]

    dispatch ident
      | ident == Reliability.packetIdRequest = do
          now <- askTime
          s <- get
          let udp = NodeInfo.protocol (ssPeerNodeInfo s) == UDP
              delay = if udp then ssRtt s else tcpResendDelay
          forM_ (Reliability.handleRequest now delay bytes (ssReliability s)) $ \(rel', latest) -> do
            setReliability $ fromMaybe rel' (Reliability.setReceivedEnd num rel')
            forM_ latest $ \sent -> modify $ \s' -> s' { ssRtt = min (ssRtt s') (Time.diffTime now sent) }
          return []
      | isLossless ident = do
          rel <- gets ssReliability
          case Reliability.addReceived num bytes rel of
            Nothing -> return []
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

-- | Sends it with the next nonce.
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

-- | Next lossless packet number.
sendBufferEnd :: SecureSessionState -> Word32
sendBufferEnd = Reliability.paEnd . Reliability.rsSend . ssReliability

-- | The data starts with the packet ID. This returns the packet number, or
-- 'Nothing' if the session isn't established or the send buffer is full. If the
-- link is busy, the packet waits for 'sendUnsent'.
sendLossless :: (MonadState SecureSessionState m, Timed m, Networked m)
             => ByteString -> m (Maybe Word32)
sendLossless bytes = do
  ss <- get
  case Reliability.addSent bytes (ssReliability ss) of
    Just (num, rel) | ssStatus ss == Established -> do
      modify $ \s -> s { ssReliability = rel }
      busy <- linkBusy (ssPeerNodeInfo ss)
      unless busy $ do
        sendDataPacketTo (ssPeerNodeInfo ss) num bytes
        now <- askTime
        modify $ \s -> s { ssReliability = Reliability.markSent now num (ssReliability s) }
      return $ Just num
    _ -> return Nothing

-- | The data starts with the packet ID. It is dropped if the session isn't
-- established or the link is busy.
sendLossy :: (MonadState SecureSessionState m, Timed m, Networked m) => ByteString -> m Bool
sendLossy bytes = do
  ss <- get
  busy <- linkBusy (ssPeerNodeInfo ss)
  case BS.uncons bytes of
    Just (ident, _)
      | isLossy ident && BS.length bytes <= Reliability.maxCryptoDataSize
      && ssStatus ss == Established && not busy -> do
          sendDataPacket (sendBufferEnd ss) bytes
          return True
    _ -> return False

-- | Send data that counts against congestion control (e.g. file data). This
-- sends even with no budget left, because callers check 'freeSendSlots' first.
sendCongested :: (MonadState SecureSessionState m, Timed m, Networked m)
              => ByteString -> m (Maybe Word32)
sendCongested bytes = do
  sent <- sendLossless bytes
  forM_ sent $ \_ -> modify $ \s -> s { ssCongestion = Stream.sentNew (ssCongestion s) }
  return sent

-- | Congestion controlled packets we may still queue.
freeSendSlots :: SecureSessionState -> Int
freeSendSlots ss =
  min (Stream.ccPacketsLeft $ ssCongestion ss) (fromIntegral Reliability.bufferSize - sendQueueLength ss)

sendQueueLength :: SecureSessionState -> Int
sendQueueLength = fromIntegral . Reliability.arrayLength . Reliability.rsSend . ssReliability

-- | The number of lossless packets in the session, in both directions.
packetsHeld :: SecureSessionState -> Int
packetsHeld ss = sendQueueLength ss + fromIntegral (Reliability.arrayLength . Reliability.rsRecv $ ssReliability ss)

maxPacketsHeld :: Int
maxPacketsHeld = 2 * fromIntegral Reliability.bufferSize

-- | Take at most this many lossless packets, in the order they were sent. The
-- others wait here while the client is behind.
takeLossless :: MonadState SecureSessionState m => Int -> m [ByteString]
takeLossless n = state $ \ss ->
  let (taken, rel) = Reliability.takeReceived n (ssReliability ss)
  in (taken, ss { ssReliability = rel })

losslessReady :: SecureSessionState -> Bool
losslessReady = Reliability.receivedReady . ssReliability

isDelivered :: Word32 -> SecureSessionState -> Bool
isDelivered num ss = num - Reliability.paStart send >= Reliability.arrayLength send
  where
    send = Reliability.rsSend (ssReliability ss)

sendKill :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendKill = do
  ss <- get
  sendDataPacket (sendBufferEnd ss) (BS.singleton packetIdKill)

sendRequest :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendRequest = do
  ss <- get
  now <- askTime
  sendDataPacket (sendBufferEnd ss) $ Reliability.requestPacket Reliability.maxCryptoDataSize (ssReliability ss)
  modify $ \s -> s { ssLastRequestSent = Just now }

-- | Lossless packets that waited for the link, or that the peer asked for
-- again, as many as congestion control and the link allow.
sendUnsent :: (MonadState SecureSessionState m, Timed m, Networked m) => m ()
sendUnsent = do
  budget <- gets (Stream.resendBudget . ssCongestion)
  unsent <- gets (take budget . Reliability.unsentPackets . ssReliability)
  sent <- go unsent
  now <- askTime
  -- toxcore doesn't count a turn with no budget at all.
  when (budget > 0) $ modify $ \s -> s { ssCongestion = Stream.resent now sent (ssCongestion s) }
  where
    go [] = return (0 :: Int)
    go ((num, bytes) : rest) = do
      busy <- gets ssPeerNodeInfo >>= linkBusy
      if busy then return 0 else do
        sendDataPacket num bytes
        now <- askTime
        modify $ \s -> s { ssReliability = Reliability.markSent now num (ssReliability s) }
        (+ 1) <$> go rest

-- | How fast packets arrive, and (once established) how fast we may send.
-- It stops sampling while it rests, and counts from when that ends.
updateRecvRate :: MonadState SecureSessionState m => Timestamp -> m ()
updateRecvRate now = modify $ \s -> case ssCounterSince s of
  Just since | Time.addTime since packetCounterInterval > now -> s
  Just since -> rest $ sampled s
    { ssRecvRate = fromIntegral (ssPacketCounter s) * 1000 / millis (Time.diffTime now since)
    , ssPacketCounter = 0
    , ssCounterSince = Just now
    }
  Nothing | resting now s -> s
  Nothing -> s { ssCounterSince = Just now }
  where
    rest s = if resting now s then s { ssCounterSince = Nothing } else s
    millis d = max 1 (fromIntegral (Time.toMilliseconds d))
    sampled s
      | ssStatus s /= Established = s
      | otherwise = s { ssCongestion = Stream.sample (ssRtt s) (sendQueueLength s) (justDirect s) now (ssCongestion s) }
    justDirect s = NodeInfo.protocol (ssPeerNodeInfo s) == UDP
      && not (Time.due now Stream.congestionTimeout (ssLastTcpSent s))

-- | While data comes in fast, toxcore asks for missing packets (which also
-- tells the sender what arrived) as often as every 50 ms.
requestInterval :: SecureSessionState -> TimeDiff
requestInterval ss
  | ssStatus ss /= Established || rate <= minPacketRate = sendPacketInterval
  | otherwise = Time.milliseconds . round . max counterMs . min sendMs $ min byBacklog byRate
  where
    rate = ssRecvRate ss
    backlog = fromIntegral . Reliability.arrayLength . Reliability.rsRecv $ ssReliability ss
    counterMs = fromIntegral $ Time.toMilliseconds packetCounterInterval
    sendMs = fromIntegral $ Time.toMilliseconds sendPacketInterval
    byBacklog = requestCompareConstant / ((backlog + 1) / (rate + 1)) :: Double
    byRate = (minPacketRate / rate) * sendMs + counterMs

-- | True if no packets arrived in the last sample or since, none are waiting to
-- be sent, and congestion control is idle. If so, sampling would change
-- nothing.
resting :: Timestamp -> SecureSessionState -> Bool
resting now ss =
  ssPacketCounter ss == 0 && ssRecvRate ss == 0 && Set.null (Reliability.rsUnsent $ ssReliability ss)
    && (ssStatus ss /= Established || Stream.resting (sendQueueLength ss) now (ssCongestion ss))

-- | We haven't told the peer yet which packets we have from it (or that we have
-- its handshake), or how many we sent.
untold :: SecureSessionState -> Bool
untold ss = case ssStatus ss of
  NotConfirmed -> True
  Established ->
    Reliability.paStart recv /= ssAckSent ss || Reliability.arrayLength recv > 0
      || Reliability.arrayLength (Reliability.rsSend rel) > 0
  _ -> False
  where
    rel = ssReliability ss
    recv = Reliability.rsRecv rel

-- | A request tells the peer what it doesn't know yet, at most every
-- 'requestInterval'. Over UDP, we send one every 'keepaliveInterval' anyway.
requestDue :: Timestamp -> SecureSessionState -> Maybe Timestamp
requestDue now ss = fmap minimum . nonEmpty . catMaybes $
  [ after (requestInterval ss) (ssLastRequestSent ss) <$ guard (untold ss)
  , after keepaliveInterval (ssLastUdpSent ss) <$ guard (ssStatus ss == Established && protocol (ssPeerNodeInfo ss) == UDP)
  ]
  where
    after interval = maybe now (`Time.addTime` interval)

-- | When 'maintainSession' next has a cookie request or handshake to send
-- again, a request to send or a sample to take.
nextDue :: Timestamp -> SecureSessionState -> Maybe Timestamp
nextDue now ss = fmap minimum . nonEmpty . catMaybes $
  [ maybe now (`Time.addTime` sendPacketInterval) (ssTempLastSent ss) <$ guard (ssStatus ss /= Established && isJust (ssTempPacket ss))
  , requestDue now ss
  , maybe (now <$ guard (not $ resting now ss)) (Just . (`Time.addTime` packetCounterInterval)) (ssCounterSince ss)
  ]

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
    updateRecvRate now
    requesting <- gets (maybe False (<= now) . requestDue now)
    when requesting sendRequest
    if ssStatus ss /= Established then return [] else do
      before <- gets (Stream.ccPacketsLeft . ssCongestion)
      modify $ \s -> s { ssCongestion = Stream.refill now (ssCongestion s) }
      after <- gets (Stream.ccPacketsLeft . ssCongestion)
      sendUnsent
      return [ SessionRoom | after > before ]
\end{code}
