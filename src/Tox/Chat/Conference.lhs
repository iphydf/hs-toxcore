\chapter{Conference}

Conferences in Tox work by temporarily adding some peers present in the
conference as temporary \texttt{friend\_connection} friends, that are
deleted when the conference is exited.

Each peer in the conference is identified by their real long term public key.
Peers also transmit their DHT public keys to each other via the conference in
order to speed up the connection by making it unnecessary for the peers to find
each other's DHT public keys with the onion, as would happen had they added each
other as normal friends.

The upside of using \texttt{friend\_connection} is that conferences do not have
to deal with things like hole punching, peers only on TCP or other low level
networking things.  The downside however is that every single peer knows each
other's real long term public key and DHT public key, meaning that these
conferences should only be used between friends.

Each peer adds a \texttt{friend\_connection} for each of up to 4 other peers in
the conference. If the conference has 5 participants or fewer, each of the
peers will therefore have each of the others added to their list of friend
connections, and a peer wishing to send a message to the conference may
communicate it directly to the other peers. When there are more than 5 peers,
messages are relayed along friend connections.

Since the maximum number of peers per conference that will be connected to with
friend connections is 4, if the peers in the conference are arranged in a circle
and each peer connects to the 2 peers that are closest to the right of them and
the 2 peers that are closest to the left of them, then the peers should form a
well-connected circle of peers.

Conferences in toxcore do this by subtracting the real long term public key of
the peer with all the others in the conference (our PK - other peer PK), using
modular arithmetic, and finding the two peers for which the result of this
operation is the smallest. The operation is then inversed (other peer PK - our
PK) and this operation is done again with all the public keys of the peers in
the conference. The 2 peers for which the result is again the smallest are
picked.

This gives 4 peers that are then added as a friend connection and associated to
the conference.  If every peer in the conference does this, they will form a
circle of perfectly connected peers.

Once the peers are connected to each other in a circle they relay each other's
messages.  Every time a peer leaves the conference or a new peer joins, each
member of the chat will recalculate the peers they should connect to.

To join a conference, a peer must first be invited to it by their friend.  To
make a conference the peer will first create a conference and then invite people
to this conference.  Once their friends are in the conference, those friends can
invite their other friends to the chat, and so on.

To create a conference, a peer generates a random 32 byte id that is used to
uniquely identify the conference.  32 bytes is enough so that when randomly
generated with a secure random number generator every conference ever created
will have a different id.  The goal of this 32 byte id is so that peers have a
way of identifying each conference, so that they can prevent themselves from
joining a conference twice for example.

The conference will also have an unsigned 1 byte type.  This type indicates what
kind of conference the conference is. The current types are:

\begin{tabular}{l|l}
  Type number       & Type \\
  \hline
  \texttt{0}        & text \\
  \texttt{1}        & audio \\
\end{tabular}

Text conferences are text only, while audio indicates that the conference
supports sending audio to it as well as text.

The conference will also be identified by a unique unsigned 2 byte integer,
which in toxcore corresponds to the index of the conference in the array it is
being stored in.  Every conference in the current instance must have a
different number.  This number is used by conference peers that are directly
connected to us to tell us which packets are for which conference.  Every
conference packet contains a 2 byte conference number.  Putting a 32 byte
conference id in each packet would increase bandwidth waste by a lot, and this
is the reason why conference numbers are used instead.

The conference number should be the same after a restart.  An invite packet
contains it, and a friend who accepts the invite later uses it for all packets
about the conference.  If another conference has this number now, they arrive in
the wrong conference.  We use the first 2 bytes of the 32 byte conference id as
a big endian number.  If another conference already has this number, we use the
next free one.  Toxcore uses the index in the array, which changes if the peer
left one of their conferences before the restart.

When creating a new conference, the peer will add themselves as a conference
peer with a peer number of 0 and their own long term public key and DHT public
key.

Invite packets:

Invite packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x60) \\
  \texttt{1}         & \texttt{uint8\_t} (0x00) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{33}        & Conference identifier \\
\end{tabular}

Accept Invite packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x60) \\
  \texttt{1}         & \texttt{uint8\_t} (0x01) \\
  \texttt{2}         & \texttt{uint16\_t} conference number (local) \\
  \texttt{2}         & \texttt{uint16\_t} conference number to join \\
  \texttt{33}        & Conference identifier \\
\end{tabular}

Member Information packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x60) \\
  \texttt{1}         & \texttt{uint8\_t} (0x02) \\
  \texttt{2}         & \texttt{uint16\_t} conference number (local) \\
  \texttt{2}         & \texttt{uint16\_t} conference number to join \\
  \texttt{33}        & Conference identifier \\
  \texttt{2}         & \texttt{uint16\_t} peer number \\
\end{tabular}

A conference identifier consists of a 1-byte type and a 32-byte id concatenated:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} type \\
  \texttt{32}        & \texttt{uint8\_t} conference id \\
\end{tabular}

To invite a friend to a conference, an invite packet is sent to the friend.
These packets are sent using Messenger (if you look at the Messenger packet id
section, all the conference packet ids are in there).  Note that all numbers
here, like all numbers sent using Tox packets, are sent in big endian format.

The conference number is as explained above, the number used to uniquely
identify the conference instance from all the other conference instances the
peer has.  It is sent in the invite packet because it is needed by the friend
in order to send back conference related packets.

What follows is the 33 byte conference identifier.

To refuse the invite, the friend receiving it will simply ignore and discard
it.

To accept the invite, the friend will create their own conference instance with
the 1 byte type and 32 byte conference id sent in the request, and send an
invite accept packet back.  The friend will also add the peer who sent the
invite as a conference connection, and mark the connection as introducing the
friend.

If the friend being invited is already in the conference, they will respond
with a member information packet, add the peer who sent the invite as a
conference connection, and mark the connection as introducing both the friend
and the peer who sent the invite.

The first conference number in the invite accept packet is the conference
number of the conference the invited friend just created.  The second
conference number is the conference number that was sent in the invite request.
What follows is the 33 byte conference identifier which was sent in the invite
request. The member information packet is the same, but includes also the
current peer number of the invited friend.

When a peer receives an invite accept packet they will check if the conference
identifier sent back corresponds to the conference identifier of the conference
with the conference number also sent back.  If so, a new peer number will be
generated for the peer that sent the invite accept packet.  Then the peer with
their generated peer number, their long term public key and their DHT public
key will be added to the peer list of the conference.  A new peer message
packet will also be sent to tell everyone in the conference about the new peer.
The peer will also be added as a conference connection, and the connection will
be marked as introducing the peer.  The new peer is sent the list of peers and
the title, as if they had sent a peer query packet (see below).

When a peer receives a member information packet they proceed as with an
invite accept packet, but use the peer number in the packet rather than
generating a new one, and mark the new connection as also introducing the peer
receiving the member information packet.

The invite accept packet or the list of peers may get lost if the friend goes
offline.  If the invited peer still doesn't know their own peer number when the
friend is online again, they send the invite accept packet again.  Until they
know it, they also accept other invites to the same conference, because the first
friend may be gone.

Peer numbers are used to uniquely identify each peer in the conference.  They
are used in conference message packets so that peers receiving them can know
who or which conference peer sent them.  As conference message packets are
relayed, they must contain something that is used by others to identify the
sender. Since putting a 32 byte public key in each packet would be wasteful, a
2 byte peer number is used instead.  Each peer in the conference has a unique
peer number. Toxcore generates each peer number randomly but makes sure newly
generated peer numbers are not equal to current ones already used by other
peers in the conference. If two peers join the conference from two
different endpoints there is a small possibility that both will be given the
same peer number, but the probability of this occurring is low enough in
practice that it is not an issue.

Peer online packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x61) \\
  \texttt{2}         & \texttt{uint16\_t} conference number (local) \\
  \texttt{33}        & Conference identifier \\
\end{tabular}

Peer introduced packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x62) \\
  \texttt{2}         & \texttt{uint16\_t} conference number (local) \\
  \texttt{1}         & \texttt{uint8\_t} (0x01) \\
\end{tabular}

\begin{code}
{-# LANGUAGE FlexibleContexts  #-}
{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE MultiWayIf        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
module Tox.Chat.Conference where

import           Control.Applicative              ((<|>))
import           Control.Monad                    (forM, forM_, guard, unless,
                                                   void, when)
import qualified Crypto.Saltine.Class             as Sodium
import qualified Data.Binary                      as Binary
import           Data.Binary.Get                  (Get, getWord16be,
                                                   getWord32be, getWord8,
                                                   runGet)
import           Data.Binary.Put                  (putWord16be, putWord32be,
                                                   runPut)
import           Data.Bits                        (shiftL, (.|.))
import           Data.ByteString                  (ByteString)
import qualified Data.ByteString                  as BS
import qualified Data.ByteString.Lazy             as LBS
import           Data.List                        (find, foldl', sortOn)
import           Data.List.NonEmpty               (nonEmpty)
import           Data.Map                         (Map)
import qualified Data.Map                         as Map
import           Data.Maybe                       (isJust, isNothing,
                                                   listToMaybe, maybeToList)
import           Data.Ord                         (Down (..))
import           Data.Set                         (Set)
import qualified Data.Set                         as Set
import           Data.Word                        (Word16, Word32, Word64,
                                                   Word8)

import qualified Data.Text                        as Text
import           Tox.Core.MessageType             (MessageType (..))
import qualified Tox.Core.Schedule                as Schedule
import           Tox.Core.Schedule                (Schedule)
import           Tox.Core.Size                    (Size (..))
import qualified Tox.Core.Time                    as Time
import           Tox.Core.Time                    (TimeDiff, Timestamp)
import           Tox.Core.Timed                   (Timed (..))
import           Tox.Crypto.Core.Key              (PublicKey)
import qualified Tox.Crypto.Core.KeyPair          as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes (randomBytes, randomInteger,
                                                   randomWord16)
import           Tox.Network.Core.Encoding        (runGetRest)
import qualified Tox.Persistence.Conferences      as PC
import qualified Tox.Session.Connection           as Connection
import           Tox.Session.Connection           (ConnectionEvent (..))


{-------------------------------------------------------------------------------
 -
 - :: Packets.
 -
 ------------------------------------------------------------------------------}

packetIdInvite, packetIdOnline, packetIdDirect, packetIdMessage, packetIdRejoin, packetIdLossyMessage :: Word8
packetIdInvite       = 0x60
packetIdOnline       = 0x61
packetIdDirect       = 0x62
packetIdMessage      = 0x63
packetIdRejoin       = 0x64
packetIdLossyMessage = 0xc7

packetIds :: [Word8]
packetIds = [packetIdInvite, packetIdOnline, packetIdDirect, packetIdMessage, packetIdRejoin]

inviteId, inviteAcceptId, inviteMemberId :: Word8
inviteId       = 0
inviteAcceptId = 1
inviteMemberId = 2

peerIntroducedId, peerQueryId, peerResponseId, peerTitleId :: Word8
peerIntroducedId = 1
peerQueryId      = 8
peerResponseId   = 9
peerTitleId      = 10

messagePing, messageNewPeer, messageKillPeer, messageFreezePeer, messageName,
  messageTitle, messageChat, messageAction :: Word8
messagePing       = 0
messageNewPeer    = 16
messageKillPeer   = 17
messageFreezePeer = 18
messageName       = 48
messageTitle      = 49
messageChat       = 64
messageAction     = 65

typeText, typeAv :: Word8
typeText = 0
typeAv   = 1

conferenceIdLength, desiredClosest, maxConnections, maxMessageInfos, maxPeers, maxFrozen, maxLeft, maxRejoining,
  maxNameLength :: Int
conferenceIdLength   = 32
desiredClosest  = 4
maxConnections  = 16
maxMessageInfos = 8
maxPeers        = 1024
maxFrozen       = 128
maxLeft         = 64
maxRejoining    = 64
maxNameLength   = 128

maxLossyInfos :: Word16
maxLossyInfos = 256

-- | Friend connection packet minus our headers.
maxMessageData :: Int
maxMessageData = Connection.maxFriendData - (1 + 2 + 2 + 4 + 1)

pingInterval, freezeTimeout, peerQueryInterval, titleTimeout :: TimeDiff
pingInterval      = Time.seconds 20
freezeTimeout     = Time.seconds 60
peerQueryInterval = Time.seconds 1
titleTimeout      = Time.seconds 10

word16 :: Word16 -> ByteString
word16 = LBS.toStrict . runPut . putWord16be

word32 :: Word32 -> ByteString
word32 = LBS.toStrict . runPut . putWord32be

getW16 :: ByteString -> Word16
getW16 = runGet getWord16be . LBS.fromStrict . BS.take 2

getW32 :: ByteString -> Word32
getW32 = runGet getWord32be . LBS.fromStrict . BS.take 4

keyBytes :: PublicKey -> ByteString
keyBytes = Sodium.encode

decodeKey :: ByteString -> Maybe PublicKey
decodeKey = Sodium.decode

-- | Peer number, real key and DHT key, as in peer lists and new peer
-- messages.
getPeerKeys :: Get (Word16, PublicKey, PublicKey)
getPeerKeys = (,,) <$> getWord16be <*> Binary.get <*> Binary.get


{-------------------------------------------------------------------------------
 -
 - :: State.
 -
 ------------------------------------------------------------------------------}

type ConferenceNumber = Word16
type PeerNumber = Word16

-- | We keep a connection to a peer for these reasons.
data Reason = Closest | Introducing | Introducer
  deriving (Eq, Ord, Show)

data ConferenceConn = ConferenceConn
  { ccOnline           :: Bool
  , ccConferenceNumber :: ConferenceNumber -- ^ Peer's number for the conference, once online.
  , ccReasons          :: Set Reason
  , ccLastPeerQuery    :: Maybe Timestamp
  } deriving (Eq, Show)

data Peer = Peer
  { peerRealPk      :: PublicKey
  , peerDhtPk       :: PublicKey
  , peerDhtUpdated  :: Bool
  , peerName        :: ByteString
  , peerNameUpdated :: Bool -- ^ The peer itself told us its name since it was last frozen.
  , peerLastActive  :: Timestamp
  , peerSeen        :: [(Word32, Word8)] -- ^ Recent message numbers and IDs, newest first.
  , peerLossySeen   :: [Word16] -- ^ Recent lossy message numbers, newest first.
  } deriving (Eq, Show)

data Conference = Conference
  { cfType          :: Word8
  , cfId            :: ByteString
  , cfAnswered      :: Maybe (PublicKey, ByteString)
    -- ^ The friend and the cookie of the newest invite until we are connected.
    -- We answer it again if the friend comes back.
  , cfConnected     :: Bool        -- ^ We know our peer number.
  , cfSelf          :: PeerNumber
  , cfPeers         :: Map PeerNumber Peer -- ^ Including us.
  , cfFrozen        :: Map PeerNumber Peer
  , cfLeft          :: [(PeerNumber, (Maybe PublicKey, Word32))]
    -- ^ The numbers of peers that left, the keys that we knew, and their last message
    -- numbers. The newest one is first. Others may still send them to us.
  , cfTitle         :: ByteString
  , cfTitleBefore   :: ByteString  -- ^ The title before the last change.
  , cfTitleFresh    :: Bool
    -- ^ We don't know a newer title. Others can change it without us once we
    -- are alone.
  , cfTitleAt       :: Maybe Timestamp
    -- ^ When we last sent the title or heard that it changed. A peer that was
    -- silent since then can have missed it.
  , cfTitleDue      :: Maybe Timestamp -- ^ When to send the title again.
  , cfTitleOurs     :: Bool        -- ^ Nobody else sent a title after us.
  , cfTitleCrossed  :: Bool
    -- ^ Another title replaced the one that we sent. Send the title again, even
    -- if more titles arrive first.
  , cfConns         :: Map PublicKey ConferenceConn -- ^ By the peer's real key.
  , cfRecalled      :: Maybe (Timestamp, Set PublicKey)
    -- ^ Try these old neighbours after an outage or a restart. They expect us
    -- until this time.
  , cfMessageNumber :: Word32
  , cfLossyNumber   :: Word16      -- ^ We don't send lossy messages, but we have to save this.
  , cfLastPing      :: Maybe Timestamp -- ^ The next ping is due at once if there is none.
  , cfReconnect     :: Bool        -- ^ Its peers or connections changed since we picked the closest.
  } deriving (Eq, Show)

-- | Create an unconnected conference with no peers.
emptyConference :: Word8 -> ByteString -> Conference
emptyConference ty ident = Conference
  { cfType          = ty
  , cfId            = ident
  , cfAnswered      = Nothing
  , cfConnected     = False
  , cfSelf          = 0
  , cfPeers         = Map.empty
  , cfFrozen        = Map.empty
  , cfLeft          = []
  , cfTitle         = ""
  , cfTitleBefore   = ""
  , cfTitleFresh    = False
  , cfTitleAt       = Nothing
  , cfTitleDue      = Nothing
  , cfTitleOurs     = False
  , cfTitleCrossed  = False
  , cfConns         = Map.empty
  , cfRecalled      = Nothing
  , cfMessageNumber = 0
  , cfLossyNumber   = 0
  , cfLastPing      = Nothing
  , cfReconnect     = False
  }

-- | A new peer: DHT key and name not sent on yet, and nothing seen from it.
newPeer :: PublicKey -> PublicKey -> ByteString -> Timestamp -> Peer
newPeer realPk dhtPk name now = Peer
  { peerRealPk      = realPk
  , peerDhtPk       = dhtPk
  , peerDhtUpdated  = False
  , peerName        = name
  , peerNameUpdated = False
  , peerLastActive  = now
  , peerSeen        = []
  , peerLossySeen   = []
  }

data Conferences = Conferences
  { conferences    :: Map ConferenceNumber Conference
  , conferenceJobs :: Schedule ConferenceNumber -- ^ When each next needs us.
  , rejoining      :: Set (PublicKey, ByteString)
    -- ^ Online friends that want to rejoin, and the identifier of a conference
    -- that we aren't in.
  }

emptyConferences :: Conferences
emptyConferences = Conferences Map.empty Schedule.empty Set.empty

data ConferenceEvent
  = ConferenceInvited PublicKey Word8 ByteString -- ^ Friend, type, and the cookie to join.
  | ConferenceConnected ConferenceNumber
  | ConferenceMessage ConferenceNumber PeerNumber MessageType ByteString
  | ConferenceTitle ConferenceNumber (Maybe PeerNumber) ByteString
  | ConferencePeerName ConferenceNumber PeerNumber ByteString
  | ConferencePeerListChanged ConferenceNumber
  deriving (Eq, Show)

-- | Conferences operate over friend connections. The messenger provides friend
-- status, online state and the local user name.
class Connection.ConnectionMonad m => ConferenceMonad m where
  getConferences :: m Conferences
  putConferences :: Conferences -> m ()
  isFriend       :: PublicKey -> m Bool
  friendOnline   :: PublicKey -> m Bool
  selfName       :: m ByteString

getConference :: ConferenceMonad m => ConferenceNumber -> m (Maybe Conference)
getConference g = Map.lookup g . conferences <$> getConferences

modifyConference :: ConferenceMonad m => ConferenceNumber -> (Conference -> Conference) -> m ()
modifyConference g f = getConference g >>= mapM_ (setConference g . Just . f)

-- | The only way to change 'conferences', so 'conferenceJobs' stays in step.
setConference :: ConferenceMonad m => ConferenceNumber -> Maybe Conference -> m ()
setConference g new = do
  now <- askTime
  cs <- getConferences
  let old = Map.lookup g (conferences cs)
      new' = (\c -> c { cfReconnect = cfReconnect c || maybe True (moved c) old }) <$> new
      moved c c' = links c /= links c'
      links c = (peerDhtPk <$> cfPeers c, Map.keysSet (cfConns c), cfRecalled c)
  putConferences cs
    { conferences = Map.alter (const new') g (conferences cs)
    , conferenceJobs = maybe (Schedule.cancel g) (`Schedule.at` g) (conferenceDue now =<< new') (conferenceJobs cs)
    }

conferenceDue :: Timestamp -> Conference -> Maybe Timestamp
conferenceDue now c
  | not (cfConnected c) = Nothing
  | cfReconnect c = Just now
  | otherwise = fmap minimum . nonEmpty $
      [ Time.addTime (peerLastActive p) freezeTimeout | (n, p) <- Map.toList (cfPeers c), n /= cfSelf c ]
        ++ maybeToList (fst <$> cfRecalled c)
        ++ (guard (not (null (onlineConns c))) *> (pingDue : maybeToList (cfTitleDue c)))
  where pingDue = maybe now (`Time.addTime` pingInterval) (cfLastPing c)

findConference :: ConferenceMonad m => Word8 -> ByteString -> m (Maybe ConferenceNumber)
findConference ty gid = do
  cs <- conferences <$> getConferences
  return $ fst <$> find (\(_, c) -> cfType c == ty && cfId c == gid) (Map.toList cs)

ourKeys :: ConferenceMonad m => m (PublicKey, PublicKey)
ourKeys = Connection.getsConn $ \cm ->
  (KeyPair.publicKey $ Connection.ourRealKeys cm, KeyPair.publicKey $ Connection.ourDhtKeys cm)

identifier :: Conference -> ByteString
identifier c = BS.cons (cfType c) (cfId c)

onlineConns :: Conference -> [(PublicKey, ConferenceConn)]
onlineConns = filter (ccOnline . snd) . Map.toList . cfConns

-- | Active and frozen peers.
knownPeers :: Conference -> Map PeerNumber Peer
knownPeers c = cfPeers c <> cfFrozen c

findPeer :: PublicKey -> Conference -> Maybe (PeerNumber, Peer)
findPeer pk = find ((== pk) . peerRealPk . snd) . Map.toList . knownPeers

-- | Check if a peer left with this number. Peers that come back get a new one.
hasLeft :: PeerNumber -> PublicKey -> Conference -> Bool
hasLeft n pk = maybe False (all (== pk) . fst) . lookup n . cfLeft

-- | A peer that left is back with its old number.
forgetLeft :: PeerNumber -> Conference -> Conference
forgetLeft n c = c { cfLeft = filter ((/= n) . fst) (cfLeft c) }
\end{code}

For a conference connection to work, both peers in the conference must be
attempting to connect directly to each other.

Conference connections are established when both peers who want to connect to
each other either create a new friend connection to connect to each other or
reuse an existing friend connection that connects them together (if they are
friends or already are connected together because of another conference).

As soon as the connection to the other peer is opened, a peer online packet is
sent to the peer.  The goal of the online packet is to tell the peer that we
want to establish the conference connection with them and tell them the
conference number of our conference instance.  The peer online packet contains
the conference number and the 33 byte conference identifier.  The conference
number is the conference number the peer has for the conference with the
conference id sent in the packet.

When both sides send an online packet to the other peer, a connection is
established.

When an online packet is received from a peer, if the connection to the peer is
already established (an online packet has been already received), or if there
is no conference connection to that peer being established, the packet is
dropped. Otherwise, the conference number to communicate with the conference
via the peer is saved, the connection is considered established, and an online
packet is sent back to the peer. A ping message is sent to the conference. If
this is the first conference connection to that conference we establish, or the
connection is marked as introducing us, we send a peer query packet back to the
peer.  This is so we can get the list of peers from the conference. If the
connection is marked as introducing the peer, we send a new peer message to the
conference announcing the peer, and a name message reannouncing our name.  We
also send the list of peers and the title to the peer.

The peer can only answer the peer query packet once they have our online packet.
Toxcore sends the peer query packet first, so it may not get an answer.  This is
why the list of peers is also sent without a query.

A conference connection can be marked as introducing one or both of the peers
it connects, to indicate that the connection should be maintained until that
peer is well connected to the conference. A peer maintains a conference
connection to a second peer as long as the second peer is one of the four
closest peers in the conference to the first, or the connection is marked as
introducing a peer who still requires the connection. A peer requires a
conference connection to a second peer which introduces the first peer until
the first peer has more than 4 conference connections and receives a message
from the second peer via a different conference connection, or until the
connection goes offline. In the first case, the first peer then sends a peer
introduced packet to the second peer to indicate that they no longer require the
connection.

A peer has at most 16 conference connections per conference. If they need
another one, they close one to a peer that is not one of the four closest.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Connections.
 -
 ------------------------------------------------------------------------------}

addConn :: ConferenceMonad m => ConferenceNumber -> PublicKey -> PublicKey -> Reason -> m ()
addConn g realPk dhtPk reason = getConference g >>= mapM_ (\c -> do
  (ours, _) <- ourKeys
  known <- Connection.getsConn (Map.member realPk . Connection.friends)
  unless (realPk == ours) $ do
    when (Map.notMember realPk (cfConns c) && Map.size (cfConns c) >= maxConnections) $
      mapM_ (dropConn g) (leastNeeded c)
    unless known $ do
      Connection.addFriend realPk
      void $ Connection.setFriendDhtPk realPk dhtPk
    let conn = Map.findWithDefault (ConferenceConn False 0 Set.empty Nothing) realPk (cfConns c)
    modifyConference g $ \c' ->
      c' { cfConns = Map.insert realPk conn { ccReasons = Set.insert reason (ccReasons conn) } (cfConns c') }
    online <- isFriendConnected realPk
    when (online && not (ccOnline conn) && Map.notMember realPk (cfConns c)) $ sendOnline realPk g c)

-- | Find a connection that we can drop to make room. This is never one to a
-- closest peer. We prefer one that is down, and then the one that got the list
-- of peers first.
leastNeeded :: Conference -> Maybe PublicKey
leastNeeded c = listToMaybe . map fst . sortOn (\(_, conn) -> (ccOnline conn, ccLastPeerQuery conn))
  . filter (Set.notMember Closest . ccReasons . snd) . Map.toList $ cfConns c

isFriendConnected :: ConferenceMonad m => PublicKey -> m Bool
isFriendConnected pk = Connection.getsConn (maybe False Connection.fcOnline . Map.lookup pk . Connection.friends)

removeReason :: ConferenceMonad m => ConferenceNumber -> PublicKey -> Reason -> m ()
removeReason g pk reason = getConference g >>= mapM_ (\c -> forM_ (Map.lookup pk (cfConns c)) $ \conn ->
  when (Set.member reason (ccReasons conn)) $ do
    let reasons = Set.delete reason (ccReasons conn)
    when (reason == Introducer && ccOnline conn) $
      sendDirect pk (ccConferenceNumber conn) (BS.singleton peerIntroducedId)
    if Set.null reasons
      then dropConn g pk
      else modifyConference g $ \c' -> c' { cfConns = Map.insert pk conn { ccReasons = reasons } (cfConns c') })

dropConn :: ConferenceMonad m => ConferenceNumber -> PublicKey -> m ()
dropConn g pk = do
  modifyConference g $ \c -> c { cfConns = Map.delete pk (cfConns c) }
  releaseFriendConnection pk

releaseFriendConnection :: ConferenceMonad m => PublicKey -> m ()
releaseFriendConnection pk = do
  friend <- isFriend pk
  used <- any (Map.member pk . cfConns) . Map.elems . conferences <$> getConferences
  unless (friend || used) $ Connection.removeFriend pk


{-------------------------------------------------------------------------------
 -
 - :: Sending.
 -
 ------------------------------------------------------------------------------}

sendOnline :: ConferenceMonad m => PublicKey -> ConferenceNumber -> Conference -> m ()
sendOnline pk g c = void . Connection.sendFriendData pk $ BS.cons packetIdOnline (word16 g) <> identifier c

sendDirect :: ConferenceMonad m => PublicKey -> ConferenceNumber -> ByteString -> m ()
sendDirect pk theirs = void . Connection.sendFriendData pk . (BS.cons packetIdDirect (word16 theirs) <>)

sendPeerQuery :: ConferenceMonad m => PublicKey -> ConferenceNumber -> m ()
sendPeerQuery pk theirs = sendDirect pk theirs (BS.singleton peerQueryId)

relay :: ConferenceMonad m => Conference -> Maybe PublicKey -> ByteString -> m Int
relay c except payload = do
  sent <- forM [ (pk, conn) | (pk, conn) <- onlineConns c, Just pk /= except ] $ \(pk, conn) ->
    Connection.sendFriendData pk (BS.cons packetIdMessage (word16 $ ccConferenceNumber conn) <> payload)
  return . length $ filter id sent

-- | Broadcast a conference message and return the recipient count.
sendMessage :: ConferenceMonad m => ConferenceNumber -> Word8 -> ByteString -> m Int
sendMessage g ident bytes = getConference g >>= \case
  Just c | cfConnected c, BS.length bytes <= maxMessageData, not (null $ onlineConns c) -> do
    let number = if cfMessageNumber c + 1 == 0 then 1 else cfMessageNumber c + 1
    modifyConference g $ \c' -> c' { cfMessageNumber = number }
    relay c Nothing $ word16 (cfSelf c) <> word32 number <> BS.singleton ident <> bytes
  _ -> return 0

sendNewPeer :: ConferenceMonad m => ConferenceNumber -> PeerNumber -> PublicKey -> PublicKey -> m ()
sendNewPeer g n realPk dhtPk = void $ sendMessage g messageNewPeer (word16 n <> keyBytes realPk <> keyBytes dhtPk)

-- | Send the list of peers and the title, but not more often than once per
-- second. If we aren't sure about the title, only newcomers get it. toxcore
-- believes us even if it has a newer one.
sendPeers :: ConferenceMonad m => ConferenceNumber -> PublicKey -> Bool -> m ()
sendPeers g pk newcomer = getConference g >>= mapM_ (\c -> forM_ (Map.lookup pk (cfConns c)) $ \conn -> do
  now <- askTime
  when (ccOnline conn && Time.due now peerQueryInterval (ccLastPeerQuery conn)) $ do
    modifyConference g $ \c' ->
      c' { cfConns = Map.insert pk conn { ccLastPeerQuery = Just now } (cfConns c') }
    let tell = sendDirect pk (ccConferenceNumber conn)
    mapM_ (tell . BS.cons peerResponseId) (peerLists c)
    unless (BS.null (cfTitle c) || not (newcomer || cfTitleFresh c)) $ tell (BS.cons peerTitleId (cfTitle c)))

-- | All peers as they are in peer responses.
peerLists :: Conference -> [ByteString]
peerLists c = map BS.concat (chunk [] 0 entries)
  where
    entries = [ word16 n <> keyBytes (peerRealPk p) <> keyBytes (peerDhtPk p)
                  <> BS.singleton (fromIntegral $ BS.length $ peerName p) <> peerName p
              | (n, p) <- Map.toList (cfPeers c) ]
    room = Connection.maxFriendData - (1 + 2 + 1)
    chunk acc _ [] = [reverse acc | not (null acc)]
    chunk acc size (e : es)
      | size + BS.length e > room && not (null acc) = reverse acc : chunk [e] (BS.length e) es
      | otherwise = chunk (e : acc) (size + BS.length e) es
\end{code}

Peer query packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x62) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{1}         & \texttt{uint8\_t} (0x08) \\
\end{tabular}

Peer response packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x62) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{1}         & \texttt{uint8\_t} (0x09) \\
  variable           & Repeated times number of peers: Peer info \\
\end{tabular}

The Peer info structure is as follows:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{2}         & \texttt{uint16\_t} peer number \\
  \texttt{32}        & Long term public key \\
  \texttt{32}        & DHT public key \\
  \texttt{1}         & \texttt{uint8\_t} Name length \\
  \texttt{[0, 255]}  & Name \\
\end{tabular}

Title response packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x62) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{1}         & \texttt{uint8\_t} (0x0a) \\
  variable           & Title \\
\end{tabular}

Message packets:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x63) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{2}         & \texttt{uint16\_t} peer number \\
  \texttt{4}         & \texttt{uint32\_t} message number \\
  \texttt{1}         & \texttt{uint8\_t} with a value representing id of message \\
  variable           & Data \\
\end{tabular}

Lossy Message packets:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0xc7) \\
  \texttt{2}         & \texttt{uint16\_t} conference number \\
  \texttt{2}         & \texttt{uint16\_t} peer number \\
  \texttt{2}         & \texttt{uint16\_t} message number \\
  \texttt{1}         & \texttt{uint8\_t} with a value representing id of message \\
  variable           & Data \\
\end{tabular}

If a peer query packet is received, the receiver takes their list of peers and
creates a peer response packet which is then sent to the other peer.  If there
are too many peers in the conference and the peer response packet would be
larger than the maximum size of friend connection packets (1373 bytes), more
than one peer response packet is sent back.  A Title response packet is also
sent back.  This is how the peer that joins a conference finds out the list of
peers in the conference and the title of the conference right after joining.
A peer that was already in the conference is only sent the title if the
receiver knows that it is the newest one (see below).

Peer response packets are straightforward and contain the information for each
peer (peer number, real public key, DHT public key, name) appended to each
other.  The title response is also straightforward.

Both the maximum length of conference peer names and the conference title is 128
bytes.  This is the same maximum length as names in all of toxcore.

When a peer receives a peer response packet, they will add each of the
received peers to their conference peer list, find the 4 closest peers to them
and create conference connections to them as was explained previously. The DHT
public key of an already known peer is updated to one given in the response
packet if the peer is frozen, or if it has been frozen since its DHT public
key was last updated. The name is updated if the peer is frozen, or if it has
been frozen since its last name message. Peers that quit the conference
permanently are not added again. The sender of the packet may have missed that.

When a peer receives a title response packet, they update the title for the
conference accordingly if the title has not already been set, or if since it
was last set there has been a time at which all peers were frozen.

If the title in the packet is the one from before the last change, the sender has
missed that change. The peer then keeps the newer title.

After such a time, the peer doesn't know if the others have a newer title. They
don't send title response packets then, except to peers who just joined.
Otherwise, two peers who were both alone would swap their titles. If nobody
sends the title within 10 seconds after a peer response packet, one of them has
to decide, so they send their title in a title change message.

The title change message is also sent again if a peer comes back who was not
active since the title was last set, and if a new peer joins, because the peer
who invited them may have an old title. All peers who know the newest title wait
for a random time of up to 20 seconds. The first one sends the message, and the
others don't have to. A peer who was alone also does that, unless they heard from
somebody after the title was last set. Then the others have the title or a newer one. If two parts of a conference have different new titles
when they come together again, the first message decides.

If several peers set the title at the same moment, their messages cross, and each
of them can end up with a different title. This is why a peer also sends the
title again if a title change message replaces the title that they were the last
to send. They do this even if other title change messages arrive before that.

If the peer does not yet know their own peer number, as is the case if they
have just accepted an invitation, the peer will find themselves in the list of
received peers and use the peer number assigned to them as their own. They are
then able to send messages and invite other peers to the conference. They
immediately send a name message to announce their name to the conference.

Message packets are used to send messages to all peers in the conference.  To
send a message packet, a peer will first take their peer number and the message
they want to send.  Each message packet sent will have a message number that is
equal to the last message number sent + 1.  Like all other numbers (conference
number, peer number) in the packet, the message number in the packet will be in
big endian format.

When a Message packet is received, the peer receiving it will first check that
the peer number of the sender is in their peer list. If not, the peer ignores
the message but sends a peer query packet to the peer the packet was directly
received from. That peer should have the message sender in their peer list,
and so will send the sender's peer info back in a peer response. Title change
messages are not ignored, because the title doesn't depend on the sender.

If the sender is in the receiver's peer list, the receiver now checks whether
they have already seen a message with the same sender and message number. This
is achieved by storing the 8 greatest message numbers received from a given
sender peer number. If the message has lesser message number than any of those
8, it is assumed to have been received. If the message has already been
received according to this check, or if it is a name or title message and
another message of the same type from the same sender with a greater message
number has been received, then the packet is discarded. Otherwise, the message
is processed as described below, and a Message packet with the message is sent
(relayed) to all current conference connections except the one that it was
received from, and also to that one if that peer is the original sender of the
message. The only thing that should change in the Message packet as it is
relayed is the conference number.

The original sender ignores their own messages, and doesn't relay them again. If
such a message comes back late, another peer may already have set a newer title,
or the peer in a new peer message may have another peer number.

Lossy message packets are used to send audio packets to others in audio
conferences.  Lossy packets work the same way as normal relayed conference
messages in that they are relayed to everyone in the conference until everyone
has them, but there are a few differences. Firstly, the message number is only
a 2 byte integer. When receiving a lossy packet from a peer the receiving peer
will first check if a message with that message number was already received
from that peer. If it wasn't, the packet will be added to the list of received
packets and then the packet will be passed to its handler and then sent to the
2 closest connected conference peers that are not the sender.  The reason for
it to be 2 instead of 4 (or 3 if we are not the original sender) as for
lossless message packets is that it reduces bandwidth usage without lowering
the quality of the received audio stream via lossy packets, at the cost of
reduced robustness against connections failing. To check if a packet was
already received, the last 256 message numbers received from each peer are
stored. If video was added meaning a much higher number of packets would be
sent, this number would be increased.  If the packet number is in this list
then it was received.

A lossy packet also goes to all peers that we are connected to although they aren't
among our closest peers.  Our client doesn't play audio, but we still have to send it
on.  Others may only hear each other through us.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Peers.
 -
 ------------------------------------------------------------------------------}

notePeerActive :: ConferenceMonad m
               => ConferenceNumber -> PeerNumber -> m (Maybe Peer, [ConferenceEvent])
notePeerActive g n = do
  now <- askTime
  mc <- getConference g
  case mc of
    Nothing -> return (Nothing, [])
    Just c -> case (Map.lookup n (cfPeers c), Map.lookup n (cfFrozen c)) of
      (Just p, _) -> do
        let p' = p { peerLastActive = now }
        modifyConference g $ \c' -> c' { cfPeers = Map.insert n p' (cfPeers c') }
        return (Just p', [])
      (Nothing, Just p) | Map.size (cfPeers c) < maxPeers -> do
        remindOfTitle g (peerRealPk p)
        let p' = p { peerLastActive = now, peerDhtUpdated = False }
        modifyConference g $ \c' -> c'
          { cfPeers = Map.insert n p' (cfPeers c'), cfFrozen = Map.delete n (cfFrozen c'), cfLastPing = Nothing }
        return (Just p', [ConferencePeerListChanged g])
      _ -> return (Nothing, [])

-- | Insert or update a conference peer. Newer information also updates the DHT
-- key and activity.
addPeer :: ConferenceMonad m
        => ConferenceNumber -> PublicKey -> PublicKey -> PeerNumber -> Bool
        -> m (Maybe PeerNumber, [ConferenceEvent])
addPeer g realPk dhtPk n fresh = do
  (ours, _) <- ourKeys
  mc0 <- getConference g
  case mc0 of
    Nothing -> return (Nothing, [])
    Just c0
      | cfConnected c0 && (n == cfSelf c0 || realPk == ours) -> return (Nothing, [])
      | maybe False ((/= realPk) . peerRealPk) (Map.lookup n (cfPeers c0)) -> return (Nothing, [])
      | maybe False ((/= realPk) . peerRealPk) (Map.lookup n (cfFrozen c0)) -> return (Nothing, [])
      | hasLeft n realPk c0 -> return (Nothing, [])
      | otherwise -> do
          -- The peer is back after a short time.
          when (fresh && Map.member n (cfPeers c0)) $ remindOfTitle g realPk
          (active, events) <- if fresh
            then notePeerActive g n
            else return (Map.lookup n (cfPeers c0), [])
          mc <- getConference g
          now <- askTime
          case (mc, active) of
            (Nothing, _) -> return (Nothing, [])
            (Just _, Just p) -> do
              when (fresh || not (peerDhtUpdated p)) $
                modifyConference g $ \c ->
                  c { cfPeers = Map.adjust (\q -> q { peerDhtPk = dhtPk, peerDhtUpdated = True }) n (cfPeers c) }
              return (Just n, events)
            (Just c, Nothing)
              | Just _ <- Map.lookup n (cfFrozen c) -> do
                  unless fresh $
                    modifyConference g $ \c' -> c' { cfFrozen = Map.adjust (\q -> q { peerDhtPk = dhtPk }) n (cfFrozen c') }
                  return (Nothing, events)
              | let others = Map.filter ((/= realPk) . peerRealPk)
              , Map.size (others $ cfPeers c) < maxPeers -> do
                  modifyConference g $ \c' -> c'
                    { cfPeers = Map.insert n (newPeer realPk dhtPk "" now) { peerDhtUpdated = True } (others $ cfPeers c')
                    , cfFrozen = others (cfFrozen c')
                    }
                  -- The new peer can have an old title from another one.
                  when (cfTitleFresh c) $ planTitle g now
                  return (Just n, events ++ [ConferencePeerListChanged g])
              | otherwise -> return (Nothing, events)

deletePeer :: ConferenceMonad m => ConferenceNumber -> PeerNumber -> m [ConferenceEvent]
deletePeer g n = getConference g >>= \case
  Just c | Map.member n (cfPeers c) -> do
    now <- askTime
    let rest = Map.delete n (cfPeers c)
    modifyConference g $ \c' -> (if Map.size rest > 1 then c' else alone now c') { cfPeers = rest }
    return [ConferencePeerListChanged g]
  _ -> return []
  where
    -- If we still had to send the title, all others can have missed it. If we heard
    -- from somebody after we sent it, the others have it. We take theirs when we come
    -- back.
    alone now c = c
      { cfTitleFresh = False
      , cfTitleAt = if
          | cfTitleFresh c && isJust (cfTitleDue c) -> Just now
          | maybe False (heardSince c) (cfTitleAt c) -> Nothing
          | otherwise -> cfTitleAt c
      , cfTitleDue = Nothing
      , cfTitleCrossed = False
      }
    heardSince c t = any ((> t) . peerLastActive) . Map.delete (cfSelf c) $ knownPeers c

-- | The peer left for good with this message. Forget it, also if it's frozen.
peerLeft :: ConferenceMonad m => ConferenceNumber -> PeerNumber -> Word32 -> m [ConferenceEvent]
peerLeft g n number = do
  mc <- getConference g
  let peer = Map.lookup n . knownPeers =<< mc
      -- Several neighbours tell us. Only the first time, we still know the peer.
      key = (peerRealPk <$> peer) <|> (fst =<< lookup n . cfLeft =<< mc)
  mapM_ (dropConn g . peerRealPk) peer
  modifyConference g $ \c -> c
    { cfLeft = take maxLeft ((n, (key, number)) : cfLeft (forgetLeft n c)), cfFrozen = Map.delete n (cfFrozen c) }
  deletePeer g n

freezePeer :: ConferenceMonad m => ConferenceNumber -> PeerNumber -> m [ConferenceEvent]
freezePeer g n = getConference g >>= \case
  Just c | Just p <- Map.lookup n (cfPeers c) -> do
    let pk = peerRealPk p
    events <- deletePeer g n
    -- From now on, we can miss a new name.
    modifyConference g $ \c' -> c' { cfFrozen = keepNewest (Map.insert n p { peerNameUpdated = False } (cfFrozen c')) }
    if isRecalled pk c then removeReason g pk Introducing else dropConn g pk
    tryRejoin g pk
    return events
  _ -> return []

keepNewest :: Map PeerNumber Peer -> Map PeerNumber Peer
keepNewest frozen
  | Map.size frozen <= maxFrozen = frozen
  | otherwise = Map.fromList . take maxFrozen
      . sortOn (Down . peerLastActive . snd) $ Map.toList frozen

tryRejoin :: ConferenceMonad m => ConferenceNumber -> PublicKey -> m ()
tryRejoin g pk = do
  mc <- getConference g
  mFriend <- Connection.getsConn (Map.lookup pk . Connection.friends)
  case (mc, mFriend) of
    (Just c, Just f) -> do
      sent <- Connection.sendFriendData pk (BS.cons packetIdRejoin (identifier c))
      when sent $ forM_ (Connection.fcDhtPk f) $ \dhtPk -> addConn g pk dhtPk Introducer
    _ -> return ()

setName :: ConferenceMonad m
        => ConferenceNumber -> PeerNumber -> ByteString -> m (Bool, [ConferenceEvent])
setName g n name
  | BS.length name > maxNameLength = return (False, [])
  | otherwise = getConference g >>= \case
      Just c | Just p <- Map.lookup n (cfPeers c) -> do
        modifyConference g $ \c' ->
          c' { cfPeers = Map.insert n p { peerName = name, peerNameUpdated = True } (cfPeers c') }
        return (True, [ ConferencePeerName g n name | peerName p /= name ])
      _ -> return (False, [])

-- | Take the title of another peer. The time is 'Nothing' if we don't know when
-- it changed.
setTitle :: ConferenceMonad m
         => ConferenceNumber -> Maybe PeerNumber -> Maybe Timestamp -> ByteString -> m (Bool, [ConferenceEvent])
setTitle g by at title = getConference g >>= \case
  Just c | validTitle title -> do
    let changed = cfTitle c /= title
        -- If others sent a title at the same moment, they can have our title now.
        crossed = cfTitleCrossed c || (changed && cfTitleOurs c && isJust at)
    modifyConference g $ \c' -> (sureOf title (if changed then at else cfTitleAt c) c')
      { cfTitleDue = guard (cfTitleCrossed c) *> cfTitleDue c, cfTitleCrossed = crossed }
    when crossed $ mapM_ (planTitle g) at
    return (True, [ ConferenceTitle g by title | changed ])
  _ -> return (False, [])

validTitle :: ByteString -> Bool
validTitle title = not (BS.null title) && BS.length title <= maxNameLength

-- | This is the newest title. Forget that we wanted to send the old one again.
sureOf :: ByteString -> Maybe Timestamp -> Conference -> Conference
sureOf title at c = c
  { cfTitle = title
  , cfTitleBefore = if title == cfTitle c then cfTitleBefore c else cfTitle c
  , cfTitleFresh = True
  , cfTitleAt = at
  , cfTitleDue = Nothing
  , cfTitleOurs = False
  , cfTitleCrossed = False
  }

-- | Send a title to all peers. We only take it ourselves if somebody gets it.
sendTitle :: ConferenceMonad m => ConferenceNumber -> ByteString -> m Bool
sendTitle g title = do
  now <- askTime
  sent <- (> 0) <$> sendMessage g messageTitle title
  when sent $ modifyConference g $ \c -> (sureOf title (Just now) c) { cfTitleOurs = True }
  return sent

-- | Send the title at a random time within 'pingInterval'. If another peer is
-- faster, we don't have to. If two parts of a conference have a new title each,
-- the first one decides.
planTitle :: ConferenceMonad m => ConferenceNumber -> Timestamp -> m ()
planTitle g start = getConference g >>= mapM_ (\c ->
  unless (isJust (cfTitleDue c) || BS.null (cfTitle c)) $ do
    delay <- randomInteger (Time.toMilliseconds pingInterval)
    modifyConference g $ \c' -> c' { cfTitleDue = Just $ Time.addTime start (Time.milliseconds (delay + 1)) })

-- | Send the title again if a peer was silent since the last time. If we never
-- heard from it, it may also know a newer title, so we have to be sure. If we were
-- alone, the others can have a newer one, and this peer may tell us before we send ours.
remindOfTitle :: ConferenceMonad m => ConferenceNumber -> PublicKey -> m ()
remindOfTitle g pk = getConference g >>= mapM_ (\c -> do
  let silent (_, p) = maybe False (peerLastActive p <=) (cfTitleAt c)
  when (maybe (cfTitleFresh c) silent (findPeer pk c)) $ planTitle g =<< askTime)

-- | Check if a peer that tells us this title missed the last change.
missedTitle :: ByteString -> Conference -> Bool
missedTitle title c = isJust (cfTitleAt c) && cfTitleBefore c == title && cfTitle c /= title

-- | We keep connections to the 2 peers closest to us on each side, on a
-- circle of the first 8 bytes of real keys.
closestPeers :: PublicKey -> [Peer] -> [Peer]
closestPeers = nearest (desiredClosest `div` 2)

-- | Get this many peers on each side.
nearest :: Int -> PublicKey -> [Peer] -> [Peer]
nearest count ours peers = Map.elems . Map.fromList $
  [ (keyBytes (peerRealPk p), p) | p <- take count (sortOn (distance ours . peerRealPk) others)
                                 ++ take count (sortOn (\p -> distance (peerRealPk p) ours) others) ]
  where
    others = filter ((/= ours) . peerRealPk) peers
    distance a b = prefix a - prefix b
    prefix :: PublicKey -> Word64
    prefix = foldl' (\acc b -> acc `shiftL` 8 .|. fromIntegral b) 0 . BS.unpack . BS.take 8 . keyBytes

-- | Get the peers closest to us, including the ones that we try to reach again.
closestOf :: PublicKey -> Conference -> [Peer]
closestOf ours c = closestPeers ours $ Map.elems (cfPeers c) ++ filter ((`isRecalled` c) . peerRealPk) (Map.elems (cfFrozen c))

isRecalled :: PublicKey -> Conference -> Bool
isRecalled pk = maybe False (Set.member pk . snd) . cfRecalled

-- | Try to reach these peers after an outage or a restart. They expect us until
-- they freeze us.
recall :: ConferenceMonad m => ConferenceNumber -> [Peer] -> m ()
recall g peers = unless (null peers) $ do
  now <- askTime
  modifyConference g $ \c -> c
    { cfRecalled = Just (Time.addTime now freezeTimeout, Set.fromList (map peerRealPk peers)) }


{-------------------------------------------------------------------------------
 -
 - :: Commands.
 -
 ------------------------------------------------------------------------------}

-- | Create a text conference with this node as founder.
newConference :: ConferenceMonad m => m (Maybe ConferenceNumber)
newConference = do
  gid <- randomBytes conferenceIdLength
  (realPk, dhtPk) <- ourKeys
  name <- selfName
  now <- askTime
  mg <- freeNumber gid
  forM mg $ \g -> do
    let self = (newPeer realPk dhtPk name now) { peerDhtUpdated = True, peerNameUpdated = True }
    setConference g $ Just (emptyConference typeText gid) { cfConnected = True, cfPeers = Map.singleton 0 self }
    return g

-- | Find an unused number for a conference. We start with the first bytes of its
-- ID, so that it gets the same number after a restart. Friends still use that
-- number if they answer an old invite.
freeNumber :: ConferenceMonad m => ByteString -> m (Maybe ConferenceNumber)
freeNumber gid = do
  cs <- conferences <$> getConferences
  return $ find (`Map.notMember` cs) [ getW16 gid + n | n <- [0 .. maxBound] ]

-- | Invite a friend, who gets a cookie to join with.
invite :: ConferenceMonad m => PublicKey -> ConferenceNumber -> m Bool
invite friend g = getConference g >>= \case
  Just c | cfConnected c ->
    Connection.sendFriendData friend . BS.cons packetIdInvite $ BS.singleton inviteId <> word16 g <> identifier c
  _ -> return False

data JoinError = JoinBadCookie | JoinWrongType | JoinFriendNotConnected | JoinAlreadyJoined | JoinTooMany
  deriving (Eq, Show)

join :: ConferenceMonad m => PublicKey -> ByteString -> m (Either JoinError ConferenceNumber)
join friend cookie
  | BS.length cookie /= 2 + 1 + conferenceIdLength = return $ Left JoinBadCookie
  -- We join audio conferences for the text. We only pass the audio on.
  | BS.index cookie 2 `notElem` [typeText, typeAv] = return $ Left JoinWrongType
  | otherwise = do
      online <- friendOnline friend
      existing <- findConference (BS.index cookie 2) (BS.drop 3 cookie)
      if | not online -> return $ Left JoinFriendNotConnected
         | isJust existing -> return $ Left JoinAlreadyJoined
         | otherwise -> freeNumber (BS.drop 3 cookie) >>= maybe (return $ Left JoinTooMany) (\g -> do
             setConference g $ Just (emptyConference (BS.index cookie 2) (BS.drop 3 cookie))
             sent <- sendInviteResponse g friend cookie
             if sent then return (Right g) else do
               setConference g Nothing
               return $ Left JoinFriendNotConnected)

sendInviteResponse :: ConferenceMonad m => ConferenceNumber -> PublicKey -> ByteString -> m Bool
sendInviteResponse g friend cookie = getConference g >>= \case
  Nothing -> return False
  Just c -> do
    let member = cfConnected c
        response = BS.singleton (if member then inviteMemberId else inviteAcceptId) <> word16 g <> cookie
          <> (if member then word16 (cfSelf c) else BS.empty)
        theirs = getW16 cookie
    sent <- Connection.sendFriendData friend (BS.cons packetIdInvite response)
    mDht <- Connection.getsConn (\cm -> Map.lookup friend (Connection.friends cm) >>= Connection.fcDhtPk)
    case mDht of
      Just dhtPk | sent -> do
        unless member $ modifyConference g $ \c' -> c' { cfAnswered = Just (friend, cookie) }
        remindOfTitle g friend
        addConn g friend dhtPk Introducer
        when member $ addConn g friend dhtPk Introducing
        setOnline g friend theirs
        sendPeerQuery friend theirs
        return True
      _ -> return False

setOnline :: ConferenceMonad m => ConferenceNumber -> PublicKey -> ConferenceNumber -> m ()
setOnline g pk theirs = modifyConference g $ \c -> c
  { cfConns = Map.adjust (\conn -> conn { ccOnline = True, ccConferenceNumber = theirs }) pk (cfConns c) }

-- | Leave the conference, either for good or for now so we can come back.
leave :: ConferenceMonad m => ConferenceNumber -> Bool -> m Bool
leave g permanent = getConference g >>= \case
  Nothing -> return False
  Just c -> do
    _ <- sendMessage g (if permanent then messageKillPeer else messageFreezePeer) (word16 $ cfSelf c)
    setConference g Nothing
    mapM_ releaseFriendConnection (Map.keys $ cfConns c)
    return True

sendText :: ConferenceMonad m => ConferenceNumber -> MessageType -> ByteString -> m Bool
sendText g ty msg
  | BS.null msg = return False
  | otherwise = (> 0) <$> sendMessage g (if ty == MessageNormal then messageChat else messageAction) msg

changeTitle :: ConferenceMonad m => ConferenceNumber -> ByteString -> m Bool
changeTitle g title = getConference g >>= \case
  Just c
    | not (cfConnected c && validTitle title) -> return False
    | cfTitle c == title -> return True
    -- We are alone. Others get it when they come.
    | Map.size (cfPeers c) == 1 -> True <$ (modifyConference g . sureOf title . Just =<< askTime)
    | otherwise -> sendTitle g title
  Nothing -> return False
\end{code}

\section{Message ids}

\subsection{ping (0x00)}

Sent approximately every 20 seconds by every peer.  Contains no data.

\subsection{\texttt{new\_peer} (0x10)}

Tell everyone about a new peer in the chat.

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{2}         & \texttt{uint16\_t} Peer number \\
  \texttt{32}        & Long term public key \\
  \texttt{32}        & DHT public key \\
\end{tabular}

\subsection{\texttt{kill\_peer} (0x11)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{2}         & \texttt{uint16\_t} Peer number \\
\end{tabular}

\subsection{\texttt{freeze\_peer} (0x12)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{2}         & \texttt{uint16\_t} Peer number \\
\end{tabular}

\subsection{Name change (0x30)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  variable           & Name (namelen) \\
\end{tabular}

\subsection{Conference title change (0x31)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  variable           & Title (titlelen) \\
\end{tabular}

\subsection{Chat message (0x40)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  variable           & Message (messagelen) \\
\end{tabular}

\subsection{Action (/me) (0x41)}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  variable           & Message (messagelen) \\
\end{tabular}

Ping messages are sent every 20 seconds by every peer.  This is how other
peers know that the peers are still alive.  A name change message can be sent
instead.  We always do that, because a peer who was offline for less than a
minute may have missed a new name, and nobody else notices that.

When a new peer joins, the peer which invited the joining peer will send a new
peer message to warn everyone that there is a new peer in the chat.  When a new
peer message is received, the peer in the message must be added to the peer
list if it is not there already and has not quit permanently (see below), and
its DHT public key must be set to that in the message.

Kill peer messages are used to indicate that a peer has quit the conference
permanently. Freeze peer messages are similar, but indicate that the quitting
peer may later return to the conference. Each is sent by the one quitting the
conference right before they quit it.

Peers remember the peer numbers and long term public keys of the last 64 peers
who quit permanently. A peer who joins again gets a new peer number. This is why
peers ignore the old one in peer response packets and messages, including new
peer messages. These can arrive long after the peer quit, and would bring them
back. The key has to match as well, because another peer can get the same peer
number. When a peer invites somebody, they don't choose a peer number that would
be ignored.

A client can also come back with an old save file. It still uses the old peer number
then. We know that if the peer tells us that number itself, or sends a message with a
greater message number than the one with which they quit.

Name change messages are used to change or set the name of the peer sending it.
They are also sent by a joining peer right after receiving the list of peers in
order to tell others what their name is.

Title change packets are used to change the title of the conference and can be
sent by anyone in the conference.

Chat and action messages are used by the conference peers to send messages to
others in the conference.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Receiving.
 -
 ------------------------------------------------------------------------------}

handleConnectionEvent :: ConferenceMonad m => ConnectionEvent -> m [ConferenceEvent]
handleConnectionEvent = \case
  FriendOnline pk -> do
    cs <- Map.toList . conferences <$> getConferences
    forM_ cs $ \(g, c) -> case cfAnswered c of
      Just (friend, cookie) | friend == pk -> void $ sendInviteResponse g friend cookie
      _ -> do
        -- Send this first. The peer introduces us when it gets the online packet.
        when (any ((== pk) . peerRealPk) (cfFrozen c)) $ tryRejoin g pk
        when (Map.member pk (cfConns c)) $ sendOnline pk g c
    return []
  FriendOffline pk -> do
    modifyRejoining $ Set.filter ((/= pk) . fst)
    cs <- Map.toList . conferences <$> getConferences
    concat <$> forM cs (\(g, c) -> if Map.member pk (cfConns c) then do
      modifyConference g $ \c' -> c' { cfConns = Map.adjust (\conn -> conn { ccOnline = False }) pk (cfConns c') }
      -- The peer can't introduce us now. We ask it again when it's back.
      removeReason g pk Introducer
      checkDisconnected g
      else return [])
  FriendData pk bytes -> case BS.uncons bytes of
    Just (ident, rest)
      | ident == packetIdInvite -> do
          friend <- isFriend pk
          if friend then handleInvite pk rest else return []
      | ident == packetIdOnline -> [] <$ handleOnline pk rest
      | ident == packetIdRejoin -> handleRejoin pk rest
      | ident == packetIdDirect || ident == packetIdMessage, BS.length rest >= 3 -> do
          let g = getW16 rest
          mc <- getConference g
          case mc of
            Just c | Just conn <- Map.lookup pk (cfConns c) ->
              if ident == packetIdDirect
                then handleDirect g pk (BS.drop 2 rest)
                else handleMessage g pk conn (BS.drop 2 rest)
            _ -> return []
    _ -> return []
  FriendLossyData pk bytes -> case BS.uncons bytes of
    Just (ident, rest) | ident == packetIdLossyMessage -> [] <$ handleLossy pk rest
    _ -> return []
  _ -> return []

checkDisconnected :: ConferenceMonad m => ConferenceNumber -> m [ConferenceEvent]
checkDisconnected g = getConference g >>= \case
  Just c | null (onlineConns c), Map.size (cfPeers c) > 1 -> do
    (ours, _) <- ourKeys
    recall g (closestOf ours c)
    concat <$> mapM (freezePeer g) [ n | (n, p) <- Map.toList (cfPeers c), peerRealPk p /= ours ]
  _ -> return []

handleInvite :: ConferenceMonad m => PublicKey -> ByteString -> m [ConferenceEvent]
handleInvite friend payload = case BS.unpack (BS.take 1 payload) of
  [i] | i == inviteId, BS.length payload == 1 + 2 + 1 + conferenceIdLength -> do
    let cookie = BS.drop 1 payload
        ty = BS.index cookie 2
    if ty /= typeText && ty /= typeAv then return [] else do
      existing <- findConference ty (BS.drop 3 cookie)
      case existing of
        Nothing -> return [ConferenceInvited friend ty cookie]
        -- We also do this if we aren't connected yet. The first friend can be
        -- gone.
        Just g  -> [] <$ sendInviteResponse g friend cookie
  [i] | (i == inviteAcceptId && BS.length payload == 1 + 2 + 2 + 1 + conferenceIdLength)
        || (i == inviteMemberId && BS.length payload == 1 + 2 + 2 + 1 + conferenceIdLength + 2) -> do
    let member = i == inviteMemberId
        theirs = getW16 (BS.drop 1 payload)
        g = getW16 (BS.drop 3 payload)
        ident = BS.take (1 + conferenceIdLength) (BS.drop 5 payload)
    mc <- getConference g
    mDht <- Connection.getsConn (\cm -> Map.lookup friend (Connection.friends cm) >>= Connection.fcDhtPk)
    case (mc, mDht) of
      (Just c, Just dhtPk) | identifier c == ident && cfConnected c -> do
        n <- if member then return (Just $ getW16 (BS.drop (5 + 1 + conferenceIdLength) payload)) else newPeerNumber c
        case n of
          Nothing -> return []
          Just peer -> do
            -- The friend tells us its number itself, so it's back.
            when member $ modifyConference g (forgetLeft peer)
            (added, events) <- addPeer g friend dhtPk peer True
            case added of
              Nothing -> return events
              Just _ -> do
                addConn g friend dhtPk Introducing
                when member $ do
                  addConn g friend dhtPk Introducer
                  sendPeerQuery friend theirs
                setOnline g friend theirs
                sendPeers g friend (not member)
                sendNewPeer g peer friend dhtPk
                return events
      _ -> return []
  _ -> return []
  where
    newPeerNumber c = go (32 :: Int)
      where
        go 0 = return Nothing
        go tries = do
          n <- randomWord16
          if Map.member n (knownPeers c) || hasLeft n friend c then go (tries - 1) else return (Just n)

handleOnline :: ConferenceMonad m => PublicKey -> ByteString -> m ()
handleOnline pk payload = when (BS.length payload == 2 + 1 + conferenceIdLength) $ do
  mg <- findConference (BS.index payload 2) (BS.drop 3 payload)
  forM_ mg $ \g -> getConference g >>= mapM_ (\c -> forM_ (Map.lookup pk (cfConns c)) $ \conn ->
    unless (ccOnline conn) $ do
      let theirs = getW16 payload
      setOnline g pk theirs
      -- The peer needs our number to answer the query.
      sendOnline pk g c
      when (null (onlineConns c) || Set.member Introducer (ccReasons conn)) $ sendPeerQuery pk theirs
      remindOfTitle g pk
      when (Set.member Introducing (ccReasons conn)) $ do
        -- toxcore sometimes asks for this before it says that it's online.
        sendPeers g pk False
        forM_ (find ((== pk) . peerRealPk . snd) (Map.toList $ cfPeers c)) $ \(n, p) ->
          sendNewPeer g n pk (peerDhtPk p)
        modifyConference g $ \c' -> c' { cfLastPing = Nothing }
      ping g)

handleRejoin :: ConferenceMonad m => PublicKey -> ByteString -> m [ConferenceEvent]
handleRejoin pk payload
  | BS.length payload < 1 + conferenceIdLength = return []
  | otherwise = do
      mg <- findConference (BS.index payload 0) (BS.take conferenceIdLength $ BS.drop 1 payload)
      mc <- maybe (return Nothing) getConference mg
      mDht <- Connection.getsConn (\cm -> Map.lookup pk (Connection.friends cm) >>= Connection.fcDhtPk)
      case (mg, mc, mDht) of
        (Just g, Just c, Just dhtPk) | Just (n, _) <- findPeer pk c -> do
          (added, events) <- addPeer g pk dhtPk n True
          case added of
            Nothing -> return events
            Just _ -> do
              addConn g pk dhtPk Introducing
              online <- isFriendConnected pk
              -- As in toxcore, say we're online, unless 'addConn' just did.
              let justAdded = online && Map.notMember pk (cfConns c)
              getConference g >>= mapM_ (\c' -> when (Map.member pk (cfConns c') && not justAdded) $
                sendOnline pk g c')
              return events
        _ -> do
          friend <- isFriend pk
          when friend $ do
            modifyRejoining $ \waiting -> if Set.size waiting >= maxRejoining then waiting else
              Set.insert (pk, BS.take (1 + conferenceIdLength) payload) waiting
            inviteRejoining
          return []

modifyRejoining :: ConferenceMonad m => (Set (PublicKey, ByteString) -> Set (PublicKey, ByteString)) -> m ()
modifyRejoining f = getConferences >>= \cs -> putConferences cs { rejoining = f (rejoining cs) }

-- | Invite friends that want to rejoin, to learn their numbers. We don't know
-- them as peers if one of us left and came back while the other one was away. A
-- member answers without asking its user.
inviteRejoining :: ConferenceMonad m => m ()
inviteRejoining = do
  cs <- getConferences
  let ours = Map.fromList [ (identifier c, (g, c)) | (g, c) <- Map.toList (conferences cs), cfConnected c ]
      (ready, waiting) = Set.partition ((`Map.member` ours) . snd) (rejoining cs)
  modifyRejoining (const waiting)
  sequence_ [ invite pk g | (pk, ident) <- Set.toList ready, Just (g, c) <- [Map.lookup ident ours], isNothing (findPeer pk c) ]

handleDirect :: ConferenceMonad m => ConferenceNumber -> PublicKey -> ByteString -> m [ConferenceEvent]
handleDirect g pk payload = case BS.uncons payload of
  Just (i, rest)
    | i == peerIntroducedId -> [] <$ removeReason g pk Introducing
    | i == peerQueryId -> [] <$ sendPeers g pk False
    | i == peerResponseId -> handlePeers g rest <* expectTitle g <* inviteRejoining
    | i == peerTitleId -> getConference g >>= \case
        Just c | cfTitleFresh c -> return []
               | missedTitle rest c -> [] <$ modifyConference g (\c' -> c' { cfTitleFresh = True })
               | otherwise -> snd <$> setTitle g Nothing Nothing rest
        _ -> return []
  _ -> return []

-- | Peers that are sure about the title send it right after the peer list. If
-- nothing comes and we aren't sure either, one of us has to decide.
expectTitle :: ConferenceMonad m => ConferenceNumber -> m ()
expectTitle g = getConference g >>= mapM_ (\c ->
  unless (cfTitleFresh c) $ planTitle g . (`Time.addTime` titleTimeout) =<< askTime)

handlePeers :: ConferenceMonad m => ConferenceNumber -> ByteString -> m [ConferenceEvent]
handlePeers g bytes = case runGetRest ((,) <$> getPeerKeys <*> getWord8) bytes of
      Just (((n, realPk, dhtPk), len), rest)
        | fromIntegral len <= maxNameLength, BS.length rest >= fromIntegral len -> do
        let (name, more) = BS.splitAt (fromIntegral len) rest
        (ours, ourDht) <- ourKeys
        mc <- getConference g
        (added, events) <- addPeer g realPk (if realPk == ours then ourDht else dhtPk) n False
        let joined = isJust added && realPk == ours && maybe False (not . cfConnected) mc
        when joined $ do
          ourName <- selfName
          modifyConference g $ \c -> c
            { cfSelf = n
            , cfConnected = True
            , cfAnswered = Nothing
            , cfPeers = Map.adjust (\p -> p { peerName = ourName, peerNameUpdated = True }) n (cfPeers c)
            }
        named <- listName g n realPk name
        (([ ConferenceConnected g | joined ] ++ events ++ named) ++) <$> handlePeers g more
      _ -> return []

-- | Take a name from a peer list, unless we have it from the peer itself. We also
-- do this for frozen peers, because they are active for the sender.
listName :: ConferenceMonad m => ConferenceNumber -> PeerNumber -> PublicKey -> ByteString -> m [ConferenceEvent]
listName g n realPk name = getConference g >>= \case
  Just c | not (BS.null name) -> do
    let rename p = if peerRealPk p == realPk && not (peerNameUpdated p) then p { peerName = name } else p
        nameIn = fmap peerName . Map.lookup n . cfPeers
        c' = c { cfPeers = Map.adjust rename n (cfPeers c), cfFrozen = Map.adjust rename n (cfFrozen c) }
    setConference g (Just c')
    return [ ConferencePeerName g n name | nameIn c' /= nameIn c ]
  _ -> return []

-- | Check that a message number is unseen and that name/title updates are
-- monotonically newer.
checkSeen :: Word32 -> Word8 -> [(Word32, Word8)] -> Maybe [(Word32, Word8)]
checkSeen number ident = go []
  where
    ignoreOlder = ident == messageName || ident == messageTitle
    go before [] = insertAt before []
    go before rest@((n, i) : after)
      | number > n = insertAt before rest
      | number == n = Nothing
      | ignoreOlder && ident == i = Nothing
      | otherwise = go ((n, i) : before) after
    insertAt before rest
      | length before >= maxMessageInfos = Nothing
      | otherwise = Just $ foldr (\(n, i) rest' -> n `seq` i `seq` rest') new new
      -- Evaluate all of it. Otherwise, it would keep the numbers that we drop.
      where new = take maxMessageInfos $ reverse before ++ (number, ident) : rest

handleMessage :: ConferenceMonad m
              => ConferenceNumber -> PublicKey -> ConferenceConn -> ByteString
              -> m [ConferenceEvent]
handleMessage g from conn payload
  | BS.length payload < 2 + 4 + 1 = return []
  | otherwise = do
      let n = getW16 payload
          number = getW32 (BS.drop 2 payload)
          ident = BS.index payload 6
          bytes = BS.drop 7 payload
          lookupPeer f = (\c -> (f =<< c, [])) <$> getConference g
      isSelf <- maybe False (\c -> cfConnected c && n == cfSelf c) <$> getConference g
      (mPeer, thawed) <- if
        -- Our own messages come back. Ignore them, because a late one can have an
        -- old title or an old number of a peer.
        | isSelf                     -> return (Nothing, [])
        | ident == messageFreezePeer -> lookupPeer (Map.lookup n . cfPeers)
        | ident == messageKillPeer   -> lookupPeer (Map.lookup n . knownPeers)
        | otherwise                  -> notePeerActive g n
      case mPeer of
        Nothing
          | isSelf || ident == messageFreezePeer -> return []
          | ident == messageKillPeer -> snd <$> handleKind g n number ident bytes
          | otherwise -> do
              -- A greater number means that the peer is back.
              left <- maybe False (any ((>= number) . snd) . lookup n . cfLeft) <$> getConference g
              if left || not (ccOnline conn) then return [] else do
                modifyConference g (forgetLeft n)
                sendPeerQuery from (ccConferenceNumber conn)
                -- The title is the same for all, so we don't need to know who set it.
                now <- askTime
                if ident == messageTitle then snd <$> setTitle g Nothing (Just now) bytes else return []
        Just peer -> do
          introduced g peer from
          case checkSeen number ident (peerSeen peer) of
            Nothing -> return thawed
            Just seen -> do
              modifyConference g $ \c -> c { cfPeers = Map.adjust (\p -> p { peerSeen = seen }) n (cfPeers c) }
              (keep, events) <- handleKind g n number ident bytes
              when keep $ getConference g >>= mapM_ (\c ->
                relay c (if peerRealPk peer == from then Nothing else Just from) payload)
              return (thawed ++ events)

-- | Pass audio on. Returns 'False' if we have already done that.
handleLossy :: ConferenceMonad m => PublicKey -> ByteString -> m Bool
handleLossy from bytes
  | BS.length bytes < 2 + 2 + 2 + 1 = return False
  | otherwise = getConference g >>= \case
      Just c
        | cfType c == typeAv, n /= cfSelf c
        , maybe False ccOnline (Map.lookup from (cfConns c))
        , Just peer <- Map.lookup n (cfPeers c)
        , Just seen <- checkLossySeen number (peerLossySeen peer) -> do
            modifyConference g $ \c' -> c' { cfPeers = Map.adjust (\p -> p { peerLossySeen = seen }) n (cfPeers c') }
            (ours, _) <- ourKeys
            let conns = filter ((/= from) . fst) (onlineConns c)
                closest = [ peerRealPk p | p <- nearest 1 ours $ filter ((`elem` map fst conns) . peerRealPk) (Map.elems (cfPeers c)) ]
            forM_ [ (pk, conn) | (pk, conn) <- conns, pk `elem` closest || Set.notMember Closest (ccReasons conn) ] $ \(pk, conn) ->
              Connection.sendFriendLossy pk (BS.cons packetIdLossyMessage (word16 $ ccConferenceNumber conn) <> BS.drop 2 bytes)
            return True
      _ -> return False
  where
    g = getW16 bytes
    n = getW16 (BS.drop 2 bytes)
    number = getW16 (BS.drop 4 bytes)

-- | Check that a lossy message number is new. We keep the last 256. They wrap around.
checkLossySeen :: Word16 -> [Word16] -> Maybe [Word16]
checkLossySeen number = \case
  [] -> Just [number]
  seen@(newest : _)
    | number - newest - 1 < 0x7fff -> Just (number : lately number seen)
    | number `elem` seen || newest - number >= maxLossyInfos -> Nothing
    | otherwise -> Just (newest : number : drop 1 seen)
  where
    -- Evaluate all of it.
    lately top seen = foldr seq kept kept
      where kept = filter ((< maxLossyInfos) . (top -)) seen

-- | If a message from the peer comes through someone else, we no longer need
-- our introducer connection to it.
introduced :: ConferenceMonad m => ConferenceNumber -> Peer -> PublicKey -> m ()
introduced g peer from = getConference g >>= mapM_ (\c -> do
  let introducers = [ pk | (pk, conn) <- Map.toList (cfConns c), Set.member Introducer (ccReasons conn) ]
  when (not (null introducers) && length (onlineConns c) > desiredClosest) $
    forM_ introducers $ \pk -> when (pk /= from && pk == peerRealPk peer) $ removeReason g pk Introducer)

-- | Whether to relay it, and the events to report.
handleKind :: ConferenceMonad m
           => ConferenceNumber -> PeerNumber -> Word32 -> Word8 -> ByteString -> m (Bool, [ConferenceEvent])
handleKind g n number ident bytes
  | ident == messagePing = return (True, [])
  | ident == messageNewPeer = case runGetRest getPeerKeys bytes of
      Just ((new, realPk, dhtPk), rest) | BS.null rest -> (,) True . snd <$> addPeer g realPk dhtPk new True
      _ -> return (False, [])
  | ident == messageKillPeer || ident == messageFreezePeer =
      if BS.length bytes /= 2 || getW16 bytes /= n then return (False, []) else
        (,) True <$> (if ident == messageKillPeer then peerLeft g n number else freezePeer g n)
  | ident == messageName = setName g n bytes
  | ident == messageTitle = askTime >>= \now -> setTitle g (Just n) (Just now) bytes
  | (ident == messageChat || ident == messageAction) && not (BS.null bytes) =
      return (True, [ConferenceMessage g n (if ident == messageChat then MessageNormal else MessageAction) bytes])
  | otherwise = return (False, [])

-- | Send a ping if it's due. Our pings carry our name. A peer that was away for
-- less than a minute can have missed it, and nobody notices that.
ping :: ConferenceMonad m => ConferenceNumber -> m ()
ping g = getConference g >>= mapM_ (\c -> do
  now <- askTime
  when (Time.due now pingInterval (cfLastPing c) && not (null (onlineConns c))) $ do
    _ <- sendMessage g messageName =<< selfName
    -- Record the ping attempt regardless of send outcome.
    modifyConference g $ \c' -> c' { cfLastPing = Just now })
\end{code}

\section{Timeouts and reconnection}

Conference connections may go down, and this may lead to a peer becoming
disconnected from the conference or the conference otherwise splitting into
multiple connected components. To ensure the conference becomes fully connected
again once suitable connections are re-established, peers keep track of peers
who are no longer visible in the conference ("frozen" peers), and try to
re-integrate them into the conference via any suitable friend connections which
may come to be available. The rejoin packet is used for this.

Rejoin packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x64) \\
  \texttt{33}        & Conference identifier \\
\end{tabular}

A peer in a conference is considered to be active when a conference message or
rejoin packet is received from it, or a new peer message is received for it.
A peer which remains inactive for 60 seconds is set as frozen; this means it
is removed from the peer list and added to a separate list of frozen peers.
Frozen peers are disregarded for all purposes except those discussed below.

If a frozen peer becomes active, we unfreeze it, meaning that we move it from
the frozen peers list to the peer list, and we send a name message to the
conference.

Whenever we make a new friend connection to a peer, we check whether the
public key of the peer is that of any frozen peer. If so, we send a rejoin
packet to the peer along the friend connection, and create a conference
connection to the peer, marked as introducing us, and send a peer online
packet to the peer. The rejoin packet has to be first, because the peer
announces us to the conference when they receive the online packet.

If we receive a rejoin packet from a peer along a friend connection, then,
after unfreezing the peer if it was frozen, we update the peer's DHT public
key in the conference peer list to the key in the friend connection, and create
a conference connection for the peer, marked as introducing the peer, and send
a peer online packet to the peer.

The peer may be a friend who is neither in the peer list nor in the frozen peers
list. One of us left the conference and joined it again while the other one was
offline. In this case, we send an invite packet. The friend is still in the
conference, so they respond with a member information packet. If we are not in
the conference ourselves, we do this once we are, unless the friend goes offline
before that.

If we lose all conference connections, all peers are frozen at once. The others
only freeze us after 60 seconds, and try to connect to us until then. For the
same time, we keep trying to connect to the peers that were closest to us. We
also do that after a restart, for the peers that were active in the last 60
seconds before the conference was saved. This way we don't need a friend in the
conference to rejoin it.

When a peer is added to the peer list, any existing peer in the peer list or
frozen peers list with the same public key is first removed.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Periodic work.
 -
 ------------------------------------------------------------------------------}

nextDue :: Conferences -> Maybe Timestamp
nextDue = Schedule.next . conferenceJobs

sizes :: Conferences -> [Size]
sizes cs = Size "Friends that want to rejoin a conference" (Set.size $ rejoining cs) (Just maxRejoining) : concat
  [ [ Size (name "peers") (Map.size $ cfPeers c) (Just maxPeers)
    , Size (name "frozen peers") (Map.size $ cfFrozen c) (Just maxFrozen)
    , Size (name "peers that left") (length $ cfLeft c) (Just maxLeft)
    , Size (name "connections") (Map.size $ cfConns c) (Just maxConnections)
    ]
  | (n, c) <- Map.toList (conferences cs)
  , let name what = "Conference " <> Text.pack (show n) <> " " <> what ]

runDue :: ConferenceMonad m => m [ConferenceEvent]
runDue = do
  now <- askTime
  cs <- getConferences
  let (due, waiting) = Schedule.takeDue now (conferenceJobs cs)
  putConferences cs { conferenceJobs = waiting }
  concat <$> forM due (\g -> do
    events <- getConference g >>= maybe (return []) (\c -> if cfConnected c then work now g else return [])
    getConference g >>= mapM_ (setConference g . Just)
    return events)
  where
    work now g = do
      let past = maybe False (<= now)
      modifyConference g $ \c -> if past (fst <$> cfRecalled c) then c { cfRecalled = Nothing } else c
      whenConference g cfReconnect $ \_ -> do
        connectToClosest g
        modifyConference g $ \c -> c { cfReconnect = False }
      ping g
      whenConference g (past . cfTitleDue) $ \c -> do
        sent <- sendTitle g (cfTitle c)
        unless sent $ modifyConference g $ \c' -> c' { cfTitleDue = Just (Time.addTime now pingInterval) }
      freezeTimedOut g
    whenConference g p act = getConference g >>= mapM_ (\c -> when (p c) (act c))

connectToClosest :: ConferenceMonad m => ConferenceNumber -> m ()
connectToClosest g = getConference g >>= mapM_ (\c -> do
  (ours, _) <- ourKeys
  let closest = closestOf ours c
      wanted = Set.fromList (map peerRealPk closest)
  let unwanted = [ pk | (pk, conn) <- Map.toList (cfConns c), Set.member Closest (ccReasons conn)
                      , Set.notMember pk wanted ]
  forM_ unwanted $ \pk ->
    removeReason g pk Closest
  forM_ closest $ \p -> addConn g (peerRealPk p) (peerDhtPk p) Closest)

freezeTimedOut :: ConferenceMonad m => ConferenceNumber -> m [ConferenceEvent]
freezeTimedOut g = getConference g >>= \case
  Nothing -> return []
  Just c -> do
    now <- askTime
    concat <$> mapM (freezePeer g)
      [ n | (n, p) <- Map.toList (cfPeers c), n /= cfSelf c, Time.addTime (peerLastActive p) freezeTimeout <= now ]

-- | Restore saved conferences. All other peers are frozen until they come back.
restore :: ConferenceMonad m => [PC.Conference] -> m ()
restore = mapM_ restoreConference

restoreConference :: ConferenceMonad m => PC.Conference -> m (Maybe ConferenceNumber)
restoreConference sc
  | PC.conferenceType sc `notElem` [typeText, typeAv] || BS.length (PC.title sc) > maxNameLength =
      return Nothing
  | otherwise = do
      (realPk, dhtPk) <- ourKeys
      name <- selfName
      now <- askTime
      existing <- findConference (PC.conferenceType sc) (keyBytes $ PC.conferenceId sc)
      if isJust existing then return Nothing else freeNumber (keyBytes $ PC.conferenceId sc) >>= mapM (\g -> do
        let self = (newPeer realPk dhtPk name now) { peerDhtUpdated = True, peerNameUpdated = True }
            -- The client may have saved this long before it stopped. We only use the
            -- differences, and the newest peer counts as active now.
            newest = maximum . map PC.lastActiveTime $ PC.peers sc
            silent p = Time.seconds . toInteger $ newest - PC.lastActiveTime p
            frozen = keepNewest . Map.fromList $
              [ (PC.peerNumber p, newPeer (PC.publicKey p) (PC.dhtPublicKey p) (BS.take maxNameLength $ PC.name p) (Time.addTime now (negate (silent p))))
              | p <- PC.peers sc
              , PC.peerNumber p /= PC.selfPeerNumber sc
              , PC.publicKey p /= realPk
              ]
            c = (emptyConference (PC.conferenceType sc) (keyBytes $ PC.conferenceId sc))
              { cfConnected     = True
              , cfSelf          = PC.selfPeerNumber sc
              , cfPeers         = Map.singleton (PC.selfPeerNumber sc) self
              , cfFrozen        = frozen
              , cfTitle         = PC.title sc
              , cfMessageNumber = PC.messageNumber sc
              , cfLossyNumber   = PC.lossyMessageNumber sc
              }
            -- These peers were there when we saved.
            present p = Time.addTime (peerLastActive p) freezeTimeout >= now
        setConference g (Just c)
        recall g . closestPeers realPk . filter present $ Map.elems frozen
        -- Some friends may be online already.
        mapM_ (tryRejoin g . peerRealPk) frozen
        return g)

nameChanged :: ConferenceMonad m => m ()
nameChanged = do
  name <- selfName
  cs <- Map.toList . conferences <$> getConferences
  forM_ [ g | (g, c) <- cs, cfConnected c ] $ \g -> do
    modifyConference g $ \c -> c
      { cfPeers = Map.adjust (\p -> p { peerName = name }) (cfSelf c) (cfPeers c), cfLastPing = Nothing }
    ping g
\end{code}
