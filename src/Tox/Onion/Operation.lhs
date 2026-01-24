\section{Onion Operation}

\begin{code}
{-# LANGUAGE FlexibleContexts      #-}
{-# LANGUAGE FlexibleInstances     #-}
{-# LANGUAGE LambdaCase            #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE MultiWayIf            #-}
{-# LANGUAGE OverloadedStrings     #-}
{-# LANGUAGE ScopedTypeVariables   #-}
{-# LANGUAGE StrictData            #-}
{-# LANGUAGE UndecidableInstances  #-}
{-# OPTIONS_GHC -fno-warn-orphans  #-}
module Tox.Onion.Operation where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM, forM_, replicateM,
                                                     replicateM_, unless, void,
                                                     when, (<$!>))
import           Control.Monad.State                (StateT, modify, runStateT)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Function                      (on)
import           Data.List                          (find, foldl', nub, nubBy,
                                                     partition, sortOn)
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (catMaybes, fromJust,
                                                     fromMaybe, isJust,
                                                     isNothing)
import           Data.Ord                           (Down (..))
import           Data.Sequence                      (Seq, ViewL (..), (<|), (|>))
import qualified Data.Sequence                      as Seq
import           Data.Text                          (pack)
import           Data.Word                          (Word32, Word64, Word8)

import           Tox.Core.Log                       (MonadLog, logDebug,
                                                     logInfo)
import qualified Tox.Core.Schedule                  as Schedule
import           Tox.Core.Schedule                  (Schedule)
import           Tox.Core.Size                      (Size (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (PlainText (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Distance           as Distance
import qualified Tox.Crypto.Core.Hash               as Hash
import qualified Tox.Crypto.Core.Key                as Key
import           Tox.Crypto.Core.Key                (CombinedKey, CryptoNumber,
                                                     Key, PublicKey)
import           Tox.Crypto.Core.Keyed              (Keyed (..))
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..),
                                                     randomKey, randomNonce,
                                                     randomWord64, uniform,
                                                     uniformSafe)
import           Tox.Network.Core.Networked         (Networked (..))
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.Traffic           (Purpose (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Onion.GroupAnnounce            as GroupAnnounce
import qualified Tox.Onion.Path                     as Path
import           Tox.Onion.Path                     (OnionPath, OnionPathState,
                                                     PathUse (..))
import qualified Tox.Onion.PingArray                as PingArray
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Onion.Tunnel                   as Tunnel


{-------------------------------------------------------------------------------
 -
 - :: Constants.
 -
 ------------------------------------------------------------------------------}

maxAnnounceNodes :: Int
maxAnnounceNodes = 12

maxFriendNodes :: Int
maxFriendNodes = 8

-- | Nodes put in announce responses and DHT public key packets.
maxSentNodes :: Int
maxSentNodes = 4

-- | Announce to a node at the first interval when the node stores our entry and
-- at the second interval otherwise.
announceIntervalStored, announceIntervalUnstored :: TimeDiff
announceIntervalStored   = Time.seconds 15
announceIntervalUnstored = Time.seconds 3

-- | After a node stored us for this long, we announce to it less often.
announceStableAfter :: TimeDiff
announceStableAfter = Time.seconds 90

-- | We pick one of these at random each time, so the nodes take turns. This way we
-- soon find out if they forget us. An announcement lasts for 'announceTimeout'.
announceIntervalsStable :: [TimeDiff]
announceIntervalsStable = map Time.seconds [45 .. 75]

-- | We search for a friend with a new key after this time.
searchKeyLifetime :: TimeDiff
searchKeyLifetime = Time.seconds 60

-- | Stop querying a node after this many consecutive missed responses. Drop the
-- node after 'onionNodeTimeout'.
maxUnansweredRequests :: Int
maxUnansweredRequests = 3

onionNodeTimeout :: TimeDiff
onionNodeTimeout = Time.seconds 15

dhtPkSendInterval, dhtPkDhtSendInterval :: TimeDiff
dhtPkSendInterval = Time.seconds 30
dhtPkDhtSendInterval = Time.seconds 20

-- | The time between sends through the onion. The first few sends are sooner,
-- because one lost packet would otherwise keep a friend away for the whole
-- interval after a restart.
dhtPkInterval :: Int -> TimeDiff
dhtPkInterval sends
  | sends < 3 = Time.seconds 5
  | otherwise = dhtPkSendInterval

-- | Send our DHT key as soon as this many nodes store the friend, because a
-- packet through a single node often gets lost.
dhtPkCoalesceNodes :: Int
dhtPkCoalesceNodes = 2

-- | Wait this long for more nodes after the first node reports storing a friend.
dhtPkCoalesce :: TimeDiff
dhtPkCoalesce = Time.seconds 1

-- | Validity duration for ping IDs and announcements.
announceTimeout :: TimeDiff
announceTimeout = Time.seconds 300

maxAnnounceEntries :: Int
maxAnnounceEntries = 160

packetIdDhtPk, packetIdFriendRequest :: Word8
packetIdDhtPk         = 156
packetIdFriendRequest = 32

-- | Request and response lengths without the packet kind.
announceRequestLength, dataRequestMinLength :: Int
announceRequestLength = 24 + 32 + 32 + 32 + 32 + 8 + 16
dataRequestMinLength  = 32 + 24 + 32 + 16


{-------------------------------------------------------------------------------
 -
 - :: State.
 -
 ------------------------------------------------------------------------------}

class (Monad m, Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m) => OnionNodeMonad m where
  getOnionState :: m OnionState
  putOnionState :: OnionState -> m ()
  getDhtKeyPair :: m KeyPair
  -- | Get the seconds since 1970. Unlike 'askTime', this keeps counting up when our
  -- computer restarts.
  getUnixTime :: m Word64
  -- | Up to the given number of DHT nodes closest to a key.
  getCloseNodes :: Int -> PublicKey -> m [NodeInfo]
  -- | Like 'getCloseNodes', but for a requester at the given address.
  getCloseNodesFor :: SocketAddress -> Int -> PublicKey -> m [NodeInfo]
  -- | DHT nodes for paths. They shouldn't tell where we are in the DHT.
  getPathNodes :: m [NodeInfo]
  -- | Connected TCP relays.
  getTcpRelays :: m [NodeInfo]
  getTcpRelays = return []
  -- | The same relays, in the order for telling a friend with this DHT key.
  getTcpRelaysFor :: Maybe PublicKey -> m [NodeInfo]
  getTcpRelaysFor _ = getTcpRelays
  -- | Send an onion packet to a relay that is the first node of its path.
  sendOnionViaRelay :: NodeInfo -> BS.ByteString -> m ()
  sendOnionViaRelay _ _ = return ()
  -- | For onion responses.
  sendToTcpClient :: Word64 -> BS.ByteString -> m ()
  sendToTcpClient _ _ = return ()
  -- | Send a DHT request to a key via nearby nodes. Return the count of nodes
  -- used.
  sendDhtRequest :: PublicKey -> BS.ByteString -> m Int
  sendDhtRequest _ _ = return 0
  -- | Record a sent request and the payload size before onion wrapping. Count
  -- every copy separately.
  countRequest :: Purpose -> Int -> m ()
  countRequest _ _ = return ()
  -- | We sent our DHT key through the nodes that store the friend. Other data can
  -- go the same way now.
  friendHeld :: PublicKey -> m ()
  friendHeld _ = return ()

getsOnion :: OnionNodeMonad m => (OnionState -> a) -> m a
getsOnion f = f <$!> getOnionState

modifyOnion :: OnionNodeMonad m => (OnionState -> OnionState) -> m ()
modifyOnion f = getOnionState >>= putOnionState . f

instance OnionNodeMonad m => Path.OnionPathMonad (StateT OnionPathState m)

zoomOnionPath :: OnionNodeMonad m => StateT OnionPathState m a -> m a
zoomOnionPath st = do
  s <- getOnionState
  (a, s') <- runStateT st (onionPaths s)
  putOnionState s { onionPaths = s' }
  return a

-- | The answer of an announce node about the key we announced or searched for.
data AnnounceStatus
  = NotStored              -- ^ It gave us a ping ID to announce with.
  | StoresFriend PublicKey -- ^ With their data public key.
  | StoresUs
  deriving (Eq, Show)

-- | A node we announce to or query about a friend.
data OnionNode = OnionNode
  { onNode       :: NodeInfo
  , onStatus     :: AnnounceStatus
  , onPingId     :: Maybe PublicKey
  , onPathNum    :: Maybe Word32
  , onLastSent   :: Maybe Timestamp
  , onUnanswered :: Int
  , onAnswered   :: Bool
  , onStoredSince :: Maybe Timestamp -- ^ When it began to store us, on the path we use now.
  , onInterval   :: TimeDiff -- ^ The time between announcements while it stores us.
  } deriving (Eq, Show)

-- | Announce target: self, a friend or a group search key.
data Target = Self | Friend PublicKey | GroupSearch PublicKey
  deriving (Eq, Ord, Show)

-- | Onion nodes near the chat ID store and return group announcements. All members
-- must ask the same nodes. In toxcore, each member uses a random key. Two members only
-- find each other by luck.
data OnionGroup = OnionGroup
  { ogTempKeys  :: KeyPair
  , ogFirstHop  :: Int -- ^ As 'ofFirstHop'.
  , ogNodes     :: Map PublicKey OnionNode
  , ogAsked     :: Map PublicKey Timestamp
  , ogAnnounce  :: Maybe BS.ByteString -- ^ How to reach us, sent with each request.
  , ogSearching :: Bool -- ^ We search because the group has no peers for us.
  } deriving (Eq, Show)

-- | Group announcements we store for others: the newest 16 per chat ID.
data StoredGroup = StoredGroup
  { sgAnnounces :: [(PublicKey, BS.ByteString)]
  , sgLastSeen  :: Timestamp
  } deriving (Eq, Show)

maxOnionPacketSize :: Int
maxOnionPacketSize = 1400

-- | We use a return data key for this long. As in toxcore, older return data
-- stops working.
returnKeyLifetime :: TimeDiff
returnKeyLifetime = Time.seconds (2 * 60 * 60)

maxStoredAnnounces, maxSentAnnounces, maxStoredGroups, maxExtraDataSize :: Int
maxStoredAnnounces = 16
maxSentAnnounces   = 4
maxStoredGroups    = 512
-- | The most extra data an announce request can have after its own fields (a
-- chat ID and an announcement).
maxExtraDataSize   = 136

-- | Ping ID, search key, data key and sendback data.
announceRequestSize :: Int
announceRequestSize = 32 + 32 + 32 + 8

storedGroupTimeout :: TimeDiff
storedGroupTimeout = Time.seconds 60

-- | Shorter than 'storedGroupTimeout' before nodes expire the announcement.
groupAnnounceInterval :: TimeDiff
groupAnnounceInterval = Time.seconds 50

-- | No node stores the search key of a group, so the node status cannot tell us
-- how often to ask. While the group has no peers for us, we ask each node as
-- often as one that does not store us yet. Once it has peers, they tell us about
-- the others, and we only refresh our announcement.
groupInterval :: OnionGroup -> TimeDiff
groupInterval g
  | ogSearching g = announceIntervalUnstored
  | otherwise = groupAnnounceInterval

data OnionFriend = OnionFriend
  { ofTempKeys         :: KeyPair -- ^ Keeps searches unlinkable to us.
  , ofTempKeysSince    :: Timestamp
  , ofFirstHop         :: Int -- ^ Which of our first hops all searches for this friend start at.
  , ofNodes            :: Map PublicKey OnionNode -- ^ Only ones that answered, so silent ones take no place.
  , ofAsked            :: Map PublicKey OnionNode -- ^ The nearest others we asked, which haven't answered.
  , ofLastDhtPkSent    :: Maybe Timestamp
  , ofLastDhtPkDhtSent :: Maybe Timestamp -- ^ Sent through the DHT.
  , ofDhtPk            :: Maybe PublicKey
  , ofLastNoReplay     :: Word64
  , ofOnline           :: Bool -- ^ Connected, so we don't search.
  , ofSince            :: Timestamp -- ^ When this search started, or started again.
  , ofDhtPkSends       :: Int  -- ^ Through the onion, since the friend was last online.
  , ofHeldSince        :: Maybe Timestamp -- ^ When holders first appeared for a fresh send.
  , ofSentDataPks      :: [PublicKey]     -- ^ Recent friend data keys we sent our DHT key to.
  , ofLastDataPkReset  :: Maybe Timestamp -- ^ Rate-limits early resends on a changed data key.
  } deriving (Eq, Show)

initFriend :: Timestamp -> KeyPair -> Int -> OnionFriend
initFriend now tempKeys hop = OnionFriend
  { ofTempKeys         = tempKeys
  , ofTempKeysSince    = now
  , ofFirstHop         = hop
  , ofNodes            = Map.empty
  , ofAsked            = Map.empty
  , ofLastDhtPkSent    = Nothing
  , ofLastDhtPkDhtSent = Nothing
  , ofDhtPk            = Nothing
  , ofLastNoReplay     = 0
  , ofOnline           = False
  , ofSince            = now
  , ofDhtPkSends       = 0
  , ofHeldSince        = Nothing
  , ofSentDataPks      = []
  , ofLastDataPkReset  = Nothing
  }

-- | Time between two packets for friends. When we start, we look for all of them at
-- once. Routers drop packets if we send thousands in the same moment. 100 friends take
-- about 3 seconds like this.
requestSpacing :: TimeDiff
requestSpacing = Time.milliseconds 4

-- | Query a silent node again after this time. The request may be lost.
repeatWait :: TimeDiff
repeatWait = Time.seconds 3

-- | Search about this often in an hour for all friends together. We save as many
-- announcements by 'announceIntervalsStable'.
maxHourlySearches :: Integer
maxHourlySearches = 2400

-- | The longest wait between two queries for a friend, for this many friends. With more
-- friends, we search less often for each. It's the same for all of them: the nodes near
-- a friend must not find out that we met them recently.
maxSearchWait :: Int -> TimeDiff
maxSearchWait friends = max (Time.seconds 150) . min (Time.seconds 900)
  . Time.milliseconds $ 3600 * 1000 * fromIntegral friends `div` maxHourlySearches

-- | Return the wait before we query the next node that answered. The wait is a
-- quarter of the search time and at most 'maxSearchWait'. This way we query nodes
-- less and less often while the friend stays away.
searchWait :: TimeDiff -> OnionFriend -> Timestamp -> TimeDiff
searchWait longest f now = min longest . Time.milliseconds . (`div` 4) . Time.toMilliseconds
  . max repeatWait $ Time.diffTime now (ofSince f)

data Sendback = Sendback
  { sbTarget  :: Target
  , sbNode    :: NodeInfo
  , sbPathNum :: Word32
  , sbKeys    :: KeyPair -- ^ The keys we asked with. We may use new ones by now.
  } deriving (Eq, Show)

-- | Stored by us as an announce node.
data AnnounceEntry = AnnounceEntry
  { aeDataPk  :: PublicKey
  , aeAddress :: SocketAddress     -- ^ Last relay of the announcing path.
  , aeReturn  :: BS.ByteString     -- ^ Return data to reach the announcer.
  , aeTime    :: Timestamp
  } deriving (Eq, Show)

data OnionState = OnionState
  { onionPaths      :: OnionPathState
  , ourRealKeys     :: KeyPair
  , ourDataKeys     :: KeyPair -- ^ Others encrypt onion data to us with this.
  , selfNodes       :: Map PublicKey OnionNode
  , selfAsked       :: Map PublicKey Timestamp
  , onionFriends    :: Map PublicKey OnionFriend
  , sendbacks       :: PingArray.PingArray Sendback
  , returnKey       :: CombinedKey -- ^ Seals return data when relaying.
  , returnKeySince  :: Maybe Timestamp
  , pingIdSecret    :: BS.ByteString
  , announceEntries :: Map PublicKey AnnounceEntry
  , pathNodes       :: [NodeInfo] -- ^ From announce responses, for paths, newest first.
  , oldPathNodes    :: [NodeInfo] -- ^ As 'pathNodes', but they may be gone by now.
  , bootstrapNodes  :: [NodeInfo] -- ^ As 'pathNodes', from bootstrapping and saves.
  , onionTcpOnly    :: Bool -- ^ Without UDP, paths start at a TCP relay.
  , fewNodesSince   :: Maybe Timestamp -- ^ When we started to have some nodes, but not enough for a path.
  , onionTrying     :: Maybe Timestamp -- ^ Since when we have been looking for a path that works.
  , onionTried      :: Maybe Timestamp -- ^ When we last asked unknown nodes.
  , onionSilence    :: Maybe (Int, Timestamp) -- ^ How many announcements we sent since the last answer, up to 'requestsAtOnce', and when. See 'expectAnswer'.
  , onionConnected  :: Int  -- ^ Goes up while we're announced, down while not.
  , onionWorked     :: Bool -- ^ A path worked since we were last offline.
  , onionAnnounced  :: Bool -- ^ We were announced since we were last offline.
  , onionGroups     :: Map PublicKey OnionGroup -- ^ By chat ID.
  , storedGroups    :: Map BS.ByteString StoredGroup -- ^ By chat ID.
  , ownGroups       :: Map BS.ByteString (PublicKey, BS.ByteString) -- ^ Our own open group announces, pinned by chat ID.
  , onionJobs       :: Schedule OnionJob
  , onionQueue      :: Seq OnionJob -- ^ Jobs for friends that are due and wait for their turn.
  , nextRequest     :: Timestamp -- ^ When we can send something for the next friend. See 'requestSpacing'.
  }

data OnionEvent
  = FriendDhtPkFound PublicKey PublicKey [NodeInfo] -- ^ Friend, its DHT key and nodes near it.
  | FriendRequestReceived PublicKey BS.ByteString    -- ^ Sender and the request after its packet ID.
  | GroupAnnouncesFound BS.ByteString BS.ByteString -- ^ Chat ID and packed announcements of its peers.
  deriving (Eq, Show)

initState :: MonadRandomBytes m => KeyPair -> m OnionState
initState realKeys = do
  dataKeys <- newKeyPair
  retKey <- randomKey
  secret <- randomBytes 32
  return OnionState
    { onionPaths      = Path.emptyPathState
    , ourRealKeys     = realKeys
    , ourDataKeys     = dataKeys
    , selfNodes       = Map.empty
    , selfAsked       = Map.empty
    , onionFriends    = Map.empty
    , sendbacks       = PingArray.empty 1024 (Time.seconds 10)
    , returnKey       = retKey
    , returnKeySince  = Nothing
    , pingIdSecret    = secret
    , announceEntries = Map.empty
    , pathNodes       = []
    , oldPathNodes    = []
    , bootstrapNodes  = []
    , onionTcpOnly    = False
    , fewNodesSince   = Nothing
    , onionTrying     = Nothing
    , onionTried      = Nothing
    , onionSilence    = Nothing
    , onionConnected  = 0
    , onionWorked     = False
    , onionAnnounced  = False
    , onionGroups     = Map.empty
    , storedGroups    = Map.empty
    , ownGroups       = Map.empty
    , onionJobs       = Schedule.empty
    , onionQueue      = Seq.empty
    , nextRequest     = Time.fromSeconds 0
    }

maxPathNodes :: Int
maxPathNodes = 32

maxAsked :: Int
maxAsked = 128

-- | Remember this many silent nodes per friend to query them less often.
maxSilentNodes :: Int
maxSilentNodes = 4 * maxFriendNodes

recordAsked :: Timestamp -> TimeDiff -> PublicKey -> Map PublicKey Timestamp -> Map PublicKey Timestamp
recordAsked now interval pk =
  Map.fromList . take maxAsked . sortOn (Down . snd) . Map.toList
    . Map.insert pk now
    . Map.filter (\t -> not (Time.due now interval (Just t)))

sizes :: OnionState -> [Size]
sizes onion =
  [ Size "Onion announcements we store" (Map.size $ announceEntries onion) (Just maxAnnounceEntries)
  , Size "Onion requests we wait for" (Map.size . PingArray.paEntries $ sendbacks onion)
      (Just . PingArray.paSize $ sendbacks onion)
  , Size "Onion path nodes" (length $ pathNodes onion) (Just maxPathNodes)
  , Size "Old onion path nodes" (length $ oldPathNodes onion) (Just maxPathNodes)
  , Size "Onion bootstrap nodes" (length $ bootstrapNodes onion) (Just maxPathNodes)
  , Size "Onion friend searches" (Map.size $ onionFriends onion) Nothing
  , Size "Groups announced to us" (Map.size $ storedGroups onion) (Just maxStoredGroups)
  , Size "Own groups pinned" (Map.size $ ownGroups onion) Nothing
  ]

-- | Add new nodes to the pool, keeping the newest 'maxPathNodes' like the ring
-- buffers in toxcore.
addNewest :: [NodeInfo] -> [NodeInfo] -> [NodeInfo]
addNewest nodes pool = take maxPathNodes $ foldl' add pool nodes
  where
    add acc n
      | NodeInfo.protocol n /= UDP || NodeInfo.publicKey n `elem` map NodeInfo.publicKey acc = acc
      | otherwise = n : acc

addPathNodes, addBootstrapNodes :: OnionNodeMonad m => [NodeInfo] -> m ()
addPathNodes nodes = modifyOnion $ \s -> s { pathNodes = addNewest nodes (pathNodes s) }
addBootstrapNodes nodes = modifyOnion $ \s -> s { bootstrapNodes = addNewest nodes (bootstrapNodes s) }

-- | Nodes to build paths from besides the DHT nodes.
pathPool :: OnionState -> [NodeInfo]
pathPool s = nubBy ((==) `on` NodeInfo.publicKey) $ pathNodes s ++ oldPathNodes s ++ bootstrapNodes s

-- | If DHT nodes answer us, we only use other path nodes (like bootstrap nodes
-- that may not be reachable) when there are too few.
withPool :: Int -> [NodeInfo] -> [NodeInfo] -> [NodeInfo]
withPool n close pool
  | length close >= n = close
  | otherwise         = close ++ filter ((`notElem` map NodeInfo.publicKey close) . NodeInfo.publicKey) pool

zeroKey :: PublicKey
zeroKey = fromJust . Sodium.decode $ BS.replicate 32 0

sendTo :: OnionNodeMonad m => SocketAddress -> Packet RawPayload -> m ()
sendTo addr = sendPacket (NodeInfo UDP addr zeroKey)

encodeStrict :: Binary.Binary a => a -> BS.ByteString
encodeStrict = LBS.toStrict . Binary.encode

decodeStrict :: Binary.Binary a => BS.ByteString -> Maybe a
decodeStrict = Box.decode . PlainText


{-------------------------------------------------------------------------------
 -
\end{code}

To search/announce itself to peers, toxcore keeps the 8 closest peers (12 for
announcing) to each key it is searching (or announcing itself to).  To
populate these it starts by sending announce requests to random peers for all
the public keys it is searching for.  It then recursively searches closer and
closer peers (DHT distance function) until it no longer finds any.  It is
important to make sure it is not too aggressive at searching the peers as some
might no longer be online but peers might still send announce responses with
their information. Toxcore keeps lists of last pinged nodes for each key
searched so as not to ping dead nodes too aggressively.

Toxcore decides if it will send an announce packet to one of the 4 peers in the
announce response by checking if the peer would be stored as one of the stored
closest peers if it responded; if it would not be it doesn't send an announce
request, if it would be it sends one.

Peers are only put in the closest peers array if they respond to an announce
request.  If the peers fail to respond to 3 announce requests they are deemed
timed out and removed.  When sending an announce request to a peer to which we
have been announcing ourselves for at least 90 seconds and which has failed to
respond to the previous 2 requests, toxcore uses a random path for the request.
This reduces the chances that a good node will be removed due to bad paths.

The reason for the numbers of peers being 8 and 12 is that lower numbers might
make searching for and announcing too unreliable and a higher number too
bandwidth/resource intensive.

Toxcore uses \texttt{ping\_array} (see \texttt{ping\_array}) for the 8 byte
sendback data in announce packets to store information that it will need to
handle the response (key to decrypt it, why was it sent? (to announce ourselves
or to search? For what key? and some other info)).  For security purposes it
checks to make sure the packet was received from the right ip/port and checks
if the key in the unencrypted part of the packet is the right public key.

For peers we are announcing ourselves to, if we are not announced to them
toxcore tries every 3 seconds to announce ourselves to them until they return
that we have announced ourselves to them, then initially toxcore sends an
announce request packet every 15 seconds to see if we are still announced and
reannounce ourselves at the same time.  Toxcore sends every announce packet
with the \texttt{ping\_id} previously received from that peer with the same
path (if possible).  Toxcore use a timeout of 120 seconds rather than 15
seconds if we have been announcing to the peer for at least 90 seconds, and
the onion path we are are using for the peer has also been alive for at least
90 seconds, and we have not been waiting for at least 15 seconds for a
response to a request sent to the peer, nor for at least 10 seconds for a
response to a request sent via the path. The timeout of at most 120 seconds
means a \texttt{ping\_id} received in the last packet will not have had time
to expire (300 second minimum timeout) before it is resent 120 seconds later.

We do the same with 45 to 75 seconds, whatever the age of the path.  If a node that
stored us doesn't any more, we ask all others after 15 seconds.  This leaves about
40\% of the requests.  We use what we save to search for friends.

Many of the nodes that we know when we start can be gone.  A request only gets an
answer if all nodes on its path are there, and the one that we ask.  If half of them
are gone, only one request in eight gets through, even if the path starts at a relay.
Toxcore asks up to six random nodes every second then, and tries six paths at a time.
Until a path works, we take a new one for each request, and don't count missing answers
against a node.  We also prefer nodes that work:

\begin{itemize}
  \item A node works if it answered us, or was on a path that worked.  A relay that
    connects us is also a node, so it can be on a path as well.  It knows our address, so
    we only ask it if there is no other node.
  \item If six requests in a row get no answer within 10 seconds, all nodes may be gone.
    The same goes for when we were offline.  Then they have to answer again before we rely
    on them.  We only count requests to nodes that answered us before.  Many others are
    behind a router, and only answer the nodes that they know.
  \item If we know three nodes that work, besides our relays, we only use those for our
    paths.  We ask the 12 nearest ones every 3 seconds.
  \item If we know fewer, we send six requests every second, each to another node that may
    be gone.  This one is also on the path, so a request only needs three nodes.  The
    others are our relays, or random nodes if we don't have enough.
  \item If this doesn't work for some time, we wait for a quarter of that time before we
    try again, but at most 15 seconds.
\end{itemize}

A node only stores us if our second request comes through the same path as the first one.
So we use this path again, even if new paths start at another node by now.

A path never starts at the node that we ask.  That node would know our address and our
key.  With UDP, we wait until 12 nodes have answered in the DHT, or for 0.3 seconds
after the third one.  If we didn't, we would choose our first hops from the fastest
three.

For friends this is slightly different.  We start searching for friends as soon
as the onion paths work, before we are announced.  Assuming a perfect network,
we would only need to do a search for friend public keys only when first
starting the instance (or going offline and back online) as peers starting up
after us would be able to find us immediately just by searching for us.  When 2
friends start at the same time, neither can find the other until both are
announced.  Searches before that don't slow down later ones: once we are
announced, we search for every friend at the fastest rate again.  This only happens
the first time after we were offline.  The nodes near our key can say that they don't
store us, and then that they do.  If this started all our searches again, somebody
who runs these nodes and watches other keys could see who our friends are.

The nodes near a friend's key see the temporary key we search with.  Toxcore uses one
for each friend as long as it runs, so these nodes know when the same peer searches
again.  We take a new one after a minute.  Once we search rarely, each node sees a
different key every time.

For this reason, after the peer is announced successfully, for 17 seconds
announce packets are sent aggressively every 3 seconds to each known close peer
(in the list of 8 peers) to search aggressively for peers that know the peer we
are searching for.

After this, toxcore sends requests once per 15 seconds initially, then
uses linear backoff to increase the interval.  In detail, the interval used
when searching for a given friend is at least 15 and at most 2400 seconds, and
within these bounds is calculated as one quarter of the time since we began
searching for the friend, or since the friend was last seen. For this purpose,
a friend is considered to be seen when some peer reports that the friend is
announced, or we receive a DHT Public Key packet from the friend, or we obtain
a new DHT key for them from a group, or a friend connection for the friend
goes offline.

We also wait for a quarter of the time, but at most 150 seconds, or longer with more
than 100 friends.  Usually, friends find us when they start.  This is for when they
don't, for example because the network was split.

A client with many friends would send thousands of requests in the same moment
when it starts.  Routers drop most of them, and then it takes a long time to
find the friends who are online.  An implementation should spread these
requests, for example with one every 4 milliseconds, and give every friend a
turn before it asks for the first one again.

There are other ways this could be done and which would still work but, if
making your own implementation, keep in mind that these are likely not the most
optimized way to do things.

\begin{code}
 - :: Announcing and searching.
 -
 ------------------------------------------------------------------------------}

-- | Does nothing if we're searching already.
startFriendSearch :: OnionNodeMonad m => PublicKey -> m ()
startFriendSearch friendPk = do
  known <- getsOnion $ Map.member friendPk . onionFriends
  unless known $ do
    tempKeys <- newKeyPair
    hop <- newFirstHop
    now <- askTime
    modifyOnion $ \s -> s { onionFriends = Map.insert friendPk (initFriend now tempKeys hop) (onionFriends s) }
    reschedule friendPk

newFirstHop :: OnionNodeMonad m => m Int
newFirstHop = uniform [0 .. Path.firstHopCount - 1]

-- | Prune expired paths and announce ourselves. Friends and follow-up
-- announcements also run on their own deadlines in 'runDue'.
doOnion :: OnionNodeMonad m => m ()
doOnion = do
  now' <- askTime
  since <- getsOnion returnKeySince
  case since of
    Nothing -> modifyOnion $ \s -> s { returnKeySince = Just now' }
    Just t | Time.addTime t returnKeyLifetime <= now' -> do
      key <- randomKey
      modifyOnion $ \s -> s { returnKey = key, returnKeySince = Just now' }
    _ -> return ()
  zoomOnionPath Path.prunePaths
  announce Self
  now <- askTime
  (firstNodes, others) <- hops
  let reachable = not (null firstNodes)
      count = Map.size $ Map.fromList [ (NodeInfo.publicKey n, ()) | n <- firstNodes ++ others ]
      few = if reachable && count < Path.pathLength then Just now else Nothing
  modifyOnion $ \s -> s { fewNodesSince = (fewNodesSince s <|> few) <* few }
  isSmall <- getsOnion $ maybe False ((<= now) . (`Time.addTime` smallNetworkWait)) . fewNodesSince
  zoomOnionPath . modify $ \s -> s { Path.mayRepeat = isSmall }
  modifyOnion $ \s ->
    let connected = if reachable && isAnnounced now s
          then min (2 * connectedRuns) (onionConnected s + 1)
          else max 0 (onionConnected s - 1)
    -- Nodes only time out when they don't answer a request. If we can't send any,
    -- we forget them once we're offline.
    in (if reachable || connected >= connectedRuns then s else forgetNetwork s) { onionConnected = connected }
  groupKeys <- getsOnion $ Map.keys . onionGroups
  mapM_ (announce . GroupSearch) groupKeys
  modifyOnion $ \s ->
    s { storedGroups = Map.filter (\g -> Time.addTime (sgLastSeen g) storedGroupTimeout > now') (storedGroups s) }

-- | After this time, we use nodes more than once in a path if we don't know enough.
smallNetworkWait :: TimeDiff
smallNetworkWait = Time.seconds 5

-- | All nodes may be gone. They have to answer again before we rely on them.
doubtNodes :: OnionState -> OnionState
doubtNodes s = s
  { selfNodes    = Map.map (newOnionNode . onNode) (selfNodes s)
  , pathNodes    = []
  , oldPathNodes = take maxPathNodes . nubBy ((==) `on` NodeInfo.publicKey) $ pathNodes s ++ oldPathNodes s
  , onionTried   = Nothing
  , onionSilence = Nothing
  }

-- | Check if one of our paths works. If not, we have to look for one.
hasPath :: OnionState -> Bool
hasPath s = onionWorked s && isNothing (onionTrying s)

-- | When we stop waiting for an answer, because nobody answered so many announcements.
silentAt :: OnionState -> Maybe Timestamp
silentAt s = case onionSilence s of
  Just (count, time) | count >= requestsAtOnce -> Just $ Time.addTime time Path.confirmedPathTimeout
  _                                            -> Nothing

-- | Remember that we sent an announcement to this node. If it never answered, its silence
-- doesn't tell us anything, unless there is no other node.
expectAnswer :: Timestamp -> OnionNode -> OnionState -> OnionState
expectAnswer now node s
  | not (hasPath s) = s { onionTrying = onionTrying s <|> Just now }
  | onAnswered node || null (answering now s) = s { onionSilence = Just $ maybe (1, now) more (onionSilence s) }
  | otherwise = s
  where more (count, time) = if count < requestsAtOnce then (count + 1, now) else (count, time)

-- | We're offline, and may come back in another network.
forgetNetwork :: OnionState -> OnionState
forgetNetwork s = (doubtNodes s)
  { selfNodes      = Map.empty
  , onionPaths     = Path.forgetFirstHops (onionPaths s)
  , onionTrying    = Nothing
  , onionWorked    = False
  , onionAnnounced = False
  }

-- | Pick a usable path, lazily creating one in a random slot from current DHT,
-- pool, or relay nodes when needed.
selectPathFor :: OnionNodeMonad m => PathUse -> NodeInfo -> Maybe Word32 -> m (Maybe OnionPath)
selectPathFor use to mPreferred = do
  tcpOnly <- getsOnion onionTcpOnly
  relays <- getTcpRelays
  (firstNodes, candidates) <- hops
  let nodes = case use of
        Trying some -> some
        _           -> candidates
  zoomOnionPath $ Path.selectOrCreatePath use tcpOnly relays firstNodes nodes (NodeInfo.publicKey to) mPreferred

-- | Return candidates for the first and the other hops of a new path. Without
-- UDP or DHT nodes, we start at a relay.
hops :: OnionNodeMonad m => m ([NodeInfo], [NodeInfo])
hops = do
  tcpOnly <- getsOnion onionTcpOnly
  reachable <- onlyReachable
  nodes <- reachable <$> getPathNodes
  relays <- reachable <$> getTcpRelays
  (answered, ofRelays, unknown) <- knownNodes
  let isEnough = (>= Path.pathLength) . length
      candidates = fromMaybe (answered ++ ofRelays ++ unknown) $ find isEnough [answered, answered ++ ofRelays]
  return (if tcpOnly || null nodes then relays else candidates, candidates)

-- | Return the nodes that answered us or were on a path that worked, the nodes of our
-- relays, and those that may be gone.
knownNodes :: OnionNodeMonad m => m ([NodeInfo], [NodeInfo], [NodeInfo])
knownNodes = do
  s <- getOnionState
  reachable <- onlyReachable
  nodes <- reachable <$> getPathNodes
  relays <- getTcpRelays
  let isIn list = (`elem` map NodeInfo.publicKey list) . NodeInfo.publicKey
      (ofRelays, rest) = partition (isIn relays) . filter (not . isIn nodes) . reachable $ pathPool s
      (worked, unknown) = partition (isIn (pathNodes s)) rest
  return (withPool maxAnnounceNodes nodes worked, ofRelays, unknown)

-- | Leave out the nodes in our own network, because nobody outside can reach them. If we
-- can't reach anybody outside, leave out all others instead. Some networks block UDP. Then
-- all DHT nodes that answer us are in our network, but a relay isn't.
onlyReachable :: OnionNodeMonad m => m ([NodeInfo] -> [NodeInfo])
onlyReachable = do
  known <- (++) <$> getPathNodes <*> getTcpRelays
  let isInside = SocketAddress.isLan . NodeInfo.address
  return $ filter ((== all isInside known) . isInside)

-- | Search frequently again. Earlier searches may have missed online friends
-- while the onion was down or we were away.
searchAfresh :: OnionNodeMonad m => m ()
searchAfresh = do
  now <- askTime
  modifyOnion $ \s -> s { onionFriends = Map.map (\f -> f { ofSince = now }) (onionFriends s) }
  mapM_ reschedule =<< getsOnion (Map.keys . onionFriends)

removeFriend :: OnionNodeMonad m => PublicKey -> m ()
removeFriend pk = modifyOnion $ \s -> s
  { onionFriends = Map.delete pk (onionFriends s)
  , sendbacks = PingArray.remove ((== Friend pk) . sbTarget) (sendbacks s)
  , onionJobs = Schedule.cancel (FriendSearch pk) . Schedule.cancel (FriendDhtKey pk) $ onionJobs s
  }

-- | Scheduled onion work: self announcements and offline friend lookups.
data OnionJob
  = SelfAnnounce
  | FriendSearch PublicKey
  | FriendDhtKey PublicKey
  | NextFriend -- ^ Run the first job in the queue.
  deriving (Eq, Ord, Show)

nextDue :: OnionState -> Maybe Timestamp
nextDue = Schedule.next . onionJobs

runDue :: OnionNodeMonad m => m ()
runDue = do
  now <- askTime
  (due, waiting) <- getsOnion $ Schedule.takeDue now . onionJobs
  modifyOnion $ \s -> s { onionJobs = waiting }
  forM_ due $ \case
    SelfAnnounce -> announce Self
    job@(FriendSearch _) -> enqueue job (|> job)
    -- We found this friend, so it doesn't have to wait for all searches.
    job@(FriendDhtKey _) -> enqueue job (job <|)
    NextFriend -> return ()
  runQueue
  where
    enqueue job add = modifyOnion $ \s -> if job `elem` onionQueue s then s else s { onionQueue = add (onionQueue s) }

-- | Run the jobs in the queue. After each packet, the next friend has to wait.
runQueue :: OnionNodeMonad m => m ()
runQueue = do
  now <- askTime
  s <- getOnionState
  case Seq.viewl (onionQueue s) of
    job :< rest
      | nextRequest s > now -> modifyOnion $ \s' -> s' { onionJobs = Schedule.at (nextRequest s) NextFriend (onionJobs s') }
      | otherwise -> do
          modifyOnion $ \s' -> s' { onionQueue = rest }
          runFriendJob job
          runQueue
    EmptyL -> return ()

-- | Run a job from the queue. The friend can be online by now.
runFriendJob :: OnionNodeMonad m => OnionJob -> m ()
runFriendJob job = do
  now <- askTime
  s <- getOnionState
  let isOffline pk = maybe False (not . ofOnline) (Map.lookup pk (onionFriends s))
  case job of
    -- Only search if the onion works. If it never did, 'searchAfresh' starts the
    -- job again once it does.
    FriendSearch pk | isOffline pk, onionWorked s -> do
      when (onionWorks now s) $ announce (Friend pk)
      scheduleSearch Ran pk
    FriendDhtKey pk | isOffline pk -> sendDhtPkIfDue pk >> scheduleDhtKey Ran pk
    _ -> return ()

-- | Count a packet for a friend. This delays the next friend in the queue.
countForFriend :: OnionNodeMonad m => m ()
countForFriend = do
  now <- askTime
  modifyOnion $ \s -> s { nextRequest = Time.addTime (max now (nextRequest s)) requestSpacing }

-- | We work out the next turn of a job after it ran, or after the friend
-- changed.
data Turn = Ran | Changed
  deriving (Eq, Show)

scheduleSelfAnnounce :: OnionNodeMonad m => Turn -> m ()
scheduleSelfAnnounce turn = do
  now <- askTime
  s <- getOnionState
  let mDue = selfAnnounceDue now s
      next t
        | t > now     = t
        | turn == Ran = Time.addTime now announceIntervalUnstored
        | otherwise   = now
  modifyOnion $ \st -> st
    { onionJobs = maybe (Schedule.cancel SelfAnnounce) (flip Schedule.at SelfAnnounce . next) mDue (onionJobs st) }

-- | Next time a self-announce node is due, including when the path for a
-- stored node times out and drops the interval back to 3 s.
selfAnnounceDue :: Timestamp -> OnionState -> Maybe Timestamp
selfAnnounceDue now s = minimum <$> nonEmpty (catMaybes [silentAt s, if hasPath s then Nothing else nextTry s] ++ map nodeDue live)
  where
    live = filter (isLive (hasPath s)) . Map.elems $ selfNodes s
    nodeDue node = case (onStatus node, onPathNum node >>= \num -> Path.findAnnouncePath now num (onionPaths s)) of
      (StoresUs, Just path) ->
        let storedAt = maybe now (`Time.addTime` storedInterval node) (onLastSent node)
            unstoredAt = maybe now (`Time.addTime` announceIntervalUnstored) (onLastSent node)
        in min storedAt (max unstoredAt (Path.pathTimeoutAt path))
      _ -> maybe now (\t -> Time.addTime t (tryWait announceIntervalUnstored s t)) (onLastSent node)

selfNodeInterval :: Timestamp -> OnionState -> OnionNode -> TimeDiff
selfNodeInterval now s node
  | onStatus node == StoresUs, Just num <- onPathNum node
  , isJust (Path.findAnnouncePath now num (onionPaths s)) = storedInterval node
  | otherwise = maybe announceIntervalUnstored (tryWait announceIntervalUnstored s) (onLastSent node)

-- | The interval for a node that stores us. If it didn't answer, try again soon.
storedInterval :: OnionNode -> TimeDiff
storedInterval node = if onUnanswered node > 0 then announceIntervalStored else onInterval node

-- | Reschedule the jobs of a friend after something that may bring their turns
-- forward.
reschedule :: OnionNodeMonad m => PublicKey -> m ()
reschedule pk = scheduleSearch Changed pk >> scheduleDhtKey Changed pk

-- | Schedule the next friend search for when a node is due, or for now if we
-- know too few nodes. If the due time is in the past right after a turn, the
-- request couldn't be sent. Wait at least for 'repeatWait'.
scheduleSearch :: OnionNodeMonad m => Turn -> PublicKey -> m ()
scheduleSearch turn pk = getsOnion longestWait >>= \longest -> whileOffline pk $ \now f ->
  let times = [ now | length (wantedNodes pk f) < maxFriendNodes ] ++ map fst (searchTurns longest pk f)
      adjust t = if turn == Ran && t <= now then Time.addTime now (max repeatWait (searchWait longest f now)) else t
  in Schedule.at (minimum $ map adjust times) (FriendSearch pk)

longestWait :: OnionState -> TimeDiff
longestWait = maxSearchWait . Map.size . onionFriends

scheduleDhtKey :: OnionNodeMonad m => Turn -> PublicKey -> m ()
scheduleDhtKey turn pk = whileOffline pk $ \now f ->
  maybe (Schedule.cancel (FriendDhtKey pk)) (`Schedule.at` FriendDhtKey pk) (dhtKeyDue turn now f)

whileOffline :: OnionNodeMonad m
             => PublicKey -> (Timestamp -> OnionFriend -> Schedule OnionJob -> Schedule OnionJob) -> m ()
whileOffline pk f = do
  now <- askTime
  mFriend <- getsOnion $ Map.lookup pk . onionFriends
  forM_ mFriend $ \friend -> unless (ofOnline friend) $
    modifyOnion $ \s -> s { onionJobs = f now friend (onionJobs s) }

-- | Return the nodes nearest to the friend. Leave out nodes that missed too many
-- requests.
wantedNodes :: PublicKey -> OnionFriend -> [OnionNode]
wantedNodes pk f = take maxFriendNodes . sortOn (Distance.xorDistance pk . NodeInfo.publicKey . onNode)
  . filter ((< maxUnansweredRequests) . onUnanswered) $ Map.elems (ofNodes f) ++ Map.elems (ofAsked f)

-- | The nodes that answered our last request, the oldest first.
answeredNodes :: OnionFriend -> [OnionNode]
answeredNodes f = map snd $ sortOn fst [ (t, n) | n <- Map.elems (ofNodes f), Just t <- [onLastSent n], onUnanswered n == 0 ]

-- | Return whether one of the actions worked. Don't try the others after that.
firstM :: Monad m => (a -> m Bool) -> [a] -> m Bool
firstM act = foldr (\a rest -> act a >>= \ok -> if ok then return True else rest) (return False)

-- | Return nodes with the time of their next request. Silent nodes never take the
-- turn of nodes that answered.
searchTurns :: TimeDiff -> PublicKey -> OnionFriend -> [(Timestamp, OnionNode)]
searchTurns longest pk f = [ (ofSince f, n) | n <- Map.elems (ofNodes f), isNothing (onLastSent n) ]
  ++ [ (Time.addTime t repeatWait, n) | (t, n) <- asked ++ silent, onUnanswered n `elem` [1 .. maxUnansweredRequests - 1] ]
  ++ take 1 [ (Time.addTime latest (searchWait longest f latest), n) | (_, n) <- asked, onUnanswered n == 0 ]
  where
    asked = sortOn fst [ (t, n) | n <- Map.elems (ofNodes f), Just t <- [onLastSent n] ]
    silent = [ (t, n) | n <- wantedNodes pk f, not (onAnswered n), Just t <- [onLastSent n] ]
    latest = maximum (map fst asked)

-- | When our DHT key is next due over the onion. For an initial send, wait
-- briefly after the first storing reply so peers answering together join the
-- batch, or send at once once 'dhtPkCoalesceNodes' store the friend.
onionDhtPkDue :: Timestamp -> OnionFriend -> Maybe Timestamp
onionDhtPkDue now f
  | null holders = Nothing
  | otherwise = case ofLastDhtPkSent f of
      Just t -> Just (Time.addTime t (dhtPkInterval (ofDhtPkSends f)))
      Nothing
        | length holders >= dhtPkCoalesceNodes -> Just now
        | Just since <- ofHeldSince f          -> Just (Time.addTime since dhtPkCoalesce)
        | otherwise                            -> Just now
  where
    holders = friendHolders f

-- | Compute when to send the local DHT key next via friend nodes or via DHT
-- after learning the friend DHT key. If a route is still due right after a
-- turn, the route failed and waits a full interval.
dhtKeyDue :: Turn -> Timestamp -> OnionFriend -> Maybe Timestamp
dhtKeyDue turn now f = minimum <$> nonEmpty (catMaybes [byOnion, byDht])
  where
    byOnion = adjust (dhtPkInterval (ofDhtPkSends f)) <$> onionDhtPkDue now f
    byDht = adjust dhtPkDhtSendInterval (maybe now (`Time.addTime` dhtPkDhtSendInterval) (ofLastDhtPkDhtSent f)) <$ ofDhtPk f
    adjust interval t
      | t > now     = t
      | turn == Ran = Time.addTime now interval
      | otherwise   = now

-- | We must be announced for this many 'doOnion' runs to be online. Toxcore
-- waits 3 seconds, and goes offline just as slowly.
connectedRuns :: Int
connectedRuns = 2

isConnected :: OnionState -> Bool
isConnected s = onionConnected s >= connectedRuns

-- | Announced to at least half the nodes that answer us.
isAnnounced :: Timestamp -> OnionState -> Bool
isAnnounced now s = announced > 0 && length live `div` 2 <= announced
  where
    live = answering now s
    announced = length $ filter ((== StoresUs) . onStatus) live

-- | True when a node answers through an onion path and searches can run.
onionWorks :: Timestamp -> OnionState -> Bool
onionWorks now = not . null . answering now

-- | The nodes we announce to that answer us.
answering :: Timestamp -> OnionState -> [OnionNode]
answering now = filter (\n -> onAnswered n && not (timedOut now n)) . Map.elems . selfNodes

setFriendOnline :: OnionNodeMonad m => PublicKey -> Bool -> m ()
setFriendOnline pk online = do
  now <- askTime
  modifyOnion $ \s -> s { onionFriends = Map.adjust (update now) pk (onionFriends s) }
  if online
    then modifyOnion $ \s -> s { onionJobs = Schedule.cancel (FriendSearch pk) . Schedule.cancel (FriendDhtKey pk) $ onionJobs s }
    else reschedule pk
  where
    -- An offline friend may have restarted with a new clock and a new onion
    -- data key. Clear stale stored status so we re-verify its data key before
    -- spending DHT-key sends.
    invalidateNode n = n { onStatus = NotStored, onLastSent = Nothing, onUnanswered = 0 }
    update now f
      | ofOnline f && not online = f
          { ofOnline          = False
          , ofNodes           = Map.map invalidateNode (ofNodes f)
          , ofAsked           = Map.empty
          , ofSince           = now
          , ofLastNoReplay    = 0
          , ofDhtPkSends      = 0
          , ofLastDhtPkSent   = Nothing
          , ofHeldSince       = Nothing
          , ofSentDataPks     = []
          , ofLastDataPkReset = Nothing
          }
      | otherwise = f { ofOnline = online }

targetKey :: OnionState -> Target -> PublicKey
targetKey s Self             = KeyPair.publicKey $ ourRealKeys s
targetKey _ (Friend pk)      = pk
targetKey _ (GroupSearch pk) = pk

targetNodes :: OnionState -> Target -> Map PublicKey OnionNode
targetNodes s Self        = selfNodes s
targetNodes s (Friend pk) = maybe Map.empty ofNodes $ Map.lookup pk (onionFriends s)
targetNodes s (GroupSearch pk) = maybe Map.empty ogNodes $ Map.lookup pk (onionGroups s)

setTargetNodes :: Target -> Map PublicKey OnionNode -> OnionState -> OnionState
setTargetNodes Self nodes s = s { selfNodes = nodes }
setTargetNodes (Friend pk) nodes s =
  s { onionFriends = Map.adjust (\f -> f { ofNodes = nodes }) pk (onionFriends s) }
setTargetNodes (GroupSearch pk) nodes s =
  s { onionGroups = Map.adjust (\g -> g { ogNodes = nodes }) pk (onionGroups s) }

maxTargetNodes :: Target -> Int
maxTargetNodes Self            = maxAnnounceNodes
maxTargetNodes (Friend _)      = maxFriendNodes
maxTargetNodes (GroupSearch _) = maxFriendNodes

timedOut :: Timestamp -> OnionNode -> Bool
timedOut now n = onUnanswered n >= maxUnansweredRequests
  && maybe True (\t -> Time.addTime t onionNodeTimeout < now) (onLastSent n)

closestNodes :: Timestamp -> Int -> PublicKey -> Map PublicKey OnionNode -> Map PublicKey OnionNode
closestNodes now limit key =
  Map.fromList . take limit . sortOn (\(k, n) -> (not (onAnswered n), Distance.xorDistance key k)) . Map.toList
    . Map.filter (not . timedOut now)

newOnionNode :: NodeInfo -> OnionNode
newOnionNode node = OnionNode
  { onNode       = node
  , onStatus     = NotStored
  , onPingId     = Nothing
  , onPathNum    = Nothing
  , onLastSent   = Nothing
  , onUnanswered = 0
  , onAnswered   = False
  , onStoredSince = Nothing
  , onInterval   = announceIntervalStored
  }

-- | Announce to the nodes of the target that are due an announcement.
announce :: OnionNodeMonad m => Target -> m ()
announce (Friend pk) = searchFriend pk
announce Self = do
  now <- askTime
  modifyOnion $ \s -> if maybe False (<= now) (silentAt s) then (doubtNodes s) { onionTrying = Just now } else s
  works <- getsOnion hasPath
  (answered, ofRelays, unknown) <- knownNodes
  if | works                               -> askNear Announcing Self
     | length answered >= Path.pathLength -> askNear (Trying answered) Self
     | otherwise                           -> tryUnknown (answered ++ ofRelays) unknown
announce target = askNear Announcing target

-- | Ask the nodes near our key or the key of a group when it's their turn.
askNear :: OnionNodeMonad m => PathUse -> Target -> m ()
askNear announcing target = do
  s <- getOnionState
  now <- askTime
  near <- nearNodes target
  let fresh = Map.fromList [ (NodeInfo.publicKey n, newOnionNode n) | n <- near ]
      nodes = closestNodes now (maxTargetNodes target) (targetKey s target) (Map.union (targetNodes s target) fresh)
      group = case target of
        GroupSearch pk -> Map.lookup pk (onionGroups s)
        _              -> Nothing
      interval node = case group of
        Just g  -> groupInterval g
        Nothing -> selfNodeInterval now s node
  modifyOnion $ setTargetNodes target nodes
  forM_ (filter (isLive (announcing == Announcing)) $ Map.elems nodes) $ \node ->
    when (Time.due now (interval node) (onLastSent node)) . void $ sendVia announcing target node
  when (target == Self) $ scheduleSelfAnnounce Ran

-- | Check if we still ask a node. It may have missed too many requests, but that only
-- counts if one of our paths works.
isLive :: Bool -> OnionNode -> Bool
isLive works node = onUnanswered node < maxUnansweredRequests || not works

-- | The number of requests that we send to unknown nodes at once. If as many get no
-- answer, we don't know a path that works.
requestsAtOnce :: Int
requestsAtOnce = 6

-- | Look for a path that works if fewer than three nodes answered. Any of the unknown
-- nodes can be gone, so use as few as possible for each request.
tryUnknown :: OnionNodeMonad m => [NodeInfo] -> [NodeInfo] -> m ()
tryUnknown working unknown = do
  now <- askTime
  due <- getsOnion (maybe True (<= now) . nextTry)
  when due $ do
    let count = max 1 (Path.pathLength - length working)
    picked <- pickSome (requestsAtOnce * count) unknown
    asked <- forM [0 .. requestsAtOnce - 1] $ \n -> do
      let some = if null picked then [] else take count . drop (n * count) $ cycle picked
      -- Our relays know our address, so we don't want to ask them. We also can't ask the
      -- node where the path starts. It would find out who we are.
      others <- pickSome (length working) working
      firstM (fmap isJust . askVia (Trying (working ++ some)) Self . newOnionNode) (some ++ others)
    when (or asked) . modifyOnion $ \s -> s { onionTried = Just now }
  scheduleSelfAnnounce Ran

-- | Pick this many different nodes at random.
pickSome :: MonadRandomBytes m => Int -> [NodeInfo] -> m [NodeInfo]
pickSome n nodes
  | n <= 0 = return []
  | otherwise = uniformSafe nodes >>= maybe (return []) (\node -> (node :) <$> pickSome (n - 1) (filter (/= node) nodes))

-- | When to ask unknown nodes again.
nextTry :: OnionState -> Maybe Timestamp
nextTry s = (\latest -> Time.addTime latest (tryWait (Time.seconds 1) s latest)) <$> onionTried s

-- | How long to wait after the latest request while none of our paths works. It's this
-- long at first. Then we ask less and less often.
tryWait :: TimeDiff -> OnionState -> Timestamp -> TimeDiff
tryWait first s latest = max first . min announceIntervalStored . Time.milliseconds $
  maybe 0 (Time.toMilliseconds . Time.diffTime latest) (onionTrying s) `div` 4

-- | Return DHT nodes near the target key or path nodes if too few.
nearNodes :: OnionNodeMonad m => Target -> m [NodeInfo]
nearNodes target = do
  s <- getOnionState
  let key = targetKey s target
  reachable <- onlyReachable
  close <- reachable <$> getCloseNodes (maxTargetNodes target) key
  (answered, ofRelays, unknown) <- knownNodes
  -- Our relays know our address. We only ask them if there is no other node.
  let others = if length (answered ++ ofRelays) < Path.pathLength then answered ++ unknown else answered
      pool = take (maxTargetNodes target) . sortOn (Distance.xorDistance key . NodeInfo.publicKey) $
        if null others then ofRelays else others
  return $ withPool (maxTargetNodes target) close pool

-- | Search for a friend by querying due friend nodes. While too few answer, query
-- nearby nodes as well.
searchFriend :: OnionNodeMonad m => PublicKey -> m ()
searchFriend pk = do
  now <- askTime
  near <- nearNodes (Friend pk)
  longest <- getsOnion longestWait
  getsOnion (Map.lookup pk . onionFriends) >>= mapM_ (\old -> do
    let nodes = closestNodes now maxFriendNodes pk (ofNodes old)
        f = old { ofNodes = nodes }
    modifyOnion $ setTargetNodes (Friend pk) nodes
    forM_ [ n | (t, n) <- searchTurns longest pk f, t <= now ] $ \n -> if
      | not (onAnswered n) -> void $ askOther pk (onNode n)
      | onUnanswered n > 0 || isNothing (onLastSent n) -> void $ sendAnnounceRequest (Friend pk) n
      -- We can't always send to the oldest one, because a path must not start at the
      -- node that gets the packet. Then it's the turn of the next one.
      | otherwise -> void $ firstM (sendAnnounceRequest (Friend pk)) (answeredNodes f)
    mapM_ (askOther pk) $ filter (worthAsking now pk f) near)

-- | Return True if the candidate belongs among the closest known friend nodes
-- (including pending queries). Without pending queries, every response would
-- trigger requests to all reported closer nodes. Early in network discovery,
-- nearly every reported node is closer.
worthAsking :: Timestamp -> PublicKey -> OnionFriend -> NodeInfo -> Bool
worthAsking now pk f = worth
  where
    known = map (NodeInfo.publicKey . onNode) (wantedNodes pk f)
    distance = Distance.xorDistance pk
    farthest = maximum (map distance known)
    worth n = maybe True waited (onLastSent =<< Map.lookup key (ofAsked f)) && notElem key known
      && (length known < maxFriendNodes || distance key < farthest)
      where key = NodeInfo.publicKey n
    -- Wait as long as the search ran before the last query.
    waited t = Time.addTime t (max repeatWait (Time.diffTime t (ofSince f))) <= now

-- | Query a node not yet tracked for the friend. Track the node if the node
-- answers.
askOther :: OnionNodeMonad m => PublicKey -> NodeInfo -> m Bool
askOther pk n = do
  sent <- isJust <$> askNode (Friend pk) (newOnionNode n)
  now <- askTime
  let key = NodeInfo.publicKey n
      again old = old { onLastSent = Just now, onUnanswered = onUnanswered old + 1 }
      nearest = Map.fromList . take maxSilentNodes . sortOn (Distance.xorDistance pk . fst) . Map.toList
      asked f = f { ofAsked = nearest . Map.alter (Just . again . fromMaybe (newOnionNode n)) key $ ofAsked f }
  when sent $ modifyOnion $ \s -> s { onionFriends = Map.adjust asked pk (onionFriends s) }
  return sent

-- | Send an announce request to a target node. Return True if a path was
-- available.
sendAnnounceRequest :: OnionNodeMonad m => Target -> OnionNode -> m Bool
sendAnnounceRequest = sendVia Announcing

-- | The same, but announce us on such a path.
sendVia :: OnionNodeMonad m => PathUse -> Target -> OnionNode -> m Bool
sendVia announcing target node = do
  sentVia <- askVia announcing target node
  forM_ sentVia $ \num -> do
    now <- askTime
    let switched = onPathNum node /= Just num
        node' = node
          { onLastSent   = Just now
          , onUnanswered = onUnanswered node + 1
          , onPathNum    = Just num
          , onPingId     = if switched then Nothing else onPingId node
          }
    modifyOnion $ \st -> setTargetNodes target (Map.insert (NodeInfo.publicKey (onNode node)) node' $ targetNodes st target) st
  return (isJust sentVia)

-- | A ping ID only works on the path that received it. Reuse that path for self
-- announcements while valid. Searches omit the ping ID to prevent storing the
-- temporary key. Return the path number if sent.
askNode :: OnionNodeMonad m => Target -> OnionNode -> m (Maybe Word32)
askNode = askVia Announcing

askVia :: OnionNodeMonad m => PathUse -> Target -> OnionNode -> m (Maybe Word32)
askVia announcing target node = do
  renewSearchKeys target
  s <- getOnionState
  let group = case target of
        GroupSearch pk -> Map.lookup pk (onionGroups s)
        _              -> Nothing
      mKeys = case target of
        Self          -> Just (ourRealKeys s, KeyPair.publicKey $ ourDataKeys s, announcing)
        Friend pk     -> (\f -> (ofTempKeys f, zeroKey, Searching (ofFirstHop f))) <$> Map.lookup pk (onionFriends s)
        GroupSearch _ -> (\g -> (ogTempKeys g, zeroKey, Searching (ogFirstHop g))) <$> group
  case mKeys of
    Nothing -> return Nothing
    Just (keys, dataPk, use) -> do
      let mPreferred = case (target, onPathNum node) of
            (Self, Just num) | onUnanswered node < maxUnansweredRequests - 1 -> Just num
            _                                                                -> Nothing
      mPath <- selectPathFor use (onNode node) mPreferred
      case mPath of
        Nothing -> return Nothing
        Just path -> do
          let to = onNode node
          mShared <- getCombinedKey (KeyPair.secretKey keys) (NodeInfo.publicKey to)
          case mShared of
            Nothing -> return Nothing
            Just shared -> do
              now <- askTime
              seed <- randomWord64
              let sendback = Sendback target to (Path.pathNum path) keys
                  (sendbackId, sendbacks') = PingArray.addEntry now sendback seed (sendbacks s)
                  extra = group >>= ogAnnounce
                  reused = target == Self && mPreferred == Just (Path.pathNum path)
                  pingId = if reused then onPingId node else Nothing
                  payload = RPC.AnnounceRequestPayload
                    { RPC.announceRequestPingId          = fromMaybe zeroKey pingId
                    , RPC.announceRequestSearchKey       = targetKey s target
                    , RPC.announceRequestDataSendbackKey = dataPk
                    , RPC.announceRequestSendbackData    = sendbackId
                    }
              nonce <- randomNonce
              let plain = Box.PlainText $ encodeStrict payload <> fromMaybe BS.empty extra
                  request = Sodium.encode nonce <> keyBytes (KeyPair.publicKey keys)
                    <> Box.unCipherText (Box.encrypt shared nonce plain)
                  kind = if isJust extra then PacketKind.GroupAnnounceRequest else PacketKind.AnnounceRequest
              sent <- sendThroughPath path (NodeInfo.address to) $
                BS.cons (PacketKind.kindToByte kind) request
              if not sent
                then return Nothing
                else do
                  zoomOnionPath $ Path.expectAnswer (Path.pathNum path)
                  countRequest (case target of
                    Self          -> AnnounceUs
                    Friend _      -> SearchFriend
                    GroupSearch _ -> SearchGroup) (BS.length request + 1)
                  case target of
                    Friend _ -> countForFriend
                    _        -> return ()
                  modifyOnion $ \st -> (if target == Self then expectAnswer now node st else st) { sendbacks = sendbacks' }
                  return (Just $ Path.pathNum path)

-- | Search with a new key from time to time, so nobody knows that it's still us.
renewSearchKeys :: OnionNodeMonad m => Target -> m ()
renewSearchKeys (Friend pk) = do
  now <- askTime
  since <- getsOnion $ fmap ofTempKeysSince . Map.lookup pk . onionFriends
  when (isJust since && Time.due now searchKeyLifetime since) $ do
    keys <- newKeyPair
    modifyOnion $ \s -> s { onionFriends = Map.adjust (\f -> f { ofTempKeys = keys, ofTempKeysSince = now }) pk (onionFriends s) }
renewSearchKeys _ = return ()

sendThroughPath :: OnionNodeMonad m => OnionPath -> SocketAddress -> BS.ByteString -> m Bool
sendThroughPath path dest bytes = case Path.pathNodes path of
  nodeA : _ -> do
    nonce <- randomNonce
    sent <- if NodeInfo.protocol nodeA == TCP
      then do
        mLayers <- Path.wrapLayers path dest nonce bytes
        forM_ mLayers $ \layers ->
          sendOnionViaRelay nodeA $ Sodium.encode nonce <> encodeStrict layers
        return (isJust mLayers)
      else do
        mRequest <- Path.wrapPath path dest nonce bytes
        forM_ mRequest $ \request ->
          sendPacket nodeA $ Packet PacketKind.OnionRequest0 request
        return (isJust mRequest)
    when sent $ zoomOnionPath $ Path.markPathUsed (Path.pathNum path)
    return sent
  [] -> return False

handleAnnounceResponse :: OnionNodeMonad m => BS.ByteString -> m ()
handleAnnounceResponse payload = do
  s <- getOnionState
  now <- askTime
  case decodeStrict payload of
    Nothing -> return ()
    Just (res :: RPC.AnnounceResponse) -> do
      let (mSendback, sendbacks') = PingArray.takeEntry now (RPC.announceResponseSendbackData res) (sendbacks s)
      forM_ mSendback $ \(Sendback target from pathNum keys) -> do
        mShared <- getCombinedKey (KeyPair.secretKey keys) (NodeInfo.publicKey from)
        let decrypted = mShared >>= \shared ->
              Box.decrypt shared (RPC.announceResponseNonce res) (RPC.announceResponseEncryptedPayload res)
        forM_ (decrypted >>= Box.decode) $ \(plain :: RPC.AnnounceResponsePayload) -> do
          modifyOnion $ \st -> st { sendbacks = sendbacks' }
          handleAnnounceResult target from pathNum plain

handleAnnounceResult :: OnionNodeMonad m
                     => Target -> NodeInfo -> Word32 -> RPC.AnnounceResponsePayload -> m ()
handleAnnounceResult target from pathNum plain = do
  let isStored = RPC.announceResponseIsStored plain
  when (isStored <= 2 && not (target == Self && isStored == 1)) $ do
    zoomOnionPath $ Path.markPathConfirmed pathNum
    let pingIdOrKey = RPC.announceResponsePingId plain
        (status, pingId) = case isStored of
          1 -> (StoresFriend pingIdOrKey, Nothing)
          2 -> (StoresUs, Just pingIdOrKey)
          _ -> (NotStored, Just pingIdOrKey)
    s <- getOnionState
    now <- askTime
    let key = targetKey s target
        asked = case target of
          Friend pk -> maybe Map.empty ofAsked $ Map.lookup pk (onionFriends s)
          _         -> Map.empty
        old = Map.findWithDefault (newOnionNode from) (NodeInfo.publicKey from) (targetNodes s target <> asked)
        -- A newly discovered target node has no recorded send time yet. Use the
        -- current time.
        node = old { onStatus = status, onPingId = pingId, onPathNum = Just pathNum, onUnanswered = 0, onAnswered = True
                   , onLastSent = Just $ fromMaybe now (onLastSent old), onStoredSince = storedSince }
        storedSince
          | status /= StoresUs                                         = Nothing
          | onStatus old == StoresUs, onPathNum old == Just pathNum = maybe (Just now) Just (onStoredSince old)
          | otherwise                                                  = Just now
        isStable = isJust storedSince && Time.due now announceStableAfter storedSince
        -- If a node forgot us, others may have as well. Ask them soon.
        askSoon n
          | target == Self, status == NotStored, onStatus old == StoresUs = n { onStoredSince = now <$ onStoredSince n, onInterval = announceIntervalStored }
          | otherwise = n
        -- As in toxcore, only a LAN node may tell us about LAN nodes.
        offered = [ n | n <- take maxSentNodes (RPC.announceResponseNodes plain)
                      , NodeInfo.protocol n == UDP
                      , SocketAddress.isRoutable (SocketAddress.isLan (NodeInfo.address from)) (NodeInfo.address n) ]
        -- Friend nodes must answer first.
        found = case target of
          Friend _ -> Map.empty
          _        -> Map.fromList [ (NodeInfo.publicKey n, newOnionNode n) | n <- offered ]
    interval <- if isStable then uniform announceIntervalsStable else return announceIntervalStored
    let nodes = closestNodes now (maxTargetNodes target) key $
          Map.insert (NodeInfo.publicKey from) node { onInterval = interval } (Map.map askSoon $ targetNodes s target) `Map.union` found
    -- Build paths from nodes that worked, not ones we were told about.
    modifyOnion $ \st -> st { onionTrying = Nothing, onionSilence = Nothing }
    path <- zoomOnionPath $ Path.findPath pathNum
    addPathNodes $ from : maybe [] Path.pathNodes path
    when (status /= onStatus old) $ logDebug $ "Onion node " <> pack (show $ NodeInfo.publicKey from)
      <> " for " <> pack (show target) <> ": " <> pack (show status)
    modifyOnion $ setTargetNodes target nodes
    case target of
      Friend pk -> do
        let noteHolder f = case status of
              StoresFriend newDataPk
                | isJust (ofLastDhtPkSent f)
                , newDataPk `notElem` ofSentDataPks f
                , Time.due now dhtPkSendInterval (ofLastDataPkReset f) ->
                    f { ofLastDhtPkSent   = Nothing
                      , ofDhtPkSends      = 0
                      , ofHeldSince       = Just now
                      , ofLastDataPkReset = Just now
                      }
              _ | isNothing (ofLastDhtPkSent f)
                , isNothing (ofHeldSince f)
                , not (null (friendHolders f)) ->
                    f { ofHeldSince = Just now }
                | otherwise -> f
            answered f = f { ofAsked = Map.delete (NodeInfo.publicKey from) (ofAsked f) }
        modifyOnion $ \st -> st { onionFriends = Map.adjust (noteHolder . answered) pk (onionFriends st) }
        forM_ offered $ \n -> getsOnion (Map.lookup pk . onionFriends) >>=
          mapM_ (\f -> when (worthAsking now pk f n) . void $ askOther pk n)
        reschedule pk
      Self -> do
        -- This is the first response through an onion path. Run the skipped
        -- searches now.
        works <- getsOnion (onionWorks now)
        when (works && not (onionWorked s)) searchAfresh
        -- We are announced now. Search often again: a friend that started with
        -- us can find us from here on.
        announced <- getsOnion (isAnnounced now)
        when (announced && not (onionAnnounced s)) searchAfresh
        modifyOnion $ \st -> st { onionWorked = onionWorked st || works, onionAnnounced = onionAnnounced st || announced }
        -- Send the first ping ID back immediately to complete storage in one
        -- round trip instead of waiting for the unstored interval. A path
        -- switch clears 'onPingId', so the fresh path gets one immediate
        -- follow-up too. Later replies wait for the interval so a non-storing
        -- node cannot flood requests.
        when (status == NotStored && isNothing (onPingId old)) $
          getsOnion (Map.lookup (NodeInfo.publicKey from) . selfNodes) >>= mapM_ (void . sendAnnounceRequest Self)
        closerNow now key nodes offered
      GroupSearch _ -> closerNow now key nodes offered
  where
    -- Query closer nodes immediately rather than waiting for the next upkeep
    -- tick. Otherwise every lookup step would stall. Closer offered nodes that
    -- could not evict answered entries are probed without inserting them first.
    closerNow now key nodes offered = do
      announce target
      let farthest = maximum <$> nonEmpty (map (Distance.xorDistance key) (Map.keys nodes))
      forM_ offered $ \n -> do
        let pk = NodeInfo.publicKey n
        when (Map.notMember pk nodes && maybe False (Distance.xorDistance key pk <) farthest) $
          askCloser now n
    askCloser now n = do
      st <- getOnionState
      let pk = NodeInfo.publicKey n
          (asked, interval) = case target of
            GroupSearch gk -> case Map.lookup gk (onionGroups st) of
              Just g  -> (ogAsked g, groupInterval g)
              Nothing -> (Map.empty, announceIntervalUnstored)
            _ -> (selfAsked st, announceIntervalUnstored)
      when (Map.notMember pk (targetNodes st target) && Time.due now interval (Map.lookup pk asked)) $ do
        sent <- isJust <$> askNode target (newOnionNode n)
        when sent $ modifyOnion $ \st' -> case target of
          Self -> st' { selfAsked = recordAsked now interval pk (selfAsked st') }
          GroupSearch gk -> st' { onionGroups = Map.adjust
            (\g -> g { ogAsked = recordAsked now interval pk (ogAsked g) }) gk (onionGroups st') }
          Friend _ -> st'


{-------------------------------------------------------------------------------
 -
\end{code}

If we find peers (more than 1) that know a friend we will send them an onion
data packet with our DHT public key, up to 2 TCP relays we are connected to and
2 DHT peers close to us to help the friend connect back to us.

Onion data packets are packets sent as the data of data to route packets.

Onion data packets:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{32}        & Long term public key of sender \\
  variable           & Payload \\
\end{tabular}

The payload is encrypted with long term private key of the sender, the long
term public key of the receiver and the nonce used in the data to route request
packet used to send this onion data packet (shaves off 24 bytes).

DHT public key packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x9c) \\
  \texttt{8}         & \texttt{uint64\_t} \texttt{no\_replay} \\
  \texttt{32}        & Our DHT public key \\
  \texttt{[39, 204]} & Maximum of 4 nodes in packed format \\
\end{tabular}

The packet will only be accepted if the \texttt{no\_replay} number is greater
than the \texttt{no\_replay} number in the last packet received.

The nodes sent in the packet comprise 2 TCP relays to which we are
connected (or fewer if there are not 2 available) and a number of DHT nodes
from our Close List, with the total number of nodes sent being at most 4. The
nodes chosen from the Close List are those closest in DHT distance to us. This
allows the friend to find us more easily in the DHT, or to connect to us via a
TCP relay.

Why another round of encryption? We have to prove to the receiver that we own
the long term public key we say we own when sending them our DHT public key.
Friend requests are also sent using onion data packets but their exact format
is explained in Messenger.

The \texttt{no\_replay} number is protection if someone tries to replay an older
packet and should be set to an always increasing number.  It is 8 bytes so you
should set a high resolution monotonic time as the value.  It must not go back
when the computer restarts.  Toxcore uses the Unix time in seconds.

We send this packet every 30 seconds if there is more than one peer (in the 8)
that says they our friend is announced on them.  This packet can also be sent
through the DHT module as a DHT request packet (see DHT) if we know the DHT
public key of the friend and are looking for them in the DHT but have not
connected to them yet.  30 second is a reasonable timeout to not flood the
network with too many packets while making sure the other will eventually
receive the packet.  Since packets are sent through every peer that knows the
friend, resending it right away without waiting has a high likelihood of
failure as the chances of packet loss happening to all (up to to 8) packets
sent is low.

When sent as a DHT request packet (this is the data sent in the DHT request
packet):

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x9c) \\
  \texttt{32}        & Long term public key of sender \\
  \texttt{24}        & Nonce \\
  variable           & Encrypted payload \\
\end{tabular}

The payload is encrypted with long term private key of sender, the long term
public key of receiver and the nonce, and contains the DHT public key packet.

When sent as a DHT request packet the DHT public key packet is (before being
sent as the data of a DHT request packet) encrypted with the long term keys of
both the sender and receiver and put in that format.  This is done for the same
reason as the double encryption of the onion data packet.

Toxcore tries to resend this packet through the DHT every 20 seconds.  20
seconds is a reasonable resend rate which isn't too aggressive.

Toxcore has a DHT request packet handler that passes received DHT public key
packets from the DHT module to this module.

If we receive a DHT public key packet, we will first check if the DHT packet is
from a friend, if it is not from a friend, it will be discarded.  The
\texttt{no\_replay} will then be checked to see if it is good and no packet with
a lower one was received during the session.  The DHT key, the TCP nodes in the
packed nodes and the DHT nodes in the packed nodes will be passed to their
relevant modules.  The fact that we have the DHT public key of a friend means
this module has achieved its goal.

If a friend is online and connected to us, the onion will stop all of its
actions for that friend.  If the peer goes offline it will restart searching
for the friend as if toxcore was just started.

If toxcore goes offline (no onion traffic for 75 seconds) toxcore will
aggressively reannounce itself and search for friends as if it was just
started.

\begin{code}
 - :: Onion data.
 -
 ------------------------------------------------------------------------------}

-- | Pack the local DHT key and nearby nodes for the friend to find our address. We may
-- know their DHT key already.
dhtPkData :: OnionNodeMonad m => Maybe PublicKey -> m BS.ByteString
dhtPkData theirDhtPk = do
  ourDhtPk <- KeyPair.publicKey <$> getDhtKeyPair
  relays <- take (maxSentNodes `div` 2) <$> getTcpRelaysFor theirDhtPk
  close <- getCloseNodes (maxSentNodes - length relays) ourDhtPk
  let nodes = relays ++ close
  noReplay <- getUnixTime
  return $ LBS.toStrict $ Put.runPut $ do
    Put.putWord8 packetIdDhtPk
    Put.putWord64be noReplay
    Binary.put ourDhtPk
    mapM_ Binary.put nodes

-- | Send our DHT key to the friend through every node that stores the friend,
-- if it's due.
sendDhtPkIfDue :: OnionNodeMonad m => PublicKey -> m ()
sendDhtPkIfDue friendPk = do
  now <- askTime
  mFriend <- getsOnion $ Map.lookup friendPk . onionFriends
  forM_ mFriend $ \f ->
    when (maybe False (<= now) (onionDhtPkDue now f)) $ do
      let holders = friendHolders f
      sent <- dhtPkData (ofDhtPk f) >>= sendToFriend DhtKeyByOnion friendPk
      when (sent > 0) $ do
        logDebug $ "Sent our DHT public key to " <> pack (show friendPk)
        let sentNow f' = f'
              { ofLastDhtPkSent = Just now
              , ofDhtPkSends    = ofDhtPkSends f' + 1
              , ofHeldSince     = Nothing
              , ofSentDataPks   = take maxFriendNodes . nub $ map snd holders ++ ofSentDataPks f'
              }
        modifyOnion $ \s -> s { onionFriends = Map.adjust sentNow friendPk (onionFriends s) }
        friendHeld friendPk
  forM_ (mFriend >>= \f -> (,) f <$> ofDhtPk f) $ \(f, friendDhtPk) ->
    when (Time.due now dhtPkDhtSendInterval (ofLastDhtPkDhtSent f)) $ do
      sent <- dhtPkData (Just friendDhtPk) >>= sendDhtPkViaDht friendPk friendDhtPk
      when (sent > 0) $
        modifyOnion $ \s ->
          s { onionFriends = Map.adjust (\f' -> f' { ofLastDhtPkDhtSent = Just now }) friendPk (onionFriends s) }

-- | Send the local DHT key to the friend DHT node in a DHT request encrypted
-- with real keys.
sendDhtPkViaDht :: OnionNodeMonad m => PublicKey -> PublicKey -> BS.ByteString -> m Int
sendDhtPkViaDht friendPk friendDhtPk dat = do
  realKeys <- getsOnion ourRealKeys
  mShared <- getCombinedKey (KeyPair.secretKey realKeys) friendPk
  case mShared of
    Nothing -> return 0
    Just shared -> do
      nonce <- randomNonce
      let request = BS.cons packetIdDhtPk (encodeStrict $ KeyPair.publicKey realKeys)
            <> Sodium.encode nonce <> Box.unCipherText (Box.encrypt shared nonce (PlainText dat))
      sent <- sendDhtRequest friendDhtPk request
      replicateM_ sent $ countRequest DhtKeyByDht (BS.length request)
      return sent

-- | Send data to a friend through the nodes that store the friend announcement.
-- Return the count of packets actually sent.
sendToFriend :: OnionNodeMonad m => Purpose -> PublicKey -> BS.ByteString -> m Int
sendToFriend purpose friendPk bytes = do
  mFriend <- getsOnion $ Map.lookup friendPk . onionFriends
  length . filter id <$> sequence
    [ sendOnionData purpose (ofFirstHop f) friendPk node dataPk bytes | Just f <- [mFriend], (node, dataPk) <- friendHolders f ]

-- | Return nodes storing the friend announcement paired with data keys.
friendHolders :: OnionFriend -> [(NodeInfo, PublicKey)]
friendHolders f = [ (onNode n, dataPk) | n <- Map.elems (ofNodes f), StoresFriend dataPk <- [onStatus n] ]

-- | Send onion data to a friend through a node that stores their announcement.
sendOnionData :: OnionNodeMonad m => Purpose -> Int -> PublicKey -> NodeInfo -> PublicKey -> BS.ByteString -> m Bool
sendOnionData purpose hop friendPk node dataPk bytes = do
  realKeys <- getsOnion ourRealKeys
  nonce <- randomNonce
  tempKeys <- newKeyPair
  mInnerKey <- getCombinedKey (KeyPair.secretKey realKeys) friendPk
  case (mInnerKey, CombinedKey.precompute (KeyPair.secretKey tempKeys) dataPk) of
    (Just innerKey, Just outerKey) -> do
      let inner = RPC.DataRouteInner (KeyPair.publicKey realKeys) (Box.encrypt innerKey nonce (PlainText bytes))
          request = RPC.DataRouteRequest friendPk nonce (KeyPair.publicKey tempKeys)
            (Box.encrypt outerKey nonce (Box.encode inner))
      mPath <- selectPathFor (Searching hop) node Nothing
      case mPath of
        Nothing -> return False
        Just path -> do
          sent <- sendThroughPath path (NodeInfo.address node) $
            BS.cons (PacketKind.kindToByte PacketKind.OnionDataRequest) (encodeStrict request)
          when sent $ countRequest purpose (BS.length bytes) >> countForFriend
          return sent
    _ -> return False

handleDataResponse :: OnionNodeMonad m => BS.ByteString -> m [OnionEvent]
handleDataResponse payload = do
  s <- getOnionState
  case decodeStrict payload of
    Nothing -> return []
    Just (res :: RPC.DataRouteResponse) -> do
      let nonce = RPC.dataRouteResponseNonce res
      mOuterKey <- getCombinedKey (KeyPair.secretKey $ ourDataKeys s) (RPC.dataRouteResponseTemporaryKey res)
      case mOuterKey >>= \k -> Box.decrypt k nonce (RPC.dataRouteResponseEncryptedPayload res) >>= Box.decode of
        Just (inner :: RPC.DataRouteInner)
          | let senderPk = RPC.dataRouteInnerSenderPublicKey inner
          , senderPk /= KeyPair.publicKey (ourRealKeys s) -> do
          mInnerKey <- getCombinedKey (KeyPair.secretKey $ ourRealKeys s) senderPk
          case mInnerKey >>= \k -> Box.decrypt k nonce (RPC.dataRouteInnerEncryptedPayload inner) of
            Just (PlainText bytes) | Just (ident, rest) <- BS.uncons bytes ->
              if | ident == packetIdDhtPk         -> handleDhtPk senderPk rest
                 | ident == packetIdFriendRequest -> return [FriendRequestReceived senderPk rest]
                 | otherwise                      -> return []
            _ -> return []
        _ -> return []

-- | Handle the rest of a DHT public key packet in a DHT request from the DHT
-- key it names. Friends also send their DHT key this way once they know our DHT key.
handleDhtRequest :: OnionNodeMonad m => PublicKey -> BS.ByteString -> m [OnionEvent]
handleDhtRequest dhtSender rest
  | (senderBytes, rest') <- BS.splitAt 32 rest
  , (nonceBytes, sealed) <- BS.splitAt 24 rest'
  , Just senderPk <- Sodium.decode senderBytes
  , Just nonce <- Sodium.decode nonceBytes
  , Just ct <- Tunnel.cipherTextMaybe sealed = do
      realKeys <- getsOnion ourRealKeys
      if senderPk == KeyPair.publicKey realKeys
        then return []
        else do
          mShared <- getCombinedKey (KeyPair.secretKey realKeys) senderPk
          case mShared >>= \shared -> Box.decrypt shared nonce ct of
            Just (PlainText dhtPkBytes)
              | Just (ident, dhtPkPacket) <- BS.uncons dhtPkBytes, ident == packetIdDhtPk
              , BS.take 32 (BS.drop 8 dhtPkPacket) == Sodium.encode dhtSender ->
              handleDhtPk senderPk dhtPkPacket
            _ -> return []
  | otherwise = return []

handleDhtPk :: OnionNodeMonad m => PublicKey -> BS.ByteString -> m [OnionEvent]
handleDhtPk senderPk bytes = do
  mFriend <- getsOnion $ Map.lookup senderPk . onionFriends
  ourDhtPk <- KeyPair.publicKey <$> getDhtKeyPair
  case (mFriend, decodeStrict bytes) of
    (Just f, Just (pkt :: RPC.DHTPublicKeyPacket))
      | RPC.dhtPKPacketOurDHTKey pkt /= ourDhtPk
      , RPC.dhtPKPacketNoReplay pkt > ofLastNoReplay f -> do
      -- Friends only send DHT keys while disconnected. This friend is online,
      -- but cannot start a session without our DHT key. Search at the initial
      -- fast rate, and send our key at once.
      now <- askTime
      let sendAgain = Time.due now (dhtPkInterval 0) (ofLastDhtPkSent f)
          f' = f
            { ofLastNoReplay  = RPC.dhtPKPacketNoReplay pkt
            , ofDhtPk         = Just (RPC.dhtPKPacketOurDHTKey pkt)
            , ofSince         = now
            , ofLastDhtPkSent = if sendAgain then Nothing else ofLastDhtPkSent f
            }
      modifyOnion $ \s -> s { onionFriends = Map.insert senderPk f' (onionFriends s) }
      reschedule senderPk
      logInfo $ "Received DHT public key of " <> pack (show senderPk)
      return [FriendDhtPkFound senderPk (RPC.dhtPKPacketOurDHTKey pkt) (take maxSentNodes $ RPC.dhtPKPacketNodes pkt)]
    _ -> return []


{-------------------------------------------------------------------------------
 -
 - :: Announce node.
 -
 ------------------------------------------------------------------------------}

-- | The ping ID ties an announcement to the announcing key and the last relay
-- of the path. It changes every 'announceTimeout'.
pingIdAt :: OnionState -> Integer -> PublicKey -> SocketAddress -> PublicKey
pingIdAt s period pk from =
  fromJust . Sodium.decode . BS.take 32 . Hash.hash $
    pingIdSecret s <> encodeStrict period <> encodeStrict pk <> encodeStrict (Tunnel.OnionIPPort from)

pingIdPeriod :: Timestamp -> Integer
pingIdPeriod now = toInteger (Time.timestampToMicroseconds now) `div` (1000 * Time.toMilliseconds announceTimeout)

-- | As toxcore does, store the sender if the ping ID is valid, and say whether
-- we store the sender or the key it searches for.
answerAnnounce :: OnionNodeMonad m
               => SocketAddress -> PublicKey -> BS.ByteString -> RPC.AnnounceRequestPayload
               -> m (Word8, PublicKey, [NodeInfo])
answerAnnounce from senderPk ret plain = do
  s <- getOnionState
  ourDht <- getDhtKeyPair
  now <- askTime
  let period = pingIdPeriod now
      pingId = pingIdAt s period senderPk from
      gotPing = Sodium.encode (RPC.announceRequestPingId plain)
      prevPing = pingIdAt s (period - 1) senderPk from
      valid = Key.constantTimeEq gotPing (Sodium.encode pingId)
        || Key.constantTimeEq gotPing (Sodium.encode prevPing)
      searchKey = RPC.announceRequestSearchKey plain
      dataPk = RPC.announceRequestDataSendbackKey plain
      live = Map.filter (\e -> Time.addTime (aeTime e) announceTimeout > now) (announceEntries s)
      entries
        | valid = Map.fromList . take maxAnnounceEntries
            . sortOn (Distance.xorDistance (KeyPair.publicKey ourDht) . fst)
            . Map.toList $ Map.insert senderPk (AnnounceEntry dataPk from ret now) live
        | otherwise = live
      entryKey = if valid then senderPk else searchKey
      (status, pingIdOrKey) = case Map.lookup entryKey entries of
        Just e | entryKey /= senderPk -> (1, aeDataPk e)
               | aeDataPk e == dataPk -> (2, pingId)
        _ -> (0, pingId)
  putOnionState s { announceEntries = entries }
  nodes <- getCloseNodesFor from maxSentNodes searchKey
  return (status, pingIdOrKey, nodes)

-- | Handle an announce request with path return data.
handleAnnounceRequest :: OnionNodeMonad m => SocketAddress -> BS.ByteString -> m ()
handleAnnounceRequest from payload = do
  let (requestBytes, ret) = BS.splitAt announceRequestLength payload
  ourDht <- getDhtKeyPair
  case decodeStrict requestBytes of
    Just (req :: RPC.AnnounceRequest) | BS.length ret == Tunnel.returnSize 3 -> do
      let senderPk = RPC.announceRequestSenderPublicKey req
      mShared <- getCombinedKey (KeyPair.secretKey ourDht) senderPk
      forM_ mShared $ \shared -> do
        let decrypted = Box.decrypt shared (RPC.announceRequestNonce req) (RPC.announceRequestEncryptedPayload req)
              >>= Box.decode
        forM_ decrypted $ \(plain :: RPC.AnnounceRequestPayload) -> do
          (status, pingIdOrKey, nodes) <- answerAnnounce from senderPk ret plain
          nonce <- randomNonce
          let response = RPC.AnnounceResponse
                { RPC.announceResponseSendbackData = RPC.announceRequestSendbackData plain
                , RPC.announceResponseNonce = nonce
                , RPC.announceResponseEncryptedPayload =
                    Box.encrypt shared nonce . Box.encode $ RPC.AnnounceResponsePayload status pingIdOrKey nodes
                }
          sendTo from . Tunnel.responseToReturn ret $
            BS.cons (PacketKind.kindToByte PacketKind.AnnounceResponse) (encodeStrict response)
    _ -> return ()

-- | Forward a data request to the announcer along the stored return path.
handleDataRequest :: OnionNodeMonad m => BS.ByteString -> m ()
handleDataRequest payload = when (1 + BS.length payload <= maxOnionPacketSize) $ do
  let (request, ret) = BS.splitAt (BS.length payload - Tunnel.returnSize 3) payload
      (destBytes, forwarded) = BS.splitAt 32 request
  entries <- getsOnion announceEntries
  now <- askTime
  case Sodium.decode destBytes of
    Just dest | BS.length request > dataRequestMinLength, BS.length ret == Tunnel.returnSize 3
              , Just e <- Map.lookup dest entries, Time.addTime (aeTime e) announceTimeout > now ->
      sendTo (aeAddress e) . Tunnel.responseToReturn (aeReturn e) $
        BS.cons (PacketKind.kindToByte PacketKind.OnionDataResponse) forwarded
    _ -> return ()


{-------------------------------------------------------------------------------
 -
 - :: Dispatch.
 -
 ------------------------------------------------------------------------------}

-- | Relay the packet, answer it as an announce node, or handle it as a response
-- to our own requests.
handleOnionPacket :: OnionNodeMonad m => SocketAddress -> Packet BS.ByteString -> m [OnionEvent]
handleOnionPacket from (Packet kind payload) = case kind of
  PacketKind.OnionRequest0     -> [] <$ relayRequest 1
  PacketKind.OnionRequest1     -> [] <$ relayRequest 2
  PacketKind.OnionRequest2     -> [] <$ relayRequest 3
  PacketKind.OnionResponse3    -> [] <$ relayResponse 3
  PacketKind.OnionResponse2    -> [] <$ relayResponse 2
  PacketKind.OnionResponse1    -> [] <$ relayResponse 1
  PacketKind.AnnounceRequest   -> [] <$ handleAnnounceRequest from payload
  PacketKind.OnionDataRequest  -> [] <$ handleDataRequest payload
  PacketKind.AnnounceResponse  -> [] <$ handleAnnounceResponse payload
  PacketKind.GroupAnnounceRequest  -> [] <$ handleGroupAnnounceRequest from payload
  PacketKind.GroupAnnounceResponse -> handleGroupAnnounceResponse payload
  PacketKind.OnionDataResponse -> handleDataResponse payload
  _                            -> return []
  where
    -- Drop bigger packets, like toxcore relays.
    tooBig = 1 + BS.length payload > maxOnionPacketSize
    relayRequest hop = unless tooBig $ do
      ourDht <- getDhtKeyPair
      retKey <- getsOnion returnKey
      nonce <- randomNonce
      relayed <- Tunnel.relayRequest ourDht retKey nonce hop from payload
      forwardRelayed relayed
    relayResponse hop = unless tooBig $ do
      retKey <- getsOnion returnKey
      forwardRelayed $ Tunnel.relayResponse retKey hop payload

keyBytes :: CryptoNumber a => Key a -> BS.ByteString
keyBytes = Sodium.encode

addGroupSearch :: OnionNodeMonad m => PublicKey -> m ()
addGroupSearch searchKey = do
  tempKeys <- newKeyPair
  hop <- newFirstHop
  let group = OnionGroup { ogTempKeys = tempKeys, ogFirstHop = hop, ogNodes = Map.empty, ogAsked = Map.empty, ogAnnounce = Nothing, ogSearching = True }
  modifyOnion $ \s -> s { onionGroups = Map.insert searchKey group (onionGroups s) }

-- | Enable searching when the group has no known peers.
setGroupSearching :: OnionNodeMonad m => PublicKey -> Bool -> m ()
setGroupSearching searchKey searching = modifyOnion $ \s ->
  s { onionGroups = Map.adjust (\g -> g { ogSearching = searching }) searchKey (onionGroups s) }

removeGroupSearch :: OnionNodeMonad m => PublicKey -> m ()
removeGroupSearch searchKey = modifyOnion $ \s -> s { onionGroups = Map.delete searchKey (onionGroups s) }

-- | Sets the announcement of the group with this search key.
setGroupAnnounce :: OnionNodeMonad m => PublicKey -> Maybe BS.ByteString -> m ()
setGroupAnnounce searchKey announcement = modifyOnion $ \s ->
  s { onionGroups = Map.adjust (\g -> g { ogAnnounce = announcement }) searchKey (onionGroups s) }

-- | Pin or clear our own public group announce in the local announce store.
-- When the member key changes or the pin is cleared, drop any stale copy under
-- the old member key from 'storedGroups' as well.
setOwnGroupAnnounce :: OnionNodeMonad m => BS.ByteString -> Maybe (PublicKey, BS.ByteString) -> m ()
setOwnGroupAnnounce chatId entry = modifyOnion $ \s ->
  let oldKey = fst <$> Map.lookup chatId (ownGroups s)
      dropOld = case (oldKey, entry) of
        (Just k, Nothing)                    -> Just k
        (Just k, Just (newK, _)) | newK /= k -> Just k
        _                                    -> Nothing
      stored' = case dropOld of
        Nothing -> storedGroups s
        Just k  -> Map.update (dropKey k) chatId (storedGroups s)
      own' = case entry of
        Nothing -> Map.delete chatId (ownGroups s)
        Just a  -> Map.insert chatId a (ownGroups s)
  in s { storedGroups = stored', ownGroups = own' }
  where
    dropKey k g = case filter ((/= k) . fst) (sgAnnounces g) of
      [] -> Nothing
      xs -> Just g { sgAnnounces = xs }

-- | An announce response with group announcements (toxcore's 0x88).
handleGroupAnnounceResponse :: OnionNodeMonad m => BS.ByteString -> m [OnionEvent]
handleGroupAnnounceResponse payload = do
  s <- getOnionState
  now <- askTime
  let sendback = Get.runGetOrFail Get.getWord64be (LBS.fromStrict payload)
  case (sendback, Sodium.decode (BS.take 24 $ BS.drop 8 payload)) of
    (Right (_, _, sendbackId), Just nonce) -> do
      let (mSendback, sendbacks') = PingArray.takeEntry now sendbackId (sendbacks s)
      case mSendback of
        Just (Sendback target@(GroupSearch k) from pathNum keys) -> do
          mShared <- getCombinedKey (KeyPair.secretKey keys) (NodeInfo.publicKey from)
          case (mShared, Tunnel.cipherTextMaybe (BS.drop 32 payload)) of
            (Just shared, Just ct)
              | Just (Box.PlainText plain) <- Box.decrypt shared nonce ct
              , Just (isStored, key, nodes, announces) <- parseGroupResponse plain, isStored < 2 -> do
              modifyOnion $ \st -> st { sendbacks = sendbacks' }
              handleAnnounceResult target from pathNum (RPC.AnnounceResponsePayload isStored key nodes)
              return [ GroupAnnouncesFound (keyBytes k) announces | not (BS.null announces) ]
            _ -> return []
        _ -> return []
    _ -> return []
  where
    parseGroupResponse = fmap (\(rest, _, r) -> let (a, b, c) = r in (a, b, c, LBS.toStrict rest))
      . either (const Nothing) Just . Get.runGetOrFail getHead . LBS.fromStrict
    getHead = do
      isStored <- Get.getWord8
      key <- Binary.get
      count <- Get.getWord8
      when (fromIntegral count > maxSentNodes) $ fail "too many nodes"
      nodes <- replicateM (fromIntegral count) Binary.get
      return (isStored, key, nodes)

-- | It may contain a group announcement, like toxcore's 0x87. If it does, we
-- store it and answer with the other announcements of the group.
handleGroupAnnounceRequest :: OnionNodeMonad m => SocketAddress -> BS.ByteString -> m ()
handleGroupAnnounceRequest from payload = do
  let (request, ret) = BS.splitAt (BS.length payload - Tunnel.returnSize 3) payload
      (nonceBytes, rest) = BS.splitAt 24 request
      (senderBytes, sealed) = BS.splitAt 32 rest
  ourDht <- getDhtKeyPair
  case (Sodium.decode nonceBytes, Sodium.decode senderBytes, Tunnel.cipherTextMaybe sealed) of
    (Just nonce, Just senderPk, Just ct) | BS.length ret == Tunnel.returnSize 3 -> do
      mShared <- getCombinedKey (KeyPair.secretKey ourDht) senderPk
      forM_ mShared $ \shared -> case Box.decrypt shared nonce ct of
        Just (Box.PlainText plain) | (fields, extra) <- BS.splitAt announceRequestSize plain
                                   , Just (req :: RPC.AnnounceRequestPayload) <- decodeStrict fields
                                   , BS.length extra <= maxExtraDataSize -> do
          others <- if BS.null extra then return (Just []) else storeGroupAnnounce extra
          forM_ others $ \announces -> do
            (status, pingIdOrKey, nodes) <- answerAnnounce from senderPk ret req
            responseNonce <- randomNonce
            let body = LBS.toStrict . Put.runPut $ do
                  Put.putWord8 status
                  Binary.put pingIdOrKey
                  Put.putWord8 (fromIntegral $ length nodes)
                  mapM_ Binary.put nodes
                sealedResponse = Box.unCipherText . Box.encrypt shared responseNonce $
                  Box.PlainText (body <> BS.concat announces)
            sendTo from $ Tunnel.responseToReturn ret $ BS.concat
              [ BS.singleton (PacketKind.kindToByte PacketKind.GroupAnnounceResponse)
              , encodeStrict (RPC.announceRequestSendbackData req), keyBytes responseNonce, sealedResponse ]
        _ -> return ()
    _ -> return ()

-- | Store a re-serialised peer announcement from parsed fields to guarantee
-- valid payloads. Return the remaining group announcements, including our own
-- pinned announce when present.
storeGroupAnnounce :: OnionNodeMonad m => BS.ByteString -> m (Maybe [BS.ByteString])
storeGroupAnnounce publicAnnounce = do
  now <- askTime
  s <- getOnionState
  let (chatId, announced) = BS.splitAt 32 publicAnnounce
      live = Map.filter (\g -> Time.addTime (sgLastSeen g) storedGroupTimeout > now) (storedGroups s)
      existing = Map.lookup chatId live
      own = Map.lookup chatId (ownGroups s)
      announces = maybe [] sgAnnounces existing
  case GroupAnnounce.unpackAnnounce announced of
    Just peer
      | isJust (GroupAnnounce.anAddr peer) || isJust (GroupAnnounce.anRelay peer)
      , isJust existing || Map.size live < maxStoredGroups || isJust own -> do
      let peerPk = GroupAnnounce.anPk peer
          ownPk = fst <$> own
          rest = filter (\a -> fst a /= peerPk && Just (fst a) /= ownPk) announces
          ownList = [ snd o | Just o <- [own], fst o /= peerPk ]
          others = take maxSentAnnounces $ ownList ++ map snd (nubBy ((==) `on` fst) rest)
          stored = StoredGroup (take maxStoredAnnounces $ (peerPk, GroupAnnounce.packAnnounce peer) : filter ((/= peerPk) . fst) announces) now
          live'
            | Just peerPk == ownPk = live
            | isJust existing || Map.size live < maxStoredGroups = Map.insert chatId stored live
            | otherwise = case sortOn (sgLastSeen . snd) . filter (\(cid, _) -> not (Map.member cid (ownGroups s))) $ Map.toList live of
                (victim, _) : _ -> Map.insert chatId stored (Map.delete victim live)
                []              -> live
      putOnionState s { storedGroups = live' }
      return (Just others)
    _ -> return Nothing

-- | Handle an onion request from a TCP relay client and forward it as the first
-- hop.
handleTcpOnionRequest :: OnionNodeMonad m => Word64 -> BS.ByteString -> m ()
handleTcpOnionRequest client payload = when (1 + BS.length payload <= maxOnionPacketSize) $ do
  retKey <- getsOnion returnKey
  nonce <- randomNonce
  forwardRelayed $ Tunnel.relayTcpRequest retKey nonce client payload

forwardRelayed :: OnionNodeMonad m => Maybe Tunnel.Relayed -> m ()
forwardRelayed = mapM_ $ \(Tunnel.Relayed to pkt@(Packet _ (RawPayload bytes))) ->
  when (1 + BS.length bytes <= maxOnionPacketSize) $ case to of
    Tunnel.ToUdp addr         -> sendTo addr pkt
    Tunnel.ToTcpClient client -> sendToTcpClient client (encodeStrict pkt)
\end{code}
