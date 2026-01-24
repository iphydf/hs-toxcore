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

import           Control.Monad                      (foldM, forM_, replicateM,
                                                     replicateM_, unless, void,
                                                     when, (<$!>))
import           Control.Monad.State                (StateT, runStateT)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Function                      (on)
import           Data.List                          (foldl', nub, nubBy,
                                                     sortOn)
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (catMaybes, fromJust,
                                                     fromMaybe, isJust,
                                                     isNothing)
import           Data.Ord                           (Down (..))
import qualified Data.Set                           as Set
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
                                                     randomWord64)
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
import           Tox.Onion.Path                     (OnionPath, OnionPathState)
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

-- | Wait briefly after the first node reports storing a friend so other
-- replies in the same search round join the initial DHT-key send.
dhtPkCoalesce :: TimeDiff
dhtPkCoalesce = Time.milliseconds 200

-- | Send immediately without waiting for 'dhtPkCoalesce' once this many
-- nodes store the friend.
dhtPkCoalesceNodes :: Int
dhtPkCoalesceNodes = maxFriendNodes `div` 2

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
  -- | Up to the given number of DHT nodes closest to a key.
  getCloseNodes :: Int -> PublicKey -> m [NodeInfo]
  -- | Like 'getCloseNodes', but for a requester at the given address.
  getCloseNodesFor :: SocketAddress -> Int -> PublicKey -> m [NodeInfo]
  -- | Connected TCP relays.
  getTcpRelays :: m [NodeInfo]
  getTcpRelays = return []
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
  -- | Enough nodes store the friend now to send it data through them.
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
  } deriving (Eq, Show)

-- | Announce target: self, a friend or a group search key.
data Target = Self | Friend PublicKey | GroupSearch PublicKey
  deriving (Eq, Ord, Show)

-- | Onion nodes near a random search key store and return group
-- announcements by chat ID.
data OnionGroup = OnionGroup
  { ogTempKeys  :: KeyPair
  , ogNodes     :: Map PublicKey OnionNode
  , ogAsked     :: Map PublicKey Timestamp
  , ogChatId    :: BS.ByteString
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
  , ofNodes            :: Map PublicKey OnionNode -- ^ Only ones that answered, so silent ones take no place.
  , ofAsked            :: Map PublicKey Timestamp -- ^ Others we asked, and when.
  , ofLastDhtPkSent    :: Maybe Timestamp
  , ofLastDhtPkDhtSent :: Maybe Timestamp -- ^ Sent through the DHT.
  , ofDhtPk            :: Maybe PublicKey
  , ofLastNoReplay     :: Word64
  , ofOnline           :: Bool -- ^ Connected, so we don't search.
  , ofPings            :: Int  -- ^ Search ticks since the friend was last online.
  , ofLastPinged       :: Maybe Timestamp
  , ofDhtPkSends       :: Int  -- ^ Through the onion, since the friend was last online.
  , ofHeldSince        :: Maybe Timestamp -- ^ When enough holders first appeared for a fresh send.
  , ofSentDataPks      :: [PublicKey]     -- ^ Recent friend data keys we sent our DHT key to.
  , ofLastDataPkReset  :: Maybe Timestamp -- ^ Rate-limits early resends on a changed data key.
  } deriving (Eq, Show)

initFriend :: KeyPair -> OnionFriend
initFriend tempKeys = OnionFriend
  { ofTempKeys         = tempKeys
  , ofNodes            = Map.empty
  , ofAsked            = Map.empty
  , ofLastDhtPkSent    = Nothing
  , ofLastDhtPkDhtSent = Nothing
  , ofDhtPk            = Nothing
  , ofLastNoReplay     = 0
  , ofOnline           = False
  , ofPings            = 0
  , ofLastPinged       = Nothing
  , ofDhtPkSends       = 0
  , ofHeldSince        = Nothing
  , ofSentDataPks      = []
  , ofLastDataPkReset  = Nothing
  }

-- | Often at first, then less and less while they stay away (as toxcore
-- does). After the first rounds we also spread requests over the nodes.
friendInterval :: Int -> TimeDiff
friendInterval pings
  | newFriend pings = Time.seconds 3
  | otherwise = Time.seconds . min 3600 $ 2 ^ min 12 (friendRounds pings - 2)

-- | Between requests to different nodes, once past the first rounds.
friendSpacing :: Int -> TimeDiff
friendSpacing pings
  | newFriend pings = friendInterval pings
  | otherwise = Time.milliseconds $ Time.toMilliseconds (friendInterval pings) `div` fromIntegral (maxFriendNodes `div` 2)

friendRounds :: Int -> Int
friendRounds pings = pings `div` (maxFriendNodes `div` 2)

newFriend :: Int -> Bool
newFriend = (<= 5) . friendRounds

data Sendback = Sendback
  { sbTarget  :: Target
  , sbNode    :: NodeInfo
  , sbPathNum :: Word32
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
  , bootstrapNodes  :: [NodeInfo] -- ^ As 'pathNodes', from bootstrapping and saves.
  , onionTcpOnly    :: Bool -- ^ Without UDP, paths start at a TCP relay.
  , onionConnected  :: Int  -- ^ Goes up while we're announced, down while not.
  , onionGroups     :: Map PublicKey OnionGroup -- ^ By search key.
  , storedGroups    :: Map BS.ByteString StoredGroup -- ^ By chat ID.
  , onionJobs       :: Schedule OnionJob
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
    , bootstrapNodes  = []
    , onionTcpOnly    = False
    , onionConnected  = 0
    , onionGroups     = Map.empty
    , storedGroups    = Map.empty
    , onionJobs       = Schedule.empty
    }

maxPathNodes :: Int
maxPathNodes = 32

maxAsked :: Int
maxAsked = 128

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
  , Size "Onion bootstrap nodes" (length $ bootstrapNodes onion) (Just maxPathNodes)
  , Size "Onion friend searches" (Map.size $ onionFriends onion) Nothing
  , Size "Groups announced to us" (Map.size $ storedGroups onion) (Just maxStoredGroups)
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
pathPool s = pathNodes s ++ filter ((`notElem` map NodeInfo.publicKey (pathNodes s)) . NodeInfo.publicKey)
  (bootstrapNodes s)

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

For friends this is slightly different.  We start searching for friends as soon
as the onion paths work, before we are announced.  Assuming a perfect network,
we would only need to do a search for friend public keys only when first
starting the instance (or going offline and back online) as peers starting up
after us would be able to find us immediately just by searching for us.  When 2
friends start at the same time, neither can find the other until both are
announced.  Searches before that don't slow down later ones: once we are
announced, we search for every friend at the fastest rate again.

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
    modifyOnion $ \s -> s { onionFriends = Map.insert friendPk (initFriend tempKeys) (onionFriends s) }
    reschedule friendPk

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
  modifyOnion $ \s -> s { onionConnected = if isAnnounced now s
    then min (2 * connectedRuns) (onionConnected s + 1)
    else max 0 (onionConnected s - 1) }
  groupKeys <- getsOnion $ Map.keys . onionGroups
  mapM_ (announce . GroupSearch) groupKeys
  modifyOnion $ \s ->
    s { storedGroups = Map.filter (\g -> Time.addTime (sgLastSeen g) storedGroupTimeout > now') (storedGroups s) }

-- | Pick a usable path, lazily creating one in a random slot from current DHT,
-- pool, or relay nodes when needed.
selectPathFor :: OnionNodeMonad m => Bool -> Maybe Word32 -> m (Maybe OnionPath)
selectPathFor forAnnounce mPreferred = do
  s <- getOnionState
  ourDhtPk <- KeyPair.publicKey <$> getDhtKeyPair
  close <- getCloseNodes 32 ourDhtPk
  relays <- getTcpRelays
  let tcpOnly = onionTcpOnly s
      candidates = withPool maxAnnounceNodes close (pathPool s)
      firstNodes = if tcpOnly || null close then relays else candidates
  zoomOnionPath $ Path.selectOrCreatePath forAnnounce tcpOnly relays firstNodes candidates mPreferred

-- | Reset friend search counters to search frequently again. Earlier searches
-- may have missed online friends while the onion was down or we were away.
searchAfresh :: OnionNodeMonad m => m ()
searchAfresh = do
  modifyOnion $ \s -> s { onionFriends = Map.map (\f -> f { ofPings = 0 }) (onionFriends s) }
  mapM_ reschedule =<< getsOnion (Map.keys . onionFriends)

removeFriend :: OnionNodeMonad m => PublicKey -> m ()
removeFriend pk = modifyOnion $ \s -> s
  { onionFriends = Map.delete pk (onionFriends s)
  , onionJobs = Schedule.cancel (FriendSearch pk) . Schedule.cancel (FriendDhtKey pk) $ onionJobs s
  }

-- | Scheduled onion work: self announcements and offline friend lookups.
data OnionJob = SelfAnnounce | FriendSearch PublicKey | FriendDhtKey PublicKey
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
    -- Only search if the onion works. If it doesn't, 'searchAfresh' starts the
    -- job again once it does.
    FriendSearch pk -> getsOnion (onionWorks now) >>= (`when` (announce (Friend pk) >> scheduleSearch Ran pk))
    FriendDhtKey pk -> sendDhtPkIfDue pk >> scheduleDhtKey Ran pk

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
-- stored node times out and drops the interval from 15 s back to 3 s.
selfAnnounceDue :: Timestamp -> OnionState -> Maybe Timestamp
selfAnnounceDue now s = minimum <$> nonEmpty (map nodeDue live)
  where
    live = filter ((< maxUnansweredRequests) . onUnanswered) . Map.elems $ selfNodes s
    nodeDue node = case (onStatus node, onPathNum node >>= \num -> Path.findAnnouncePath now num (onionPaths s)) of
      (StoresUs, Just path) ->
        let storedAt = maybe now (`Time.addTime` announceIntervalStored) (onLastSent node)
            unstoredAt = maybe now (`Time.addTime` announceIntervalUnstored) (onLastSent node)
        in min storedAt (max unstoredAt (Path.pathTimeoutAt path))
      _ -> maybe now (`Time.addTime` announceIntervalUnstored) (onLastSent node)

selfNodeInterval :: Timestamp -> OnionPathState -> OnionNode -> TimeDiff
selfNodeInterval now paths node
  | onStatus node == StoresUs, Just num <- onPathNum node
  , isJust (Path.findAnnouncePath now num paths) = announceIntervalStored
  | otherwise = announceIntervalUnstored

-- | Reschedule the jobs of a friend after something that may bring their turns
-- forward.
reschedule :: OnionNodeMonad m => PublicKey -> m ()
reschedule pk = scheduleSearch Changed pk >> scheduleDhtKey Changed pk

-- | Schedule the next friend search. If the due time is in the past right after
-- a turn, no node could be queried. Wait for 'friendSpacing'.
scheduleSearch :: OnionNodeMonad m => Turn -> PublicKey -> m ()
scheduleSearch turn pk = whileOffline pk $ \now f ->
  let due = searchDue now f
  in Schedule.at (if turn == Ran && due <= now then Time.addTime now (friendSpacing (ofPings f)) else due) (FriendSearch pk)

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

-- | Compute when a friend node is due a request within search spacing. If too
-- few nodes exist, query other nodes to discover more.
searchDue :: Timestamp -> OnionFriend -> Timestamp
searchDue now f = max spaced $ case asked of
  [] -> now
  _  -> minimum asked
  where
    asked = [ now | Map.size (ofNodes f) < maxFriendNodes ] ++
            [ maybe now (`Time.addTime` friendInterval (ofPings f)) (onLastSent n)
            | n <- Map.elems (ofNodes f), onUnanswered n < maxUnansweredRequests ]
    spaced
      | newFriend (ofPings f) = now
      | otherwise = maybe now (`Time.addTime` friendSpacing (ofPings f)) (ofLastPinged f)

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
  modifyOnion $ \s -> s { onionFriends = Map.adjust update pk (onionFriends s) }
  if online
    then modifyOnion $ \s -> s { onionJobs = Schedule.cancel (FriendSearch pk) . Schedule.cancel (FriendDhtKey pk) $ onionJobs s }
    else reschedule pk
  where
    -- An offline friend may have restarted with a new clock and a new onion
    -- data key. Clear stale stored status so we re-verify its data key before
    -- spending DHT-key sends.
    invalidateNode n = n { onStatus = NotStored, onLastSent = Nothing, onUnanswered = 0 }
    update f
      | ofOnline f && not online = f
          { ofOnline          = False
          , ofNodes           = Map.map invalidateNode (ofNodes f)
          , ofAsked           = Map.empty
          , ofPings           = 0
          , ofLastPinged      = Nothing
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
  }

-- | Announce to the nodes of the target that are due an announcement.
announce :: OnionNodeMonad m => Target -> m ()
announce (Friend pk) = searchFriend pk
announce target = do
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
        Nothing -> selfNodeInterval now (onionPaths s) node
  modifyOnion $ setTargetNodes target nodes
  forM_ (filter ((< maxUnansweredRequests) . onUnanswered) $ Map.elems nodes) $ \node ->
    when (Time.due now (interval node) (onLastSent node)) . void $ sendAnnounceRequest target node
  when (target == Self) $ scheduleSelfAnnounce Ran

-- | Return DHT nodes near the target key or path nodes if too few.
nearNodes :: OnionNodeMonad m => Target -> m [NodeInfo]
nearNodes target = do
  s <- getOnionState
  let key = targetKey s target
  close <- getCloseNodes (maxTargetNodes target) key
  let pool = take (maxTargetNodes target) . sortOn (Distance.xorDistance key . NodeInfo.publicKey) $ pathPool s
  return $ withPool (maxTargetNodes target) close pool

-- | Search for a friend by querying due friend nodes. While too few answer,
-- query nearby nodes not contacted recently. During the initial fast rounds,
-- query all due nodes in a burst and count the burst as one round so an 8-node
-- list does not back off twice as fast as a 4-node list.
searchFriend :: OnionNodeMonad m => PublicKey -> m ()
searchFriend pk = do
  now <- askTime
  near <- nearNodes (Friend pk)
  getsOnion (Map.lookup pk . onionFriends) >>= mapM_ (\f -> do
    let nodes = closestNodes now maxFriendNodes pk (ofNodes f)
        others = [ n | Map.size nodes < maxFriendNodes, n <- near
                     , Map.notMember (NodeInfo.publicKey n) nodes, not (askedLately now f n) ]
        asks = [ (onLastSent n, sendAnnounceRequest (Friend pk) n)
               | n <- Map.elems nodes, onUnanswered n < maxUnansweredRequests ]
            ++ [ (Nothing, askOther pk n) | n <- others ]
        burst = newFriend (ofPings f)
    modifyOnion $ setTargetNodes (Friend pk) nodes
    sentAny <- foldM (\acc (lastSent, ask) -> do
      mf' <- getsOnion (Map.lookup pk . onionFriends)
      case mf' of
        Nothing -> return acc
        Just f' -> do
          let spaced = burst || Time.due now (friendSpacing (ofPings f')) (ofLastPinged f')
          if spaced && Time.due now (friendInterval (ofPings f')) lastSent
            then do
              sent <- ask
              when (sent && not burst) $ modifyOnion $ \st -> st
                { onionFriends = Map.adjust (\f'' -> f'' { ofPings = ofPings f'' + 1, ofLastPinged = Just now }) pk (onionFriends st) }
              return (acc || sent)
            else return acc) False asks
    when (burst && sentAny) $ modifyOnion $ \st -> st
      { onionFriends = Map.adjust (\f'' -> f'' { ofPings = ofPings f'' + (maxFriendNodes `div` 2), ofLastPinged = Just now }) pk (onionFriends st) })

-- | Return True if the candidate belongs among the closest known friend nodes
-- (including pending queries). Without pending queries, every response would
-- trigger requests to all reported closer nodes. Early in network discovery,
-- nearly every reported node is closer.
worthAsking :: Timestamp -> PublicKey -> OnionFriend -> NodeInfo -> Bool
worthAsking now pk f n = Set.notMember key known && not (askedLately now f n)
  && (Set.size known < maxFriendNodes || distance key < Set.elemAt (maxFriendNodes - 1) (Set.map distance known))
  where
    key = NodeInfo.publicKey n
    distance = Distance.xorDistance pk
    known = Set.fromList $ Map.keys (ofNodes f)
      ++ [ k | (k, t) <- Map.toList (ofAsked f), not (Time.due now (friendInterval (ofPings f)) (Just t)) ]

-- | Return True if we queried the node within 'friendInterval' and must wait.
askedLately :: Timestamp -> OnionFriend -> NodeInfo -> Bool
askedLately now f n = maybe False (not . Time.due now (friendInterval (ofPings f)) . Just) $
  Map.lookup (NodeInfo.publicKey n) (ofAsked f)

-- | Query a node not yet tracked for the friend. Track the node if the node
-- answers.
askOther :: OnionNodeMonad m => PublicKey -> NodeInfo -> m Bool
askOther pk n = do
  sent <- isJust <$> askNode (Friend pk) (newOnionNode n)
  now <- askTime
  let asked f = f { ofAsked = recordAsked now (friendInterval (ofPings f)) (NodeInfo.publicKey n) (ofAsked f) }
  when sent $ modifyOnion $ \s -> s { onionFriends = Map.adjust asked pk (onionFriends s) }
  return sent

-- | Send an announce request to a target node. Return True if a path was
-- available.
sendAnnounceRequest :: OnionNodeMonad m => Target -> OnionNode -> m Bool
sendAnnounceRequest target node = do
  sentVia <- askNode target node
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
askNode target node = do
  s <- getOnionState
  let group = case target of
        GroupSearch pk -> Map.lookup pk (onionGroups s)
        _              -> Nothing
      mKeys = case target of
        Self          -> Just (ourRealKeys s, KeyPair.publicKey $ ourDataKeys s)
        Friend pk     -> (\f -> (ofTempKeys f, zeroKey)) <$> Map.lookup pk (onionFriends s)
        GroupSearch _ -> (\g -> (ogTempKeys g, zeroKey)) <$> group
  case mKeys of
    Nothing -> return Nothing
    Just (keys, dataPk) -> do
      let mPreferred = case (target, onPathNum node) of
            (Self, Just num) | onUnanswered node < maxUnansweredRequests - 1 -> Just num
            _                                                                -> Nothing
      mPath <- selectPathFor (target == Self) mPreferred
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
              let sendback = Sendback target to (Path.pathNum path)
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
                  countRequest (case target of
                    Self          -> AnnounceUs
                    Friend _      -> SearchFriend
                    GroupSearch _ -> SearchGroup) (BS.length request + 1)
                  modifyOnion $ \st -> st { sendbacks = sendbacks' }
                  return (Just $ Path.pathNum path)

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
      forM_ mSendback $ \(Sendback target from pathNum) -> do
        let keys = case target of
              Self           -> Just $ ourRealKeys s
              Friend pk      -> ofTempKeys <$> Map.lookup pk (onionFriends s)
              GroupSearch pk -> ogTempKeys <$> Map.lookup pk (onionGroups s)
        forM_ keys $ \kp -> do
          mShared <- getCombinedKey (KeyPair.secretKey kp) (NodeInfo.publicKey from)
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
        held pk = maybe False (not . null . friendHolders) . Map.lookup pk . onionFriends
        old = Map.findWithDefault (newOnionNode from) (NodeInfo.publicKey from) (targetNodes s target)
        -- A newly discovered target node has no recorded send time yet. Use the
        -- current time.
        node = old { onStatus = status, onPingId = pingId, onPathNum = Just pathNum, onUnanswered = 0, onAnswered = True
                   , onLastSent = Just $ fromMaybe now (onLastSent old) }
        -- As in toxcore, only a LAN node may tell us about LAN nodes.
        offered = [ n | n <- take maxSentNodes (RPC.announceResponseNodes plain)
                      , NodeInfo.protocol n == UDP
                      , SocketAddress.isRoutable (SocketAddress.isLan (NodeInfo.address from)) (NodeInfo.address n) ]
        -- Friend nodes must answer first.
        found = case target of
          Friend _ -> Map.empty
          _        -> Map.fromList [ (NodeInfo.publicKey n, newOnionNode n) | n <- offered ]
        nodes = closestNodes now (maxTargetNodes target) key $
          Map.insert (NodeInfo.publicKey from) node (targetNodes s target) `Map.union` found
    -- Build paths from nodes that worked, not ones we were told about.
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
        modifyOnion $ \st -> st { onionFriends = Map.adjust noteHolder pk (onionFriends st) }
        forM_ offered $ \n -> getsOnion (Map.lookup pk . onionFriends) >>=
          mapM_ (\f -> when (worthAsking now pk f n) . void $ askOther pk n)
        reschedule pk
        nowHeld <- getsOnion (held pk)
        when (nowHeld && not (held pk s)) $ friendHeld pk
      Self -> do
        -- This is the first response through an onion path. Run the skipped
        -- searches now.
        works <- getsOnion (onionWorks now)
        when (works && not (onionWorks now s)) searchAfresh
        -- We are announced now. Search often again: a friend that started with
        -- us can find us from here on.
        announced <- getsOnion (isAnnounced now)
        when (announced && not (isAnnounced now s)) searchAfresh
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
should set a high resolution monotonic time as the value.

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

-- | Pack the local DHT key and nearby nodes for the friend to find our address.
dhtPkData :: OnionNodeMonad m => m BS.ByteString
dhtPkData = do
  ourDhtPk <- KeyPair.publicKey <$> getDhtKeyPair
  relays <- take (maxSentNodes `div` 2) <$> getTcpRelays
  close <- getCloseNodes (maxSentNodes - length relays) ourDhtPk
  let nodes = relays ++ close
  now <- askTime
  return $ LBS.toStrict $ Put.runPut $ do
    Put.putWord8 packetIdDhtPk
    Put.putWord64be $ Time.timestampToMicroseconds now `div` 1000000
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
      sent <- dhtPkData >>= sendToFriend DhtKeyByOnion friendPk
      when (sent > 0) $ do
        logDebug $ "Sent our DHT public key to " <> pack (show friendPk)
        let sentNow f' = f'
              { ofLastDhtPkSent = Just now
              , ofDhtPkSends    = ofDhtPkSends f' + 1
              , ofHeldSince     = Nothing
              , ofSentDataPks   = take maxFriendNodes . nub $ map snd holders ++ ofSentDataPks f'
              }
        modifyOnion $ \s -> s { onionFriends = Map.adjust sentNow friendPk (onionFriends s) }
  forM_ (mFriend >>= \f -> (,) f <$> ofDhtPk f) $ \(f, friendDhtPk) ->
    when (Time.due now dhtPkDhtSendInterval (ofLastDhtPkDhtSent f)) $ do
      sent <- dhtPkData >>= sendDhtPkViaDht friendPk friendDhtPk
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

-- | Send data to a friend through nodes storing the friend announcement when
-- enough nearby nodes store it. Return the count of packets actually sent.
sendToFriend :: OnionNodeMonad m => Purpose -> PublicKey -> BS.ByteString -> m Int
sendToFriend purpose friendPk bytes = do
  holders <- getsOnion $ maybe [] friendHolders . Map.lookup friendPk . onionFriends
  length . filter id <$> mapM (\(node, dataPk) -> sendOnionData purpose friendPk node dataPk bytes) holders

-- | Return nodes storing the friend announcement paired with data keys. Return
-- an empty list unless enough known friend nodes store the announcement.
friendHolders :: OnionFriend -> [(NodeInfo, PublicKey)]
friendHolders f
  | length holders < (length nodes - 1) `div` 4 + 1 = []
  | otherwise = holders
  where
    nodes = Map.elems (ofNodes f)
    holders = [ (onNode n, dataPk) | n <- nodes, StoresFriend dataPk <- [onStatus n] ]

-- | Send onion data to a friend through a node that stores their announcement.
sendOnionData :: OnionNodeMonad m => Purpose -> PublicKey -> NodeInfo -> PublicKey -> BS.ByteString -> m Bool
sendOnionData purpose friendPk node dataPk bytes = do
  realKeys <- getsOnion ourRealKeys
  nonce <- randomNonce
  tempKeys <- newKeyPair
  mInnerKey <- getCombinedKey (KeyPair.secretKey realKeys) friendPk
  mOuterKey <- getCombinedKey (KeyPair.secretKey tempKeys) dataPk
  case (mInnerKey, mOuterKey) of
    (Just innerKey, Just outerKey) -> do
      let inner = RPC.DataRouteInner (KeyPair.publicKey realKeys) (Box.encrypt innerKey nonce (PlainText bytes))
          request = RPC.DataRouteRequest friendPk nonce (KeyPair.publicKey tempKeys)
            (Box.encrypt outerKey nonce (Box.encode inner))
      mPath <- selectPathFor False Nothing
      case mPath of
        Nothing -> return False
        Just path -> do
          sent <- sendThroughPath path (NodeInfo.address node) $
            BS.cons (PacketKind.kindToByte PacketKind.OnionDataRequest) (encodeStrict request)
          when sent $ countRequest purpose (BS.length bytes)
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
            , ofPings         = 0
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

addGroupSearch :: OnionNodeMonad m => PublicKey -> BS.ByteString -> m ()
addGroupSearch searchKey chatId = do
  tempKeys <- newKeyPair
  let group = OnionGroup { ogTempKeys = tempKeys, ogNodes = Map.empty, ogAsked = Map.empty, ogChatId = chatId
                         , ogAnnounce = Nothing, ogSearching = True }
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
        Just (Sendback target@(GroupSearch k) from pathNum) | Just group <- Map.lookup k (onionGroups s) -> do
          mShared <- getCombinedKey (KeyPair.secretKey $ ogTempKeys group) (NodeInfo.publicKey from)
          case (mShared, Tunnel.cipherTextMaybe (BS.drop 32 payload)) of
            (Just shared, Just ct)
              | Just (Box.PlainText plain) <- Box.decrypt shared nonce ct
              , Just (isStored, key, nodes, announces) <- parseGroupResponse plain, isStored < 2 -> do
              modifyOnion $ \st -> st { sendbacks = sendbacks' }
              handleAnnounceResult target from pathNum (RPC.AnnounceResponsePayload isStored key nodes)
              return [ GroupAnnouncesFound (ogChatId group) announces | not (BS.null announces) ]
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
-- valid payloads. Return the remaining group announcements.
storeGroupAnnounce :: OnionNodeMonad m => BS.ByteString -> m (Maybe [BS.ByteString])
storeGroupAnnounce publicAnnounce = do
  now <- askTime
  s <- getOnionState
  let (chatId, announced) = BS.splitAt 32 publicAnnounce
      existing = Map.lookup chatId (storedGroups s)
      announces = maybe [] sgAnnounces existing
  case GroupAnnounce.unpackAnnounce announced of
    Just peer
      | isJust (GroupAnnounce.anAddr peer) || isJust (GroupAnnounce.anRelay peer)
      , isJust existing || Map.size (storedGroups s) < maxStoredGroups -> do
      let peerPk = GroupAnnounce.anPk peer
          rest = filter ((/= peerPk) . fst) announces
          others = take maxSentAnnounces . nubBy ((==) `on` fst) $ rest
          stored = StoredGroup (take maxStoredAnnounces $ (peerPk, GroupAnnounce.packAnnounce peer) : rest) now
      putOnionState s { storedGroups = Map.insert chatId stored (storedGroups s) }
      return . Just $ map snd others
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
