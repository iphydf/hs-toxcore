\chapter{Friend connection}

\texttt{friend\_connection} is the module that sits on top of the DHT, onion and
\texttt{net\_crypto} modules and takes care of linking the 3 together.

Friends in \texttt{friend\_connection} are represented by their real public key.
When a friend is added in \texttt{friend\_connection}, an onion search entry is
created for that friend.  This means that the onion module will start looking
for this friend and send that friend their DHT public key, and the TCP relays
it is connected to, in case a connection is only possible with TCP.

\begin{code}
{-# LANGUAGE FlexibleContexts  #-}
{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
module Tox.Session.Connection where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM_, guard, join, unless,
                                                     void, when, (<$!>), (<=<))
import           Control.Monad.State                (StateT, modify, runStateT)
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (partition)
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (catMaybes, fromMaybe,
                                                     isJust, isNothing,
                                                     listToMaybe, mapMaybe,
                                                     maybeToList)
import           Data.Set                           (Set)
import qualified Data.Set                           as Set
import           Data.Text                          (Text, pack)
import           Data.Word                          (Word32, Word8)

import           Tox.Core.Log                       (MonadLog, logInfo)
import qualified Tox.Core.Schedule                  as Schedule
import           Tox.Core.Schedule                  (Schedule)
import           Tox.Core.Size                      (Size (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import qualified Tox.Core.Timed                     as Timed
import           Tox.Core.Timed                     (Timed)
import           Tox.Crypto.Core.Key                (CombinedKey, PublicKey)
import           Tox.Crypto.Core.Keyed              (Keyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes)
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Operation                  as DHT
import qualified Tox.Network.Core.HostAddress       as HostAddress
import           Tox.Network.Core.Networked         (Networked)
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo)
import           Tox.Network.Core.Packet            (Packet (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Transport.Reliability          as Reliability
import qualified Tox.Transport.SecureSession        as SecureSession
import           Tox.Transport.SecureSession        (SecureSessionState,
                                                     SessionEvent (..))

{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}

packetIdAlive, packetIdShareRelays, packetIdFriendRequests :: Word8
packetIdAlive          = 16
packetIdShareRelays    = 17
packetIdFriendRequests = 18

packetIds :: [Word8]
packetIds = [packetIdAlive, packetIdShareRelays, packetIdFriendRequests]

friendPingInterval :: TimeDiff
friendPingInterval = Time.seconds 8

-- | Nobody has to answer sound and video. If we send them and hear nothing on our
-- link for this long, we ping.
unheardTime :: TimeDiff
unheardTime = Time.milliseconds 500

friendConnectionTimeout :: TimeDiff
friendConnectionTimeout = Time.seconds 32

shareRelaysInterval :: TimeDiff
shareRelaysInterval = Time.seconds 120

-- | Initial and maximum reconnect delays after a session failure. The delay
-- doubles after every failed attempt until the maximum; after that we wait for
-- a friend update.
firstConnectWait, lastConnectWait :: TimeDiff
firstConnectWait = Time.seconds 8
lastConnectWait  = Time.seconds 64


maxSharedRelays, maxStoredRelays :: Int
maxSharedRelays = 3
maxStoredRelays = 24

-- | We keep this many received packets for all friends together. Each friend always has
-- room for a few.
maxUndelivered, minRoom :: Int
maxUndelivered = 2 * fromIntegral Reliability.bufferSize
minRoom        = 64

data FriendConnection = FriendConnection
  { fcRealPk         :: PublicKey
  , fcDhtPk          :: Maybe PublicKey
  , fcIpPort         :: Maybe NodeInfo -- ^ Direct UDP address of the friend's DHT node.
  , fcRelays         :: [NodeInfo]     -- ^ TCP relays the friend said it's on.
  , fcSession        :: Maybe SecureSessionState
  , fcOnline         :: Bool
  , fcPingLastSent   :: Maybe Timestamp
  , fcPingLastRecv   :: Maybe Timestamp
  , fcRelaysLastSent :: Maybe Timestamp
  , fcConnectWait    :: Maybe TimeDiff
    -- ^ The wait before connecting again when a session fails, or Nothing if we
    -- wait for news of the friend.
  , fcResume         :: Bool
    -- ^ True if the session timed out. We retry immediately when our connection
    -- returns or the DHT node of the friend responds.
  } deriving (Eq, Show)

data ConnectionManager = ConnectionManager
  { friends       :: Map PublicKey FriendConnection
  , routes        :: Map Route (Set PublicKey)
    -- ^ Index of active sessions by packet route for fast packet lookup.
    -- Maintained by 'setFriend'.
  , byDhtKey      :: Map PublicKey (Set PublicKey) -- ^ Friends by DHT key. Kept by 'setFriend'.
  , ready         :: Set PublicKey
    -- ^ Friends with lossless data in their session for 'deliver'. Kept by
    -- 'setFriend'.
  , undelivered   :: Int
    -- ^ The number of received packets that wait in all sessions. Kept by
    -- 'setFriend'.
  , deliverFrom   :: Maybe PublicKey -- ^ The friend that 'deliver' starts with next.
  , lastLossySent :: Maybe Timestamp -- ^ When we last sent sound or video to anybody.
  , lastFilesSent :: [(PublicKey, Timestamp)]
    -- ^ When we last sent files. We only need the last two friends.
  , connJobs      :: Schedule ConnectionJob
  , ourRealKeys   :: KeyPair
  , ourDhtKeys    :: KeyPair
  , cookieKey     :: CombinedKey
  , handshakeMode :: SecureSession.HandshakeMode
  }

data ConnectionEvent
  = FriendOnline PublicKey
  | FriendOffline PublicKey
  | FriendData PublicKey ByteString
  | FriendLossyData PublicKey ByteString
  | FriendRequest PublicKey ByteString -- ^ Sender, then nospam and message.
  | FriendMoved PublicKey -- ^ Its session, between UDP and a relay.
  | FriendRoom PublicKey -- ^ It acknowledged packets, or our send budget for it grew.
  deriving (Eq, Show)


class ( Monad m, Timed m, MonadRandomBytes m, Keyed m, Networked m, MonadLog m
      , Tcp.TcpMonad m, Onion.OnionNodeMonad m, DHT.DhtNodeMonad m )
      => ConnectionMonad m where
  getConnManager :: m ConnectionManager
  putConnManager :: ConnectionManager -> m ()

getsConn :: ConnectionMonad m => (ConnectionManager -> a) -> m a
getsConn f = f <$!> getConnManager

modifyConn :: ConnectionMonad m => (ConnectionManager -> ConnectionManager) -> m ()
modifyConn f = getConnManager >>= putConnManager . f

modifyFriend :: ConnectionMonad m => PublicKey -> (FriendConnection -> FriendConnection) -> m ()
modifyFriend pk f = do
  now <- Timed.askTime
  modifyConn $ \s -> maybe s (\fc -> setFriend now pk (Just (f fc)) s) (Map.lookup pk (friends s))

-- | The route of the packets in a session: from an address, or through relays
-- with the DHT key of the friend.
data Route = FromAddress SocketAddress | FromRelay PublicKey
  deriving (Eq, Ord, Show)

routeOf :: NodeInfo -> Route
routeOf node
  | NodeInfo.protocol node == UDP = FromAddress (NodeInfo.address node)
  | otherwise = FromRelay (NodeInfo.publicKey node)

-- | All routes on which 'sessionFrom' accepts packets from the friend.
routesOf :: FriendConnection -> [Route]
routesOf f = case fcSession f of
  Nothing -> []
  Just ss -> routeOf (SecureSession.ssPeerNodeInfo ss)
    : map (FromAddress . NodeInfo.address) (maybeToList (fcIpPort f)) ++ map FromRelay (maybeToList (fcDhtPk f))

-- | The only way to change 'friends', so 'routes', 'byDhtKey', 'ready', 'undelivered'
-- and the friend's upkeep stay in step.
setFriend :: Timestamp -> PublicKey -> Maybe FriendConnection -> ConnectionManager -> ConnectionManager
setFriend time pk new s = s
  { friends = Map.alter (const new) pk (friends s)
  , routes = if old == now then routes s else foldr held (foldr gone (routes s) old) now
  , byDhtKey = if oldDhtPk == newDhtPk then byDhtKey s
      else maybe id held newDhtPk . maybe id gone oldDhtPk $ byDhtKey s
  , ready = (if maybe False SecureSession.losslessReady (fcSession =<< new) then Set.insert else Set.delete) pk (ready s)
  , undelivered = undelivered s + packets new - packets (Map.lookup pk (friends s))
  , connJobs = maybe (Schedule.cancel (Upkeep pk)) (`Schedule.at` Upkeep pk) (upkeepDue time =<< new)
      . (if maybe True (isJust . fcSession) new then Schedule.cancel (Connect pk) else id) $ connJobs s
  }
  where
    oldDhtPk = fcDhtPk =<< Map.lookup pk (friends s)
    newDhtPk = fcDhtPk =<< new
    old = maybe [] routesOf (Map.lookup pk (friends s))
    now = maybe [] routesOf new
    packets = maybe 0 SecureSession.packetsWaiting . (fcSession =<<)
    gone :: Ord k => k -> Map k (Set PublicKey) -> Map k (Set PublicKey)
    gone = Map.update (\pks -> let pks' = Set.delete pk pks in if Set.null pks' then Nothing else Just pks')
    held :: Ord k => k -> Map k (Set PublicKey) -> Map k (Set PublicKey)
    held k = Map.insertWith Set.union k (Set.singleton pk)

-- | How far ahead we keep the packets of a friend now.
roomLeft :: ConnectionManager -> Word32
roomLeft s = min Reliability.bufferSize . fromIntegral . max minRoom $ maxUndelivered - undelivered s


initManager :: KeyPair -> KeyPair -> CombinedKey -> ConnectionManager
initManager realKeys dhtKeys cKey = ConnectionManager
  { friends = Map.empty
  , routes = Map.empty
  , byDhtKey = Map.empty
  , ready = Set.empty
  , undelivered = 0
  , deliverFrom = Nothing
  , lastLossySent = Nothing
  , lastFilesSent = []
  , connJobs = Schedule.empty
  , ourRealKeys = realKeys
  , ourDhtKeys = dhtKeys
  , cookieKey = cKey
  , handshakeMode = SecureSession.NoiseAndLegacy
  }


addFriend :: ConnectionMonad m => PublicKey -> m ()
addFriend realPk = do
  ourPk <- getsConn (KeyPair.publicKey . ourRealKeys)
  unless (realPk == ourPk) $ do
    logInfo $ "Adding friend: " <> pack (show realPk)
    now <- Timed.askTime
    modifyConn $ \s ->
      let newFriend = FriendConnection
            { fcRealPk         = realPk
            , fcDhtPk          = Nothing
            , fcIpPort         = Nothing
            , fcRelays         = []
            , fcSession        = Nothing
            , fcOnline         = False
            , fcPingLastSent   = Nothing
            , fcPingLastRecv   = Nothing
            , fcRelaysLastSent = Nothing
            , fcConnectWait    = Just firstConnectWait
            , fcResume         = False
            }
      in if Map.member realPk (friends s) then s else setFriend now realPk (Just newFriend) s
    Onion.startFriendSearch realPk
\end{code}

Once the onion returns the DHT public key of the peer, the DHT public key is
saved, added to the DHT friends list and a new \texttt{net\_crypto} connection
is created.  Any TCP relays returned by the onion for this friend are passed to
the \texttt{net\_crypto} connection.

If the DHT establishes a direct UDP connection with the friend,
\texttt{friend\_connection} will pass the IP/port of the friend to
\texttt{net\_crypto} and also save it to be used to reconnect to the friend if
they disconnect.

If \texttt{net\_crypto} finds that the friend has a different DHT public key,
which can happen if the friend restarted their client, \texttt{net\_crypto} will
pass the new DHT public key to the onion module and will remove the DHT entry
for the old DHT public key and replace it with the new one.  The current
\texttt{net\_crypto} connection will also be killed and a new one with the
correct DHT public key will be created.

When the \texttt{net\_crypto} connection for a friend goes online,
\texttt{friend\_connection} will tell the onion module that the friend is online
so that it can stop spending resources looking for the friend.  When the friend
connection goes offline, \texttt{friend\_connection} will tell the onion module
so that it can start looking for the friend again.

There are 2 types of data packets sent to friends with the \texttt{net\_crypto}
connection handled at the level of \texttt{friend\_connection}, Alive packets
and TCP relay packets.  Alive packets are packets with the packet id or first
byte of data (only byte in this packet) being 16.  They are used in order to
check if the other friend is still online.  \texttt{net\_crypto} does not have
any timeout when the connection is established so timeouts are caught using
this packet.  In toxcore, this packet is sent every 8 seconds.  If none of
these packets are received for 32 seconds, the connection is timed out and
killed.  These numbers seem to cause the least issues and 32 seconds is not too
long so that, if a friend times out, toxcore won't falsely see them online for
too long.  Usually when a friend goes offline they have time to send a
disconnect packet in the \texttt{net\_crypto} connection which makes them appear
offline almost instantly.

A friend can leave out one packet and send many later ones, and we have to keep them
all.  They also wait if the client is slow.  That's why all friends together only have
room for 65536 packets.  Each of them can be as many packets ahead as there is room left,
but at least 64.  A friend alone can fill the whole receive buffer that way, and several
friends get the same room.  We only request packets that we have room for.

\begin{code}
otherOnlineHolder :: ConnectionManager -> PublicKey -> PublicKey -> Bool
otherOnlineHolder cm realPk dhtPk =
  any (\other -> other /= realPk && maybe False fcOnline (Map.lookup other (friends cm)))
    . Set.toList $ Map.findWithDefault Set.empty dhtPk (byDhtKey cm)

releaseDhtKey :: ConnectionMonad m => PublicKey -> m ()
releaseDhtKey dhtPk = do
  stillUsed <- getsConn (Map.member dhtPk . byDhtKey)
  unless stillUsed $ do
    DHT.modifyDht $ DhtState.removeSearchKey dhtPk
    Tcp.removePeer dhtPk

-- | Set the DHT key of a friend, found by the onion, in a handshake, or another
-- way. If the key is different, the friend restarted, so we drop the old
-- session.
setFriendDhtPk :: ConnectionMonad m => PublicKey -> PublicKey -> m [ConnectionEvent]
setFriendDhtPk realPk dhtPk = do
  cm <- getConnManager
  case Map.lookup realPk (friends cm) of
    Just f
      | dhtPk /= KeyPair.publicKey (ourDhtKeys cm)
      , not (otherOnlineHolder cm realPk dhtPk)
      , fcDhtPk f /= Just dhtPk -> do
          events <- killSession NewDhtKey realPk
          -- We search for the current DHT keys of friends, and only those:
          -- otherwise we never find the address of a friend with a session that
          -- came through a relay.
          now <- Timed.askTime
          modifyFriend realPk $ \f' -> f' { fcDhtPk = Just dhtPk, fcIpPort = Nothing, fcRelays = [] }
          mapM_ releaseDhtKey (fcDhtPk f)
          DHT.modifyDht $ DhtState.addSearchKey now dhtPk
          news "its DHT key" realPk
          return events
    _ -> return []

-- | Set the DHT key from a handshake. If it came through a relay, stay connected to
-- that relay. Otherwise, we would drop it with the old key, and couldn't answer.
moveFriend :: ConnectionMonad m => PublicKey -> NodeInfo -> m [ConnectionEvent]
moveFriend realPk node = do
  let dhtPk = NodeInfo.publicKey node
  when (NodeInfo.protocol node == TCP) $ Tcp.addPeerOnLink node
  setFriendDhtPk realPk dhtPk <* releaseDhtKey dhtPk

setFriendIpPort :: ConnectionMonad m => PublicKey -> NodeInfo -> m ()
setFriendIpPort realPk node = do
  mFriend <- getsConn (Map.lookup realPk . friends)
  forM_ mFriend $ \f -> when (fcDhtPk f == Just (NodeInfo.publicKey node) && fcIpPort f /= Just node) $ do
    modifyFriend realPk $ \f' -> f' { fcIpPort = Just node }
    news "its address" realPk

-- | Update the friend address when the DHT node responds. Connect again if the
-- session timed out.
dhtNodeFound :: ConnectionMonad m => NodeInfo -> m ()
dhtNodeFound node = do
  cm <- getConnManager
  let holders = Set.toAscList $ Map.findWithDefault Set.empty (NodeInfo.publicKey node) (byDhtKey cm)
      online = filter (\pk -> maybe False fcOnline (Map.lookup pk (friends cm))) holders
  forM_ (if null online then holders else online) $ \pk -> do
    setFriendIpPort pk node
    timedOut <- getsConn (maybe False fcResume . Map.lookup pk . friends)
    when timedOut $ news "it answers again" pk

-- | Resume sessions that timed out while we were offline. Those friends are
-- likely still at the same address.
weAreBack :: ConnectionMonad m => m ()
weAreBack = do
  timedOut <- getsConn (Map.keys . Map.filter fcResume . friends)
  mapM_ (news "we're back") timedOut

-- | Record new routing info for a friend. Connect immediately and retry with
-- backoff on failure.
news :: ConnectionMonad m => Text -> PublicKey -> m ()
news what pk = do
  logInfo $ "News of " <> pack (show pk) <> ": " <> what
  now <- Timed.askTime
  modifyConn $ \s -> case Map.lookup pk (friends s) of
    Nothing -> s
    Just f -> (setFriend now pk (Just f { fcConnectWait = Just firstConnectWait, fcResume = False }) s)
      { connJobs = if isJust (fcSession f) then connJobs s else Schedule.at now (Connect pk) (connJobs s) }

sendFriendRequestPacket :: ConnectionMonad m => PublicKey -> ByteString -> m Bool
sendFriendRequestPacket pk request = do
  online <- getsConn (maybe False fcOnline . Map.lookup pk . friends)
  if online
  then sendFriendData pk (BS.cons packetIdFriendRequests request)
  else (> 0) <$> Onion.sendToFriend Traffic.SendFriendRequest pk (BS.cons Onion.packetIdFriendRequest request)

sendFriendData :: ConnectionMonad m => PublicKey -> ByteString -> m Bool
sendFriendData pk bytes = isJust <$> sendFriendDataNumbered pk bytes

sendFriendDataNumbered :: ConnectionMonad m => PublicKey -> ByteString -> m (Maybe Word32)
sendFriendDataNumbered pk bytes = join <$> withSession pk (SecureSession.sendLossless bytes)

-- | Send a part of a file.
sendFriendFile :: ConnectionMonad m => PublicKey -> ByteString -> m (Maybe Word32)
sendFriendFile pk bytes = do
  now <- Timed.askTime
  modifyConn $ \s -> s { lastFilesSent = take 2 $ (pk, now) : filter ((/= pk) . fst) (lastFilesSent s) }
  sendFriendDataNumbered pk bytes

sendFriendLossy :: ConnectionMonad m => PublicKey -> ByteString -> m Bool
sendFriendLossy pk bytes = do
  now <- Timed.askTime
  modifyConn $ \s -> s { lastLossySent = Just now }
  or <$> withSession pk (SecureSession.sendLossy bytes)

-- | How many packets of a file we may send the friend now.
freeSendSlots :: ConnectionMonad m => PublicKey -> m Int
freeSendSlots pk = getsConn $ \s -> maybe 0 SecureSession.freeSendSlots (Map.lookup pk (friends s) >>= fcSession)

isDelivered :: ConnectionMonad m => PublicKey -> Word32 -> m Bool
isDelivered pk num = getsConn $ \s ->
  maybe False (SecureSession.isDelivered num) (Map.lookup pk (friends s) >>= fcSession)

-- | 'SecureSession.packetsHeld' of the friend whose session holds most.
busiestHeld :: ConnectionManager -> Int
busiestHeld = maximum . (0 :) . map SecureSession.packetsHeld . mapMaybe fcSession . Map.elems . friends

sizes :: ConnectionManager -> [Size]
sizes s =
  [ Size "Friend connections" (Map.size $ friends s) Nothing
  , Size "Packets held for the busiest friend" (busiestHeld s) (Just SecureSession.maxPacketsHeld)
  , Size "Packets waiting from all friends" (undelivered s) (Just $ maxUndelivered + minRoom * Map.size (friends s))
  ]

-- | Maximum payload size for a friend packet.
maxFriendData :: Int
maxFriendData = Reliability.maxCryptoDataSize

friendLink :: ConnectionMonad m => PublicKey -> m (Maybe NodeInfo)
friendLink pk = getsConn $ \s -> do
  f <- Map.lookup pk (friends s)
  guard $ fcOnline f
  SecureSession.ssPeerNodeInfo <$> fcSession f

removeFriend :: ConnectionMonad m => PublicKey -> m ()
removeFriend pk = do
  mFriend <- getsConn (Map.lookup pk . friends)
  forM_ mFriend $ \f -> do
    _ <- killSession Removed pk
    Onion.removeFriend pk
    now <- Timed.askTime
    modifyConn $ setFriend now pk Nothing
    mapM_ releaseDhtKey (fcDhtPk f)


withSession :: ConnectionMonad m => PublicKey -> StateT SecureSessionState m a -> m (Maybe a)
withSession pk action = do
  mSession <- getsConn (\s -> Map.lookup pk (friends s) >>= fcSession)
  case mSession of
    Nothing -> return Nothing
    Just ss -> do
      (a, ss') <- runStateT action ss
      modifyFriend pk $ \f -> f { fcSession = Just ss' }
      return $ Just a

runSession :: ConnectionMonad m
           => PublicKey -> StateT SecureSessionState m [SessionEvent] -> m [ConnectionEvent]
runSession pk action = withSession pk action >>= fmap concat . mapM (sessionEvent pk) . fromMaybe []

-- | We log the reason when a session ends.
data SessionEnd
  = PeerKilled   -- ^ The friend said so.
  | GaveUp       -- ^ The friend never finished the handshake.
  | TimedOut     -- ^ The friend stopped answering.
  | NewDhtKey    -- ^ The friend restarted.
  | Removed      -- ^ We removed the friend.
  | Stopping     -- ^ We're shutting down.
  deriving (Eq, Show)

killSession :: ConnectionMonad m => SessionEnd -> PublicKey -> m [ConnectionEvent]
killSession why pk = do
  _ <- withSession pk SecureSession.sendKill
  dropSession why pk

-- | Drop a session and schedule reconnect retries if it failed.
dropSession :: ConnectionMonad m => SessionEnd -> PublicKey -> m [ConnectionEvent]
dropSession why pk = do
  now <- Timed.askTime
  mFriend <- getsConn (Map.lookup pk . friends)
  let wasOnline = maybe False fcOnline mFriend
      wait = fcConnectWait =<< mFriend
  forM_ (fcSession =<< mFriend) $ \_ -> logInfo $ "Session with " <> pack (show pk) <> " ended: " <> pack (show why)
    <> (if wasOnline then ", it was online" else "")
    <> maybe ", waiting for news" (\w -> ", connecting again in " <> pack (show (Time.toMilliseconds w `div` 1000)) <> " s") wait
  modifyFriend pk $ \f -> f
    { fcSession = Nothing
    , fcOnline = False
    , fcConnectWait = (\w -> if w * 2 <= lastConnectWait then Just (w * 2) else Nothing) =<< wait
    , fcResume = fcResume f || why == TimedOut
    }
  modifyConn $ \s -> s { connJobs = maybe (Schedule.cancel (Connect pk)) (\w -> Schedule.at (Time.addTime now w) (Connect pk)) wait $ connJobs s }
  when wasOnline $ Onion.setFriendOnline pk False
  return [FriendOffline pk | wasOnline]

sessionEvent :: ConnectionMonad m => PublicKey -> SessionEvent -> m [ConnectionEvent]
sessionEvent pk event = case event of
  SessionEstablished -> do
    now <- Timed.askTime
    modifyFriend pk $ \f -> f
      { fcOnline = True, fcPingLastRecv = Just now, fcPingLastSent = Nothing, fcRelaysLastSent = Nothing
      , fcConnectWait = Just firstConnectWait, fcResume = False }
    Onion.setFriendOnline pk True
    return [FriendOnline pk]
  SessionKilled -> dropSession PeerKilled pk
  SessionGaveUp -> dropSession GaveUp pk
  SessionDhtPkChanged dhtPk -> setFriendDhtPk pk dhtPk
  SessionMoved -> return [FriendMoved pk]
  SessionSilent patience -> do
    dhtPk <- getsConn (fcDhtPk <=< Map.lookup pk . friends)
    [] <$ mapM_ (`Tcp.verifyRelays` patience) dhtPk
  SessionRoom -> return [FriendRoom pk]
  SessionLossyData bytes -> return [FriendLossyData pk bytes]

-- | Deliver up to @room@ lossless packets across ready friends fairly. When
-- @room@ is smaller than the ready count, we rotate across friends. A busy
-- friend only delays itself.
deliver :: ConnectionMonad m => Int -> m [ConnectionEvent]
deliver room = do
  pks <- getsConn (Set.toList . ready)
  from <- getsConn deliverFrom
  let (before, after) = maybe ([], pks) (\pk -> span (< pk) pks) from
      (served, waiting) = splitAt room (after ++ before)
      share = room `div` max 1 (length served)
  modifyConn $ \s -> s { deliverFrom = listToMaybe waiting }
  concat <$> mapM (\pk -> withSession pk (SecureSession.takeLossless share)
    >>= fmap concat . mapM (losslessData pk) . fromMaybe []) served

losslessData :: ConnectionMonad m => PublicKey -> ByteString -> m [ConnectionEvent]
losslessData pk bytes = case BS.uncons bytes of
    Just (ident, _)
      | ident == packetIdAlive -> do
          now <- Timed.askTime
          modifyFriend pk $ \f -> f { fcPingLastRecv = Just now }
          return []
      | ident == packetIdFriendRequests -> return [FriendRequest pk (BS.drop 1 bytes)]
      | ident == packetIdShareRelays -> do
          mapM_ (addFriendRelay pk) . filter ((== TCP) . NodeInfo.protocol) . take maxSharedRelays
            $ decodeNodes (BS.drop 1 bytes)
          return []
    _ -> return [FriendData pk bytes]


-- | A relay now connects us to the friend on this link.
linkAppeared :: ConnectionMonad m => NodeInfo -> m [ConnectionEvent]
linkAppeared link = do
  cm <- getConnManager
  concat <$> mapM (\f -> runSession (fcRealPk f) (SecureSession.linkAppeared link)) (sessionsFrom link cm)

-- | Handle a net_crypto packet. Look up the session by source route. A
-- handshake from another route may start a new session.
handlePacket :: ConnectionMonad m => NodeInfo -> Packet ByteString -> m [ConnectionEvent]
handlePacket from pkt@(Packet kind payload) = do
  cm <- getConnManager
  let candidates = sessionsFrom from cm
      dhtChanged = \case SessionDhtPkChanged _ -> True; _ -> False
      trySessions [] fallback = fallback
      trySessions (f : fs) fallback = do
        let pk = fcRealPk f
        mSession <- getsConn (\s -> (\ss -> ss { SecureSession.ssRoom = roomLeft s }) <$> (fcSession =<< Map.lookup pk (friends s)))
        case mSession of
          Nothing -> trySessions fs fallback
          Just ss -> do
            (evs, ss') <- runStateT (SecureSession.handlePacket (cookieKey cm) from pkt) ss
            if ss' /= ss || not (null evs)
              then do
                modifyFriend pk $ \f' -> f' { fcSession = Just ss' }
                events <- concat <$> mapM (sessionEvent pk) evs
                -- A handshake from a restarted friend at the same address drops
                -- the stale session; accept the new handshake immediately.
                if any dhtChanged evs
                  then (events ++) <$> fallback
                  else return events
              else trySessions fs fallback
  case kind of
    PacketKind.CookieRequest ->
      [] <$ SecureSession.handleCookieRequest (cookieKey cm) (KeyPair.publicKey $ ourRealKeys cm) (ourDhtKeys cm) from payload
    PacketKind.CryptoHandshake ->
      trySessions candidates $
        if handshakeMode cm /= SecureSession.NoiseOnly
          then handleNewHandshake from payload
          else return []
    PacketKind.NoiseHandshake ->
      trySessions candidates $
        if handshakeMode cm /= SecureSession.LegacyOnly
          then handleNewNoiseHandshake from payload
          else return []
    PacketKind.CookieResponse -> trySessions candidates (return [])
    PacketKind.CryptoData     -> trySessions candidates (return [])
    _                         -> return []

-- | Look up candidate friends for an incoming packet, online sessions first.
-- Packets can arrive from the friend DHT address after leaving a relay or
-- through any shared relay.
sessionsFrom :: NodeInfo -> ConnectionManager -> [FriendConnection]
sessionsFrom from cm = online ++ offline
  where
    (online, offline) = partition fcOnline . filter fromSession
      . mapMaybe (`Map.lookup` friends cm) . Set.toAscList
      $ Map.findWithDefault Set.empty (routeOf from) (routes cm)
    fromSession f = case fcSession f of
      Nothing -> False
      Just ss -> sameLink from (SecureSession.ssPeerNodeInfo ss)
        || (NodeInfo.protocol from == UDP && (NodeInfo.address <$> fcIpPort f) == Just (NodeInfo.address from))
        || (NodeInfo.protocol from == TCP && fcDhtPk f == Just (NodeInfo.publicKey from))

sessionFrom :: NodeInfo -> ConnectionManager -> Maybe FriendConnection
sessionFrom from = listToMaybe . sessionsFrom from

sameLink :: NodeInfo -> NodeInfo -> Bool
sameLink a b =
  NodeInfo.protocol a == NodeInfo.protocol b && NodeInfo.address a == NodeInfo.address b
    && (NodeInfo.protocol a == UDP || NodeInfo.publicKey a == NodeInfo.publicKey b)

allowedCookie :: ConnectionManager -> SecureSession.CookieInner -> Bool
allowedCookie cm ci =
  let realPk = SecureSession.ciSenderRealPk ci
      dhtPk = SecureSession.ciSenderDhtPk ci
  in Map.member realPk (friends cm)
    && realPk /= KeyPair.publicKey (ourRealKeys cm)
    && dhtPk /= KeyPair.publicKey (ourDhtKeys cm)

-- | Handle a friend handshake outside an active session. Like toxcore, a new
-- DHT key means the friend restarted. Replace the existing session or start a
-- new session. If we are still waiting for a handshake, accept this packet.
-- Ignore it for established sessions, because friends send handshakes over all
-- relays and replacing the session would mismatch keys.
handleNewHandshake :: ConnectionMonad m => NodeInfo -> ByteString -> m [ConnectionEvent]
handleNewHandshake from payload = do
  cm <- getConnManager
  opened <- SecureSession.openHandshakeFor (allowedCookie cm) (cookieKey cm) (KeyPair.secretKey $ ourRealKeys cm) payload
  case opened of
    Just oh
      | let peerDhtPk = SecureSession.ohPeerDhtPk oh
      , NodeInfo.protocol from == UDP || NodeInfo.publicKey from == peerDhtPk
      , let dhtNode = from { NodeInfo.publicKey = peerDhtPk }
      , Just f <- Map.lookup (SecureSession.ohPeerRealPk oh) (friends cm) ->
          if fcDhtPk f /= Just peerDhtPk || isNothing (fcSession f)
            then do
              let pk = fcRealPk f
              events <- moveFriend pk dhtNode
              curDht <- getsConn (fcDhtPk <=< Map.lookup pk . friends)
              when (curDht == Just peerDhtPk) $ do
                logInfo $ "Accepting session from " <> pack (show pk) <> " at " <> pack (show dhtNode)
                accepted <- SecureSession.acceptSession (handshakeMode cm) (cookieKey cm) (ourRealKeys cm) (ourDhtKeys cm) dhtNode oh
                forM_ accepted $ \ss -> modifyFriend pk $ \f' -> f'
                  { fcSession = Just ss
                  , fcIpPort = if NodeInfo.protocol from == UDP then Just dhtNode else fcIpPort f'
                  }
              return events
            else if maybe False SecureSession.awaitsHandshake (fcSession f)
              then logInfo ("Taking the handshake of " <> pack (show (fcRealPk f)) <> " into our session")
                >> ([] <$ withSession (fcRealPk f) (SecureSession.adoptHandshake (cookieKey cm) dhtNode oh))
              else return []
    _ -> return []


-- | Like 'handleNewHandshake', but for a Noise initiator packet. A pending
-- session only continues with Noise if it has not fallen back to legacy.
handleNewNoiseHandshake :: ConnectionMonad m => NodeInfo -> ByteString -> m [ConnectionEvent]
handleNewNoiseHandshake from payload = do
  cm <- getConnManager
  now <- Timed.askTime
  case SecureSession.openNoiseInitiationFor (allowedCookie cm) (cookieKey cm) (ourRealKeys cm) now payload of
    Just on
      | let peerDhtPk = SecureSession.onPeerDhtPk on
      , NodeInfo.protocol from == UDP || NodeInfo.publicKey from == peerDhtPk
      , let dhtNode = from { NodeInfo.publicKey = peerDhtPk }
      , Just f <- Map.lookup (SecureSession.onPeerRealPk on) (friends cm) ->
          if fcDhtPk f /= Just peerDhtPk || isNothing (fcSession f)
            then do
              let pk = fcRealPk f
              events <- moveFriend pk dhtNode
              curDht <- getsConn (fcDhtPk <=< Map.lookup pk . friends)
              when (curDht == Just peerDhtPk) $ do
                logInfo $ "Accepting a Noise session from " <> pack (show pk) <> " at " <> pack (show dhtNode)
                accepted <- SecureSession.acceptNoiseSession (handshakeMode cm) (ourRealKeys cm) (ourDhtKeys cm) dhtNode on
                forM_ accepted $ \ss -> modifyFriend pk $ \f' -> f'
                  { fcSession = Just ss
                  , fcIpPort = if NodeInfo.protocol from == UDP then Just dhtNode else fcIpPort f'
                  }
              return events
            else if maybe False (\ss -> SecureSession.awaitsHandshake ss && SecureSession.ssNoise ss) (fcSession f)
              then runSession (fcRealPk f) (SecureSession.adoptNoise dhtNode on)
              else return []
    _ -> return []


-- | Handle an onion event. When the onion discovers a friend DHT key, query the
-- accompanying DHT nodes for the address and add the relays.
handleOnionEvent :: ConnectionMonad m
                 => Onion.OnionEvent -> m [ConnectionEvent]
handleOnionEvent (Onion.FriendRequestReceived pk bytes) = return [FriendRequest pk bytes]
handleOnionEvent (Onion.GroupAnnouncesFound _ _) = return []
handleOnionEvent (Onion.FriendDhtPkFound pk dhtPk nodes) = do
  known <- getsConn (Map.member pk . friends)
  if not known then return [] else do
    events <- setFriendDhtPk pk dhtPk
    curDht <- getsConn (fcDhtPk <=< Map.lookup pk . friends)
    when (curDht == Just dhtPk) $ do
      -- Treat an unchanged key as an update, because the friend is back.
      news "its DHT key from the onion" pk
      let (relays, dhtNodes) = partition ((== TCP) . NodeInfo.protocol) (take Onion.maxSentNodes nodes)
      mapM_ (\node -> DHT.sendNodesRequest $ DHT.RequestInfo node dhtPk) dhtNodes
      mapM_ (addFriendRelay pk) relays
    return events

-- | Add a TCP relay for a friend. If the friend runs the relay directly,
-- connect to the friend address.
addFriendRelay :: ConnectionMonad m => PublicKey -> NodeInfo -> m ()
addFriendRelay pk relay0 = getsConn (Map.lookup pk . friends) >>= mapM_ (\f -> do
  let relay = case (NodeInfo.address relay0, NodeInfo.address <$> fcIpPort f) of
        (SocketAddress host port, Just (SocketAddress friendHost _))
          | HostAddress.isLoopback host, fcDhtPk f == Just (NodeInfo.publicKey relay0) ->
              relay0 { NodeInfo.address = SocketAddress friendHost port }
        _ -> relay0
      other = (/= NodeInfo.publicKey relay) . NodeInfo.publicKey
  modifyFriend pk $ \f' -> f' { fcRelays = take maxStoredRelays $ relay : filter other (fcRelays f') }
  unless (relay `elem` fcRelays f) $ news "a relay it's on" pk
  cm <- getConnManager
  forM_ (fcDhtPk f) $ \dhtPk ->
    unless (otherOnlineHolder cm pk dhtPk) $ Tcp.addPeerRelay dhtPk relay)

decodeNodes :: ByteString -> [NodeInfo]
decodeNodes = either (const []) (\(_, _, nodes) -> nodes) . Get.runGetOrFail NodeInfo.getNodes . LBS.fromStrict
\end{code}

The timeout for when to stop retrying to connect to a friend by creating new
\texttt{net\_crypto} connections when the old one times out in toxcore is the
same as the timeout for DHT peers (122 seconds).  However, it is calculated
from the last time a DHT public key was received for the friend or time the
friend's \texttt{net\_crypto} connection went offline after being online.  The
highest time is used to calculate when the timeout is.  \texttt{net\_crypto}
connections will be recreated (if the connection fails) until this timeout.

\texttt{friend\_connection} sends a list of 3 relays (the same number as the
target number of TCP relay connections in \texttt{TCP\_connections}) to each
connected friend every 5 minutes in toxcore.  Immediately before sending the
relays, they are associated to the current \texttt{net\_crypto->TCP\_connections}
connection.  This facilitates connecting the two friends together using the
relays as the friend who receives the packet will associate the sent relays to
the \texttt{net\_crypto} connection they received it from.  When both sides do
this they will be able to connect to each other using the relays.  The packet
id or first byte of the packet of share relay packets is 0x11.  This is then
followed by some TCP relays stored in packed node format.

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0x11) \\
  variable           & TCP relays in packed node format (see DHT) \\
\end{tabular}

If local IPs are received as part of the packet, the local IP will be replaced
with the IP of the peer that sent the relay.  This is because we assume this is
the best way to attempt to connect to the TCP relay.  If the peer that sent the
relay is using a local IP, then the sent local IP should be used to connect to
the relay.

For all other data packets, are passed by \texttt{friend\_connection} up to the
upper Messenger module.  It also separates lossy and lossless packets from
\texttt{net\_crypto}.

Friend connection takes care of establishing the connection to the friend and
gives the upper messenger layer a simple interface to receive and send
messages, add and remove friends and know if a friend is connected (online) or
not connected (offline).

\begin{code}
-- | Work for a friend. Each part has its own due time.
data ConnectionJob
  = Connect PublicKey -- ^ Without a session.
  | Upkeep PublicKey  -- ^ With one.
  deriving (Eq, Ord, Show)

nextDue :: ConnectionManager -> Maybe Timestamp
nextDue = Schedule.next . connJobs

runDue :: ConnectionMonad m => m [ConnectionEvent]
runDue = do
  now <- Timed.askTime
  (due, waiting) <- getsConn $ Schedule.takeDue now . connJobs
  modifyConn $ \s -> s { connJobs = waiting }
  concat <$> mapM (\case Connect pk -> connect pk; Upkeep pk -> upkeep pk) due

-- | Send directly to the friend DHT node if known; otherwise send through a
-- shared relay.
connect :: ConnectionMonad m => PublicKey -> m [ConnectionEvent]
connect pk = do
  mFriend <- getsConn (Map.lookup pk . friends)
  case mFriend of
    Just f | Nothing <- fcSession f, Just dhtPk <- fcDhtPk f -> do
      dht <- DHT.getDht
      case (DhtState.findNode dhtPk dht <|> fcIpPort f, fcRelays f) of
        (Just node, _)    -> setFriendIpPort pk node >> connectThrough pk dhtPk node
        (Nothing, relay : _) -> connectThrough pk dhtPk (Tcp.peerLink relay dhtPk)
        _                 -> return []
    _ -> return []

upkeep :: ConnectionMonad m => PublicKey -> m [ConnectionEvent]
upkeep pk = getsConn (fcSession <=< Map.lookup pk . friends) >>= \case
  Nothing -> return []
  Just ss -> do
    -- C toxcore only accepts handshakes out of band. The relay must connect us
    -- to the friend first.
    let link = SecureSession.ssPeerNodeInfo ss
    when (NodeInfo.protocol link == TCP) $ Tcp.addPeerOnLink link
    others <- otherLinks pk ss
    now <- Timed.askTime
    let recent = (> now) . (`Time.addTime` Time.seconds 1)
    -- Leave room for a call when sending files, even to somebody else.
    inCall <- getsConn $ any recent . lastLossySent
    otherFiles <- getsConn $ any (recent . snd) . filter ((/= pk) . fst) . lastFilesSent
    room <- getsConn roomLeft
    events <- runSession pk $ do
      modify $ \s -> s
        { SecureSession.ssOtherLinks = others, SecureSession.ssInCall = inCall, SecureSession.ssOtherFiles = otherFiles, SecureSession.ssRoom = room }
      SecureSession.maintainSession
    shareRelays pk
    events' <- pingFriend pk
    return (events ++ events')

-- | Find the other links to the friend. We only send data through relays that
-- connect us. A handshake can also go out of band through a relay.
otherLinks :: ConnectionMonad m => PublicKey -> SecureSessionState -> m [NodeInfo]
otherLinks pk ss = do
  mFriend <- getsConn (Map.lookup pk . friends)
  tcp <- Tcp.getTcpState
  let link = SecureSession.ssPeerNodeInfo ss
      dhtPk = SecureSession.ssPeerDhtPk ss
      (before, after) = break (== link) (Tcp.routedLinks dhtPk tcp)
      routed = drop 1 after ++ before
      connected = map NodeInfo.publicKey (Tcp.confirmedRelays tcp)
      outOfBand = [ Tcp.peerLink relay dhtPk | relay <- maybe [] fcRelays mFriend, NodeInfo.publicKey relay `elem` connected ]
      direct = filter (not . sameLink link) $ maybeToList (fcIpPort =<< mFriend)
  return $ direct ++ routed ++ (if SecureSession.ssStatus ss == SecureSession.Established then [] else filter (/= link) outOfBand)

-- | Timestamp of the last ping or accepted session packet from a friend. Pings
-- can queue behind unread client data.
lastHeard :: FriendConnection -> Maybe Timestamp
lastHeard f = max (fcPingLastRecv f) (SecureSession.ssLastRecv =<< fcSession f)

-- | Next maintenance timestamp for a friend session: session work, ping, relay
-- sharing or timeout.
upkeepDue :: Timestamp -> FriendConnection -> Maybe Timestamp
upkeepDue now f = do
  ss <- fcSession f
  fmap minimum . nonEmpty . catMaybes $ SecureSession.nextDue now ss : concat
    [ [ Just $ pingDue now f
      , (`Time.addTime` friendConnectionTimeout) <$> lastHeard f
      , after shareRelaysInterval (fcRelaysLastSent f)
      ]
    | fcOnline f ]
  where
    after interval = Just . maybe now (`Time.addTime` interval)

pingDue :: Timestamp -> FriendConnection -> Timestamp
pingDue now f = minimum $ after friendPingInterval (fcPingLastSent f) :
  [ after unheardTime $ max (Just unheard) (fcPingLastSent f) | Just unheard <- [SecureSession.unheardSince =<< fcSession f] ]
  where
    after interval = maybe now (`Time.addTime` interval)

connectThrough :: ConnectionMonad m => PublicKey -> PublicKey -> NodeInfo -> m [ConnectionEvent]
connectThrough pk dhtPk link = do
  cm <- getConnManager
  mSs <- SecureSession.initSession (handshakeMode cm) (ourRealKeys cm) pk (ourDhtKeys cm) dhtPk link
  case mSs of
    Nothing -> return []
    Just ss -> do
      logInfo $ "Connecting to " <> pack (show pk) <> " at " <> pack (show link)
      modifyFriend pk $ \f -> f { fcSession = Just ss }
      runSession pk SecureSession.maintainSession

-- | Tell an online friend our relays, and get routed to us on them. If we have
-- none yet, this waits for 'relaysUp'.
shareRelays :: ConnectionMonad m => PublicKey -> m ()
shareRelays pk = do
  now <- Timed.askTime
  mFriend <- getsConn (Map.lookup pk . friends)
  relays <- take maxSharedRelays <$> Tcp.connectedRelays
  case mFriend of
    Just f | fcOnline f, Time.due now shareRelaysInterval (fcRelaysLastSent f) -> do
      unless (null relays) $ do
        mapM_ (addFriendRelay pk) relays
        void . sendFriendData pk . LBS.toStrict . Put.runPut $ Put.putWord8 packetIdShareRelays >> mapM_ Binary.put relays
      modifyFriend pk $ \f' -> f' { fcRelaysLastSent = Just now }
    _ -> return ()

-- | We have relays now, so online friends hear of them at once. After an
-- outage, we can also reach friends through them.
relaysUp :: ConnectionMonad m => m ()
relaysUp = do
  weAreBack
  getsConn (Map.keys . Map.filter fcOnline . friends) >>= mapM_ (\pk -> modifyFriend pk $ \f -> f { fcRelaysLastSent = Nothing })

-- | Send the packets that wait for a busy relay. The friend who had to wait longest
-- comes first.
sendHeldBack :: ConnectionMonad m => m ()
sendHeldBack = modifyConn $ \s -> s { connJobs = foldr continue (connJobs s) (Map.toList $ friends s) }
  where
    continue (pk, f) = case fcSession f of
      Just ss | SecureSession.heldBack ss, Just sent <- SecureSession.ssLastTcpSent ss -> Schedule.at sent (Upkeep pk)
      _ -> id

-- | Send a ping when due or end the session after a timeout.
pingFriend :: ConnectionMonad m => PublicKey -> m [ConnectionEvent]
pingFriend pk = do
  now <- Timed.askTime
  mFriend <- getsConn (Map.lookup pk . friends)
  case mFriend of
    Just f | fcOnline f -> do
      if maybe False (\t -> Time.addTime t friendConnectionTimeout <= now) (lastHeard f)
      then do
        killSession TimedOut pk
      else do
        when (pingDue now f <= now) $ do
          _ <- withSession pk SecureSession.askRelays
          let alive = BS.singleton packetIdAlive
          sent <- sendFriendDataNumbered pk alive
          modifyFriend pk $ \f' -> f' { fcPingLastSent = Just now }
          forM_ sent $ \num ->
            -- For a relayed session, also send the packet to the direct
            -- address. A lost direct probe will not stall delivery.
            case (NodeInfo.protocol . SecureSession.ssPeerNodeInfo <$> fcSession f, fcIpPort f) of
              (Just TCP, Just node) -> void $ withSession pk (SecureSession.sendDataPacketTo node num alive)
              _ -> return ()
        return []
    _ -> return []
\end{code}
