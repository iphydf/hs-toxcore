{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE OverloadedStrings          #-}
{-# LANGUAGE StrictData                 #-}
module Tox.Application.State where

import           Control.Monad                      (forM_, when, (<$!>))
import           Control.Monad.State.Strict         (MonadState (..), State,
                                                     modify, runState)
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Put                    as Put
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Map                           (Map)
import qualified Data.Map.Strict                    as Map
import           Data.Maybe                         (fromMaybe)
import           Data.Text                          (Text, pack)
import           Data.Word                          (Word64)

import qualified Tox.Chat.Conference                as Conference
import qualified Tox.Chat.GroupChat                 as Group
import           Tox.Core.Log                       (LogLevel, MonadLog (..),
                                                     logDebug)
import           Tox.Core.Time                      (Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import           Tox.Crypto.Core.Generator          (Generator, newGenerator,
                                                     takeBytes)
import           Tox.Crypto.Core.Key                (PublicKey)
import           Tox.Crypto.Core.Keyed              (KeyRing, Keyed (..),
                                                     combinedKey, emptyKeyRing)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..),
                                                     randomKey, randomWord32)
import qualified Tox.DHT.DhtState                   as DhtState
import           Tox.DHT.DhtState                   (DhtState)
import qualified Tox.DHT.Nat                        as Nat
import           Tox.DHT.Operation                  (DhtNodeMonad (..), initDht)
import qualified Tox.Messenger                      as Messenger
import           Tox.Messenger                      (Messenger)
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.Networked         (Networked (..))
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Network.TCP.Pools              as Pools
import qualified Tox.Network.TCP.Server             as Server
import qualified Tox.Onion.Operation                as Onion
import           Tox.Onion.Operation                (OnionState)
import           Tox.Persistence                    (Section)
import qualified Tox.Session.Connection             as Connection
import           Tox.Session.Connection             (ConnectionManager)

data GlobalState = GlobalState
  { dhtState     :: DhtState
  , onionState   :: OnionState
  , connManager  :: ConnectionManager
  , messenger    :: Messenger
  , udpEnabled   :: Bool
  , udpIpv6      :: Bool
  , tcpState     :: Tcp.TcpState
  , tcpServer    :: Server.TcpServer
  , conferences  :: Conference.Conferences
  , groupChats   :: Group.Groups
  , otherSaved   :: [Section] -- ^ The sections of our save data that we don't know.
  , relayPools   :: Pools.Pools -- ^ Those of groups, by chat ID.
  , friendLinks  :: Map PublicKey TransportProtocol -- ^ Last connection type we reported for each online friend.
  , stepTime     :: Timestamp -- ^ Read once per input, so a step sees one time.
  , stepUnixTime :: Word64    -- ^ Wall clock seconds, read with 'stepTime'.
  , clientRoom   :: Int
    -- ^ Remaining client event capacity. When zero, defer retransmitted peer
    -- data. Read with 'stepTime'.
  , counted      :: Map Traffic.Counted Traffic.Count
    -- ^ Core traffic counters for relayed packets and onion requests by
    -- purpose.
  , outbox       :: [Output] -- ^ What the step wants done, newest first, for 'takeOutbox'.
  , clientQueued :: Map Server.ClientId Int
    -- ^ Number of unwritten bytes per client of our relay.
  , relaySockets :: Map (RelayOwner, PublicKey) RelaySocket
  , nextSocket   :: Int
  , generator    :: Generator -- ^ All our randomness after the start.
  , keyRing      :: KeyRing
  }

data RelaySocket = RelaySocket
  { socketId     :: Int
    -- ^ This tells us which inputs are stale.
  , socketQueued :: Int
    -- ^ Number of sent bytes that the shell hasn't reported as written.
  }

data Output
  = SendUdp SocketAddress BS.ByteString
  | RelayConnect RelayOwner NodeInfo Int -- ^ With the socket's number.
  | RelaySend RelayOwner PublicKey Int BS.ByteString -- ^ On that socket.
  | RelayClose RelayOwner PublicKey
  | ClientSend Server.ClientId BS.ByteString
  | ClientClose Server.ClientId
  | Log LogLevel ~Text -- ^ Made only if the client's logger reads it.
  | Reply (IO ()) -- ^ An API call's result, once what it asked for is done.

-- | 'Nothing' for our own relays, or the chat ID of a group.
type RelayOwner = Maybe Pools.Owner

initState :: MonadRandomBytes m => Timestamp -> KeyPair -> KeyPair -> m GlobalState
initState now dhtKeys realKeys = do
  random <- randomBytes 32
  cKey <- randomKey
  nospam <- randomWord32
  onion <- Onion.initState realKeys
  dht <- initDht now dhtKeys
  return GlobalState
    { dhtState    = dht
    , onionState  = onion
    , connManager = Connection.initManager realKeys dhtKeys cKey
    , messenger   = Messenger.initMessenger nospam
    , udpEnabled  = True
    , udpIpv6     = False
    , tcpState    = Tcp.emptyTcpState
    , tcpServer   = Server.newTcpServer dhtKeys
    , conferences = Conference.emptyConferences
    , groupChats  = Group.emptyGroups
    , otherSaved  = []
    , relayPools  = Pools.emptyPools
    , friendLinks = Map.empty
    , stepTime    = now
    , stepUnixTime = 0
    , clientRoom  = 0
    , counted     = Map.empty
    , outbox      = []
    , clientQueued = Map.empty
    , relaySockets = Map.empty
    , nextSocket  = 0
    , generator   = fromMaybe (error "32 bytes make a key") (newGenerator random)
    , keyRing     = emptyKeyRing
    }

-- | A step. It reads and writes only the state, so the same state and input
-- always give the same result.
newtype App a = App (State GlobalState a)
    deriving (Functor, Applicative, Monad)

runApp :: App a -> GlobalState -> (a, GlobalState)
runApp (App m) = runState m

-- | We evaluate each new state, so a step doesn't pile up thunks of the
-- ones before.
instance MonadState GlobalState App where
    state f = App . state $ \s -> case f s of (a, s') -> s' `seq` (a, s')

instance MonadRandomBytes App where
    randomBytes n = state $ \gs -> (\g -> gs { generator = g }) <$> takeBytes n (generator gs)

-- | Per-wakeup context read once by the shell for subsequent steps.
data Context = Context
  { ctxTime     :: Timestamp
  , ctxUnixTime :: Word64
  , ctxRoom     :: Int
  }

-- | Take away the room that these events use, for the next step in the same
-- wake-up.
afterEvents :: [a] -> Context -> Context
afterEvents events ctx = ctx { ctxRoom = ctxRoom ctx - length events }

setContext :: Context -> App ()
setContext (Context now unixNow room) = modify $ \gs ->
    gs { stepTime = now, stepUnixTime = unixNow, clientRoom = room }

-- | Strict version of mtl 'gets' to avoid retaining the full state.
gets :: MonadState s m => (s -> a) -> m a
gets f = f <$!> get

instance Timed App where
    askTime = gets stepTime

instance MonadLog App where
    logAt level = output . Log level

instance Keyed App where
    getCombinedKey sk pk = state $ \gs -> (\ring -> gs { keyRing = ring }) <$> combinedKey sk pk (keyRing gs)

instance DhtNodeMonad App where
    getDhtState = gets dhtState
    putDhtState s = modify $ \gs -> gs { dhtState = s }
    nodeAnswered = Connection.dhtNodeFound
    relayWorks = not . null <$> Tcp.connectedRelays

instance Onion.OnionNodeMonad App where
    getOnionState = gets onionState
    putOnionState s = modify $ \gs -> gs { onionState = s }
    getDhtKeyPair = gets (DhtState.dhtKeyPair . dhtState)
    getUnixTime = gets stepUnixTime
    getCloseNodes n key = gets (DhtState.takeClosestNodesTo n key . dhtState)
    getCloseNodesFor from n key = gets (DhtState.takeClosestNodesFor from n key . dhtState)
    getPathNodes = gets (DhtState.scatteredNodes . dhtState)
    getTcpRelays = Tcp.connectedRelays
    getTcpRelaysFor = Tcp.relaysFor
    sendOnionViaRelay = Tcp.sendOnionRequest
    sendToTcpClient = Server.sendOnionResponse
    sendDhtRequest to plain = Nat.dhtRequest to plain >>= maybe (return 0) (Nat.routeToFriend to)
    countRequest purpose = countTraffic (Traffic.Requests purpose)
    friendHeld = Messenger.friendReachable

output :: Output -> App ()
output o = modify $ \gs -> gs { outbox = o : outbox gs }

-- | Drain queued outputs in request order.
takeOutbox :: App [Output]
takeOutbox = state $ \gs -> (reverse (outbox gs), gs { outbox = [] })

-- | Supersede any existing relay socket.
relayConnect :: RelayOwner -> NodeInfo -> App ()
relayConnect owner relay = do
    relayGone owner (publicKey relay)
    socket <- gets nextSocket
    modify $ \gs -> gs { nextSocket = socket + 1
                       , relaySockets = Map.insert (owner, publicKey relay) (RelaySocket socket 0) (relaySockets gs) }
    output (RelayConnect owner relay socket)

relaySend :: RelayOwner -> PublicKey -> BS.ByteString -> App ()
relaySend owner pk bytes = gets (Map.lookup (owner, pk) . relaySockets) >>= mapM_ (\socket -> do
    relayWritten owner pk (negate (BS.length bytes))
    output (RelaySend owner pk (socketId socket) bytes))

relayClose :: RelayOwner -> PublicKey -> App ()
relayClose owner pk = relayGone owner pk >> output (RelayClose owner pk)

-- | Mark the relay socket closed or closing.
relayGone :: RelayOwner -> PublicKey -> App ()
relayGone owner pk = modify $ \gs -> gs { relaySockets = Map.delete (owner, pk) (relaySockets gs) }

currentSocket :: RelayOwner -> PublicKey -> Int -> App Bool
currentSocket owner pk socket = gets $ (== Just socket) . fmap socketId . Map.lookup (owner, pk) . relaySockets

relayQueue :: RelayOwner -> PublicKey -> App Int
relayQueue owner pk = gets $ maybe 0 socketQueued . Map.lookup (owner, pk) . relaySockets

-- | Called when the system has taken this many of our bytes.
relayWritten :: RelayOwner -> PublicKey -> Int -> App ()
relayWritten owner pk n = modify $ \gs -> gs
    { relaySockets = Map.adjust (\s -> s { socketQueued = socketQueued s - n }) (owner, pk) (relaySockets gs) }

-- | We drop data for a client of our relay if this many bytes wait. The queue has to
-- hold everything that arrives before the writer gets its turn. With 'maxLinkQueue',
-- files are 30 times slower.
maxClientQueue :: Int
maxClientQueue = 262144

clientWritten :: Server.ClientId -> Int -> App ()
clientWritten client n = modify $ \gs -> gs { clientQueued = Map.adjust (subtract n) client (clientQueued gs) }

clientGone :: Server.ClientId -> App ()
clientGone client = modify $ \gs -> gs { clientQueued = Map.delete client (clientQueued gs) }

instance Tcp.TcpNetworked App where
    tcpConnect = relayConnect Nothing
    tcpSend = relaySend Nothing
    tcpClose = relayClose Nothing
    tcpQueue = relayQueue Nothing

instance Tcp.TcpMonad App where
    getTcpState = gets tcpState
    putTcpState s = modify $ \gs -> gs { tcpState = s }
    getTcpDhtKeys = gets (DhtState.dhtKeyPair . dhtState)

instance Server.TcpServerMonad App where
    getTcpServer = gets tcpServer
    putTcpServer s = modify $ \gs -> gs { tcpServer = s }
    serverSend client bytes = do
      modify $ \gs -> gs { clientQueued = Map.insertWith (+) client (BS.length bytes) (clientQueued gs) }
      output (ClientSend client bytes)
    serverClose client = clientGone client >> output (ClientClose client)
    serverBusy client = gets (maybe False (> maxClientQueue) . Map.lookup client . clientQueued)

instance Connection.ConnectionMonad App where
    getConnManager = gets connManager
    putConnManager s = modify $ \gs -> gs { connManager = s }

instance Messenger.MessengerMonad App where
    getMessenger = gets messenger
    putMessenger s = modify $ \gs -> gs { messenger = s }

instance Conference.ConferenceMonad App where
    getConferences = gets conferences
    putConferences s = modify $ \gs -> gs { conferences = s }
    isFriend = messengerFriend
    friendOnline = Messenger.isFriendOnline
    selfName = Messenger.getsMessenger Messenger.selfName

instance Group.GroupMonad App where
    getGroups = gets groupChats
    putGroups s = modify $ \gs -> gs { groupChats = s }
    groupUdp = gets udpEnabled
    ourRealKey = Connection.getsConn (KeyPair.publicKey . Connection.ourRealKeys)
    isFriend = messengerFriend
    onlineFriends = gets $ \gs ->
        [ pk
        | (pk, fc) <- Map.toList (Connection.friends (connManager gs))
        , Connection.fcOnline fc
        , Map.member pk (Messenger.messengerFriends (messenger gs))
        ]
    friendAddress friend = Connection.getsConn $ \cm ->
        address <$> (Map.lookup friend (Connection.friends cm) >>= Connection.fcIpPort)
    sendToFriend = Connection.sendFriendData

messengerFriend :: PublicKey -> App Bool
messengerFriend pk = Messenger.getsMessenger (Map.member pk . Messenger.messengerFriends)

instance Pools.PoolsMonad App where
    getPools = gets relayPools
    putPools ps = modify $ \gs -> gs { relayPools = ps }
    poolConnect = relayConnect . Just
    poolSend = relaySend . Just
    poolQueue = relayQueue . Just
    poolClose = relayClose . Just

instance Networked App where
    linkQueue ni = if protocol ni == TCP then Tcp.peerQueue ni else return 0
    sendPacket ni packet = do
        ipv6 <- gets udpIpv6
        udp <- gets ((&& (ipv6 || not (isIpv6 $ address ni))) . udpEnabled)
        let bs = LBS.toStrict $ Put.runPut $ do
                Binary.put (packetKind packet)
                Binary.put (packetPayload packet)
        logDebug $ "Sending packet to " <> pack (show $ address ni) <> ": " <> pack (show $ packetKind packet)
          <> " (" <> pack (show $ BS.length bs) <> " bytes)"
        if protocol ni == TCP
            then Tcp.sendToPeer ni bs >>= (`when` forM_ (BS.uncons bs) (\(kind, _) ->
                countTraffic (Traffic.Packets Traffic.Sent Traffic.Relay kind) (BS.length bs)))
            else when udp $ output (SendUdp (address ni) bs)

-- | Record internal core traffic hidden from the shell.
countTraffic :: Traffic.Counted -> Int -> App ()
countTraffic what bytes = modify $ \gs ->
    gs { counted = Map.insertWith Traffic.addCount what (Traffic.Count 1 (fromIntegral bytes)) (counted gs) }

isIpv6 :: SocketAddress -> Bool
isIpv6 (SocketAddress (IPv6 _) _) = True
isIpv6 _                          = False
