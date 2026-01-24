\chapter{TCP connections}

\texttt{TCP\_connections} takes care of handling multiple TCP client instances
to establish a reliable connection via TCP relays to a friend.  Connecting to a
friend with only one relay would not be very reliable, so
\texttt{TCP\_connections} provides the level of abstraction needed to manage
multiple relays.  For example, it ensures that if a relay goes down, the
connection to the peer will not be impacted.  This is done by connecting to the
other peer with more than one relay.

\texttt{TCP\_connections} is above \href{#tcp-client}{\texttt{TCP client}} and
below \texttt{net\_crypto}.

A TCP connection in \texttt{TCP\_connections} is defined as a connection to a
peer though one or more TCP relays.  To connect to another peer with
\texttt{TCP\_connections}, a connection in \texttt{TCP\_connections} to the peer
with DHT public key X will be created.  Some TCP relays which we know the peer
is connected to will then be associated with that peer.  If the peer isn't
connected directly yet, these relays will be the ones that the peer has sent to
us via the onion module.  The peer will also send some relays it is directly
connected to once a connection is established, however, this is done by another
module.

\begin{code}
{-# LANGUAGE FlexibleContexts  #-}
{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
module Tox.Network.TCP.Connections where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM_, unless, when)
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import           Data.List                          (find, partition)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (isJust, listToMaybe,
                                                     mapMaybe, maybeToList)
import           Data.Text                          (pack)

import           Tox.Core.Log                       (MonadLog, logInfo)
import qualified Tox.Core.Schedule                  as Schedule
import           Tox.Core.Schedule                  (Schedule)
import           Tox.Core.Size                      (Size (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import           Tox.Crypto.Core.Key                (PublicKey)
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..),
                                                     randomInt, randomNonce,
                                                     randomWord64)
import qualified Tox.Network.Core.HostAddress       as HostAddress
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Client             as Client
import           Tox.Network.TCP.Client             (RelayConnection,
                                                     RelayEvent (..))

-- | TCP connections to relays, by the public key of the relay. Received bytes
-- are passed to 'handleRelayBytes', and closed connections to 'relayClosed'.
class Monad m => TcpNetworked m where
  tcpConnect :: NodeInfo -> m ()
  tcpSend    :: PublicKey -> ByteString -> m ()
  tcpClose   :: PublicKey -> m ()
  -- | Get the number of bytes that wait on the connection.
  tcpQueue   :: PublicKey -> m Int
  tcpQueue _ = return 0

class (TcpNetworked m, Timed m, MonadRandomBytes m, MonadLog m) => TcpMonad m where
  getTcpState  :: m TcpState
  putTcpState  :: TcpState -> m ()
  getTcpDhtKeys :: m KeyPair

data TcpState = TcpState
  { tsWanted    :: Map PublicKey NodeInfo        -- ^ Relays we want to stay connected to.
  , tsRelays    :: Map PublicKey RelayConnection
  , tsPeers     :: Map PublicKey [NodeInfo]      -- ^ Relays to route each peer on, newest first.
  , tsAttempts  :: Map PublicKey Timestamp
  , tsJobs      :: Schedule PublicKey            -- ^ When each relay next needs us.
  , tsAllowLan  :: Bool                          -- ^ Allow peer-supplied LAN unicast relays.
  , tsMaxRelays :: Int                           -- ^ Cap on open relay connections in this state.
  }

-- | Relays a peer may be routed on, as in toxcore. We drop older ones.
maxPeerRelays, maxRelays, maxPeers :: Int
maxPeerRelays = 6
maxRelays     = 64
maxPeers      = 1024

-- | Timeout for relay handshakes and retry backoff duration.
connectTimeout :: TimeDiff
connectTimeout = Time.seconds 10

-- | A peer can name any number of relays. We only try 'maxPeerRelays' new ones in this
-- time. Otherwise, it could make us connect to one address after the other.
newRelaysInterval :: TimeDiff
newRelaysInterval = Time.seconds 1

-- | Without any relay, we try again after this time if a peer is silent.
retryTime :: TimeDiff
retryTime = Time.seconds 2

data TcpEvent
  = TcpPacket NodeInfo ByteString
    -- ^ Peer payload received through a TCP relay on this link.
  | TcpOnionResponse ByteString
  | TcpPeerOnline NodeInfo
    -- ^ The relay now connects us to the peer on this link.
  deriving (Eq, Show)

emptyTcpState :: TcpState
emptyTcpState = TcpState Map.empty Map.empty Map.empty Map.empty Schedule.empty False maxRelays

modifyTcp :: TcpMonad m => (TcpState -> TcpState) -> m ()
modifyTcp f = getTcpState >>= putTcpState . f

peerLink :: NodeInfo -> PublicKey -> NodeInfo
peerLink relay = NodeInfo TCP (NodeInfo.address relay)

relayFor :: NodeInfo -> TcpState -> Maybe RelayConnection
relayFor link s = find Client.isConfirmed matching <|> find (const True) matching
  where
    matching = filter ((== NodeInfo.address link) . NodeInfo.address . Client.rcRelay) (Map.elems $ tsRelays s)
\end{code}

\texttt{TCP\_connections} has a list of all relays it is connected to.  It tries
to keep the number of relays it is connected to as small as possible in order
to minimize load on relays and lower bandwidth usage for the client.  The
desired number of TCP relay connections per peer is set to 3 in toxcore with
the maximum number set to 6.  The reason for these numbers is that 1 would mean
no backup relays and 2 would mean only 1 backup.  To be sure that the
connection is reliable 3 seems to be a reasonable lower bound.  The maximum
number of 6 is the maximum number of relays that can be tied to each peer.  If
2 peers are connected each to the same 6+ relays and they both need to be
connected to that amount of relays because of other friends this is where this
maximum comes into play.  There is no reason why this number is 6 but in
toxcore it has to be at least double than the desired number (3) because the
code assumes this.

If necessary, \texttt{TCP\_connections} will connect to TCP relays to use them
to send onion packets.  This is only done if there is no UDP connection to the
network.  When there is a UDP connection, packets are sent with UDP only
because sending them with TCP relays can be less reliable.  It is also
important that we are connected at all times to some relays as these relays
will be used by TCP only peers to initiate a connection to us.

In toxcore, each client is connected to 3 relays even if there are no TCP peers
and the onion is not needed.  It might be optimal to only connect to these
relays when toxcore is initializing as this is the only time when peers will
connect to us via TCP relays we are connected to.  Due to how the onion works,
after the initialization phase, where each peer is searched in the onion and
then if they are found the info required to connect back (DHT pk, TCP relays)
is sent to them, there should be no more peers connecting to us via TCP relays.
This may be a way to further reduce load on TCP relays, however, more research
is needed before it is implemented.

\begin{code}
-- | As TCP nodes.
connectedRelays :: TcpMonad m => m [NodeInfo]
connectedRelays = confirmedRelays <$> getTcpState

-- | Get our relays for a peer with this DHT key. The peer may not reach all of them.
-- Start with the newest one that we got from the peer. The others take turns.
relaysFor :: TcpMonad m => Maybe PublicKey -> m [NodeInfo]
relaysFor peer = do
  s <- getTcpState
  let relays = confirmedRelays s
      theirs = maybe [] (\pk -> Map.findWithDefault [] pk (tsPeers s)) peer
      shared = take 1 [ relay | r <- theirs, relay <- relays, NodeInfo.publicKey relay == NodeInfo.publicKey r ]
      others = filter (`notElem` shared) relays
  turn <- randomInt (length others)
  let (before, after) = splitAt turn others
  return $ shared ++ after ++ before

confirmedRelays :: TcpState -> [NodeInfo]
confirmedRelays s = [ (Client.rcRelay rc) { protocol = TCP } | rc <- Map.elems (tsRelays s), Client.isConfirmed rc ]

addRelay :: TcpMonad m => NodeInfo -> m ()
addRelay relay = do
  let pk = NodeInfo.publicKey relay
  modifyTcp $ \s -> s { tsWanted = Map.insert pk relay (tsWanted s) }
  open <- Map.member pk . tsRelays <$> getTcpState
  unless open $ connectRelay relay

connectRelay :: TcpMonad m => NodeInfo -> m ()
connectRelay relay = do
  let pk = NodeInfo.publicKey relay
  now <- askTime
  s <- getTcpState
  if not (Map.member pk (tsRelays s) || Map.size (tsRelays s) < tsMaxRelays s)
    then do
      -- Record the attempt so 'runDue' waits instead of retrying immediately.
      modifyTcp $ \s' -> s' { tsAttempts = Map.insert pk now (tsAttempts s') }
      reschedule pk
    else do
      dhtKeys <- getTcpDhtKeys
      tempKeys <- newKeyPair
      sentNonce <- randomNonce
      handshakeNonce <- randomNonce
      case Client.newRelayConnection dhtKeys tempKeys sentNonce handshakeNonce relay of
        Nothing -> do
          modifyTcp $ \s' -> s'
            { tsWanted = Map.delete pk (tsWanted s')
            , tsPeers = Map.map (filter ((/= pk) . NodeInfo.publicKey)) (tsPeers s')
            , tsAttempts = Map.delete pk (tsAttempts s')
            }
          reschedule pk
        Just (rc, handshake) -> do
          modifyTcp $ \s' -> s'
            { tsAttempts = Map.insert pk now (tsAttempts s')
            , tsRelays = Map.insert pk rc (tsRelays s')
            }
          reschedule pk
          logInfo $ "Connecting to TCP relay " <> pack (show relay)
          tcpConnect relay
          tcpSend pk handshake

addPeerRelay :: TcpMonad m => PublicKey -> NodeInfo -> m ()
addPeerRelay peer relay0 = do
  let relayPk = NodeInfo.publicKey relay0
  s <- getTcpState
  now <- askTime
  let knownRelay = Map.lookup relayPk (tsWanted s) <|> (Client.rcRelay <$> Map.lookup relayPk (tsRelays s))
      SocketAddress.SocketAddress host _ = NodeInfo.address relay0
      -- We can't reach the loopback or link-local addresses of a peer.
      isForUs = not (HostAddress.isLoopback host || HostAddress.isLinkLocal host)
      mRelay = if isForUs && SocketAddress.isRoutable (tsAllowLan s) (NodeInfo.address relay0)
                 then Just relay0
                 else knownRelay
      peerRoom = Map.member peer (tsPeers s) || Map.size (tsPeers s) < maxPeers
  when (NodeInfo.protocol relay0 == TCP && peerRoom) $ forM_ mRelay $ \relay -> do
    let known = filter ((/= relayPk) . NodeInfo.publicKey) $ Map.findWithDefault [] peer (tsPeers s)
        isConf r = maybe False Client.isConfirmed (Map.lookup (NodeInfo.publicKey r) (tsRelays s))
        isOld r = Time.due now newRelaysInterval (Map.lookup (NodeInfo.publicKey r) (tsAttempts s))
        (conf, other) = partition isConf known
        (old, trying) = partition isOld other
        kept = if isConf relay || length (conf ++ trying) < maxPeerRelays
                 then take maxPeerRelays (relay : conf ++ trying ++ old)
                 else take maxPeerRelays (conf ++ trying)
    modifyTcp $ \s' -> s' { tsPeers = Map.insert peer kept (tsPeers s') }
    when (any ((== relayPk) . NodeInfo.publicKey) kept) $ do
      s' <- getTcpState
      case Map.lookup relayPk (tsRelays s') of
        Nothing -> when (Time.due now connectTimeout (Map.lookup relayPk (tsAttempts s'))) $
          connectRelay relay
        Just rc -> when (Client.isConfirmed rc && not (Client.hasRoute peer rc)) $
          sendToRelay relayPk (Client.routingRequest peer)
    dropUnused

addPeerOnLink :: TcpMonad m => NodeInfo -> m ()
addPeerOnLink link = do
  s <- getTcpState
  forM_ (relayFor link s) $ \rc -> do
    let relayPk = NodeInfo.publicKey (Client.rcRelay rc)
        known = maybe False (any ((== relayPk) . NodeInfo.publicKey)) $ Map.lookup (NodeInfo.publicKey link) (tsPeers s)
    unless known $ addPeerRelay (NodeInfo.publicKey link) (Client.rcRelay rc)

removePeer :: TcpMonad m => PublicKey -> m ()
removePeer peer = do
  s <- getTcpState
  let collect rpk rc (acc, ds) =
        let (ids, rc') = Client.dropPeerRoutes peer rc
        in (Map.insert rpk rc' acc, [ (rpk, i) | i <- ids ] ++ ds)
      (relays', drops) = Map.foldrWithKey collect (Map.empty, []) (tsRelays s)
  putTcpState s { tsPeers = Map.delete peer (tsPeers s), tsRelays = relays' }
  forM_ drops $ \(rpk, routeId) ->
    sendToRelay rpk (BS.pack [Client.packetDisconnectNotification, routeId])
  dropUnused

-- | Return all desired relays for self and peers.
wantedRelays :: TcpState -> Map PublicKey NodeInfo
wantedRelays s =
  Map.union (tsWanted s) $ Map.fromList [ (NodeInfo.publicKey r, r) | rs <- Map.elems (tsPeers s), r <- rs ]

dropUnused :: TcpMonad m => m ()
dropUnused = do
  s <- getTcpState
  let wanted = wantedRelays s
  mapM_ relayClosed [ pk | pk <- Map.keys (tsRelays s), Map.notMember pk wanted ]
  modifyTcp $ \s' -> s' { tsAttempts = Map.intersection (tsAttempts s') wanted }
\end{code}

\texttt{TCP\_connections} picks one relay and uses only it for sending data to
the other peer.  The reason for not picking a random connected relay for each
packet is that it severely deteriorates the quality of the link between two
peers and makes performance of lossy video and audio transmissions really poor.
For this reason, one relay is picked and used to send all data.  If for any
reason no more data can be sent through that relay, the next relay is used.
This may happen if the TCP socket is full and so the relay should not
necessarily be dropped if this occurs.  Relays are only dropped if they time
out or if they become useless (if the relay is one too many or is no longer
being used to relay data to any peers).

\begin{code}
sendToRelay :: TcpMonad m => PublicKey -> ByteString -> m ()
sendToRelay relayPk bytes = do
  s <- getTcpState
  forM_ (Map.lookup relayPk (tsRelays s) >>= Client.encodePacket bytes) $ \(frame, rc) -> do
    putTcpState s { tsRelays = Map.insert relayPk rc (tsRelays s) }
    tcpSend relayPk frame

-- | Send via a routed relay to the peer or fall back to out-of-band delivery on
-- the link relay. Return whether a route existed.
sendToPeer :: TcpMonad m => NodeInfo -> ByteString -> m Bool
sendToPeer link = sendOn (peerRoutes link) (NodeInfo.publicKey link)

-- | A relay for a peer and whether delivery is routed or out of band.
type Route = (PublicKey, Bool)

-- | Send on the first route that can carry the packet. Relays take less data out of band.
sendOn :: TcpMonad m => (TcpState -> [Route]) -> PublicKey -> ByteString -> m Bool
sendOn routes peer bytes = do
  s <- getTcpState
  let packetOn (relayPk, True)  = Map.lookup relayPk (tsRelays s) >>= Client.routeData peer bytes
      packetOn (_, False)       = Client.oobSend peer bytes
      frame = listToMaybe [ (relayPk, packet) | route@(relayPk, _) <- routes s, Just packet <- [packetOn route] ]
  mapM_ (uncurry sendToRelay) frame
  return $ isJust frame

-- | Get the longer queue of the first route and the first one for big packets.
queueOn :: TcpMonad m => (TcpState -> [Route]) -> m Int
queueOn routes = getTcpState >>= fmap (maximum . (0 :)) . mapM (tcpQueue . fst) . used . routes
  where used rs = take 1 rs ++ take 1 (filter snd rs)

-- | Prefer the relay of the link over others that connect us. If we never asked it for
-- the peer, we know the link because the peer contacted us there. Other relays can lie.
peerRoutes :: NodeInfo -> TcpState -> [Route]
peerRoutes link s =
  map (through True) here ++ map (through False) (filter isContact atLink) ++ map (through True) elsewhere ++ map (through False) atLink
  where
    peer = NodeInfo.publicKey link
    atLink = maybeToList (relayFor link s)
    (here, elsewhere) = partition ((== NodeInfo.address link) . NodeInfo.address . Client.rcRelay) (routedOn peer s)
    isContact rc = Client.isConfirmed rc && not (Client.hasRoute peer rc)
    through isRouted rc = (NodeInfo.publicKey (Client.rcRelay rc), isRouted)

-- | The relays that connect us to the peer.
routedOn :: PublicKey -> TcpState -> [RelayConnection]
routedOn peer = filter (isJust . Client.routeData peer BS.empty) . Map.elems . tsRelays

-- | The links to the peer through all relays that connect us.
routedLinks :: PublicKey -> TcpState -> [NodeInfo]
routedLinks peer = map ((`peerLink` peer) . Client.rcRelay) . routedOn peer

peerQueue :: TcpMonad m => NodeInfo -> m Int
peerQueue = queueOn . peerRoutes

-- | Send on a relay that connected us to the peer, or else out of band through
-- the first of the given relays we're on. Returns 'False' if neither works.
sendToKey :: TcpMonad m => PublicKey -> [PublicKey] -> ByteString -> m Bool
sendToKey peer relays = sendOn (keyRoutes peer relays) peer

-- | Get the number of bytes that wait on the relay for 'sendToKey'.
keyQueue :: TcpMonad m => PublicKey -> [PublicKey] -> m Int
keyQueue peer = queueOn . keyRoutes peer

keyRoutes :: PublicKey -> [PublicKey] -> TcpState -> [Route]
keyRoutes peer relays s =
  [ (NodeInfo.publicKey (Client.rcRelay rc), True) | rc <- routedOn peer s ] ++
  [ (relayPk, False) | relayPk <- relays, maybe False Client.isConfirmed (Map.lookup relayPk $ tsRelays s) ]

-- | Use the relay as first onion hop.
sendOnionRequest :: TcpMonad m => NodeInfo -> ByteString -> m ()
sendOnionRequest relay = sendToRelay (NodeInfo.publicKey relay) . Client.onionRequest
\end{code}

\texttt{TCP\_connections} in toxcore also contains a mechanism to make
connections go to sleep.  TCP connections to other peers may be put to sleep if
the connection to the peer establishes itself with UDP after the connection is
established with TCP.  UDP is the method preferred by \texttt{net\_crypto} to
communicate with other peers.  In order to keep track of the relays which were
used to connect with the other peer in case the UDP connection fails, they are
saved by \texttt{TCP\_connections} when the connection is put to sleep.  Any
relays which were only used by this redundant connection are saved then
disconnected from.  If the connection is awakened, the relays are reconnected
to and the connection is reestablished.  Putting a connection to sleep is the
same as saving all the relays used by the connection and removing the
connection.  Awakening the connection is the same as creating a new connection
with the same parameters and restoring all the relays.

A method to detect potentially dysfunctional relays that try to disrupt the
network by lying that they are connecting to a peer when they are not or that
maliciously drop all packets should be considered.  Toxcore doesn't currently
implement such a system and adding one requires more research and likely also
requires extending the protocol.

When TCP connections connects to a relay it will create a new
\href{#tcp-client}{\texttt{TCP\_client}} instance for that relay.  At any time
if the \texttt{TCP\_client} instance reports that it has disconnected, the TCP
relay will be dropped.  Once the TCP relay reports that it is connected,
\texttt{TCP\_connections} will find all the connections that are associated to
the relay and announce to the relay that it wants to connect to each of them
with routing requests.  If the relay reports that the peer for a connection is
online, the connection number and relay will be used to send data in that
connection with data packets.  If the peer isn't reported as online but the
relay is associated to a connection, TCP OOB (out of band) packets will be used
to send data instead of data packets.  TCP OOB packets are used in this case
since the relay most likely has the peer connected but it has not sent a
routing request to connect to us.

\texttt{TCP\_connections} is used as the bridge between individual
\texttt{TCP\_client} instances and \texttt{net\_crypto}, or the bridge between
individual connections and something that requires an interface that looks like
one connection.

\begin{code}
handleRelayBytes :: TcpMonad m => PublicKey -> ByteString -> m [TcpEvent]
handleRelayBytes relayPk bytes = do
  s <- getTcpState
  case Map.lookup relayPk (tsRelays s) of
    Nothing -> return []
    Just rc -> case Client.receiveBytes bytes rc of
      Left () -> [] <$ relayClosed relayPk
      Right (rc', events, replies) -> do
        now <- askTime
        putTcpState s { tsRelays = Map.insert relayPk (Client.heard now rc') (tsRelays s) }
        reschedule relayPk
        mapM_ (sendToRelay relayPk) replies
        when (not (Client.hasKeys rc) && Client.hasKeys rc') $ requestRoutes relayPk >> pingRelay relayPk
        when (not (Client.isConfirmed rc) && Client.isConfirmed rc') $ relayConfirmed relayPk
        return $ mapMaybe (toEvent $ Client.rcRelay rc) events
  where
    toEvent relay = \case
      RelayData peer packet    -> Just $ TcpPacket (peerLink relay peer) packet
      RelayOob peer packet     -> Just $ TcpPacket (peerLink relay peer) packet
      RelayOnionResponse packet -> Just $ TcpOnionResponse packet
      RelayRouteChanged peer (Just Client.RouteOnline) -> Just $ TcpPeerOnline (peerLink relay peer)
      RelayRouteChanged _ _    -> Nothing

-- | Send a ping and request routing for the peers that we got since the handshake.
relayConfirmed :: TcpMonad m => PublicKey -> m ()
relayConfirmed relayPk = do
  logInfo $ "Connected to TCP relay " <> pack (show relayPk)
  pingRelay relayPk
  requestRoutes relayPk

-- | Request routing for desired peers on this relay. After a handshake, this has to
-- come first. The relay drops our last connection when it gets a packet on the new
-- one. toxcore leaves a relay when no peer needs it there, even for a moment.
requestRoutes :: TcpMonad m => PublicKey -> m ()
requestRoutes relayPk = do
  s <- getTcpState
  let peers = Map.keys $ Map.filter (any ((== relayPk) . NodeInfo.publicKey)) (tsPeers s)
  forM_ (Map.lookup relayPk (tsRelays s)) $ \rc -> mapM_ (sendToRelay relayPk . Client.routingRequest)
    [ pk | pk <- peers, not (Client.hasRoute pk rc), not (Client.isRequested pk rc) ]

pingRelay :: TcpMonad m => PublicKey -> m ()
pingRelay relayPk = do
  now <- askTime
  pingId <- max 1 <$> randomWord64
  s <- getTcpState
  forM_ (Map.lookup relayPk $ tsRelays s) $ \rc -> case Client.pingIfDue now pingId rc of
    Left () -> relayClosed relayPk
    Right (ping, rc') -> do
      putTcpState s { tsRelays = Map.insert relayPk rc' (tsRelays s) }
      reschedule relayPk
      mapM_ (sendToRelay relayPk) ping

-- | Check the relays of a peer that hasn't answered for the given time. If our own
-- network changed, the old connections are dead without an error. Unless two relays
-- connect us, retry those that failed earlier. Without any relay, don't wait for long.
verifyRelays :: TcpMonad m => PublicKey -> TimeDiff -> m ()
verifyRelays peer patience = do
  now <- askTime
  relays <- Map.findWithDefault [] peer . tsPeers <$> getTcpState
  forM_ relays $ \relay -> do
    let relayPk = NodeInfo.publicKey relay
    pingId <- max 1 <$> randomWord64
    s <- getTcpState
    let routes = length (routedOn peer s)
        wait = if cutOff s then min connectTimeout (max retryTime $ patience + patience) else connectTimeout
        isDue = Time.due now wait (Map.lookup relayPk (tsAttempts s))
    case Map.lookup relayPk (tsRelays s) of
      Just rc | Client.isConfirmed rc -> do
        let (ping, rc') = Client.verify now patience pingId rc
        putTcpState s { tsRelays = Map.insert relayPk rc' (tsRelays s) }
        reschedule relayPk
        mapM_ (sendToRelay relayPk) ping
      -- The network may have been gone when we started this connection.
      Just _ -> when (cutOff s && isDue) $ do
        modifyTcp $ \s' -> s' { tsRelays = Map.delete relayPk (tsRelays s') }
        tcpClose relayPk
        connectRelay relay
      Nothing -> when (routes < 2 && isDue) $ connectRelay relay

-- | Retry a previously confirmed relay immediately once 'connectTimeout' has
-- passed since the last attempt. Wait for 'addRelay' or 'addPeerRelay' before
-- retrying a failed relay. If all local relays are down, 'runDue' retries local
-- relays.
relayClosed :: TcpMonad m => PublicKey -> m ()
relayClosed relayPk = do
  s <- getTcpState
  forM_ (Map.lookup relayPk (tsRelays s)) $ \rc -> do
    logInfo $ "TCP relay connection closed: " <> pack (show relayPk)
    modifyTcp $ \s' -> s' { tsRelays = Map.delete relayPk (tsRelays s') }
    reschedule relayPk
    tcpClose relayPk
    when (Client.isConfirmed rc) $ do
      now <- askTime
      when (Time.due now connectTimeout (Map.lookup relayPk (tsAttempts s))) $
        mapM_ connectRelay (wantedRelay relayPk s)
      -- It may have been the last of our own relays that worked.
      mapM_ reschedule (Map.keys (tsWanted s))

wantedRelay :: PublicKey -> TcpState -> Maybe NodeInfo
wantedRelay pk s = Map.lookup pk (tsWanted s) <|> find ((== pk) . NodeInfo.publicKey) (concat $ Map.elems (tsPeers s))

-- | Return the next action deadline for a relay: handshake timeout, ping,
-- disconnect timeout or reconnect when no local relays work.
relayDue :: Timestamp -> PublicKey -> TcpState -> Maybe Timestamp
relayDue now pk s = case Map.lookup pk (tsRelays s) of
  Just rc | Client.isConfirmed rc -> Just (Client.pingDue now rc)
  Just _                          -> Just retry
  Nothing | cutOff s, Map.member pk (tsWanted s) -> Just retry
          | otherwise -> Nothing
  where retry = maybe now (`Time.addTime` connectTimeout) (Map.lookup pk (tsAttempts s))

-- | Check that none of the relays we want for ourselves works.
cutOff :: TcpState -> Bool
cutOff s = not (any Client.isConfirmed (Map.intersection (tsRelays s) (tsWanted s)))

-- | Call this after anything that changes when the relay needs us.
reschedule :: TcpMonad m => PublicKey -> m ()
reschedule pk = do
  now <- askTime
  modifyTcp $ \s -> s { tsJobs = maybe (Schedule.cancel pk) (`Schedule.at` pk) (relayDue now pk s) (tsJobs s) }

nextDue :: TcpState -> Maybe Timestamp
nextDue = Schedule.next . tsJobs

sizes :: TcpState -> [Size]
sizes s = [Size "TCP relays" (Map.size $ tsRelays s) (Just maxRelays), Size "TCP peers" (Map.size $ tsPeers s) (Just maxPeers)]

-- | Ping the relays that are due, and give up on those that don't accept us
-- in time, connecting again to our own while none of them works.
runDue :: TcpMonad m => m ()
runDue = do
  now <- askTime
  (due, waiting) <- Schedule.takeDue now . tsJobs <$> getTcpState
  modifyTcp $ \s -> s { tsJobs = waiting }
  forM_ due $ \pk -> do
    s <- getTcpState
    case Map.lookup pk (tsRelays s) of
      Just rc | Client.isConfirmed rc -> pingRelay pk
      _ -> do
        relayClosed pk
        cut <- cutOff <$> getTcpState
        when cut $ mapM_ connectRelay (Map.lookup pk (tsWanted s))
    reschedule pk
\end{code}
