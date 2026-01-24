{-# LANGUAGE LambdaCase    #-}
{-# LANGUAGE StrictData    #-}
{-# LANGUAGE TupleSections #-}
-- | Simulate nodes on a virtual clock with packet delay, packet loss, offline
-- drops and NATs. A node processes one input and runs due work like the shell.
-- The same seed produces the same run.
module Tox.Simulator
  ( Sim
  , Link (..)
  , Line (..)
  , Nat (..)
  , Mapping (..)
  , Filtering (..)
  , newSim
  , simTime
  , addresses
  , addNode
  , addNodeWith
  , addRelay
  , setDown
  , setSilent
  , loseRelays
  , setUdpCut
  , setRelayCut
  , setLine
  , setDistance
  , setNat
  , setClientRoom
  , command
  , runFor
  , runUntil
  , stepUntil
  , peekAt
  , realKey
  , dhtNode
  , eventsOf
  , logOf
  , wakeUps
  , trafficOf
  , inFlight
  , kept
  , nextKind
  ) where

import           Control.Monad                      (guard)
import           Control.Monad.Random               (Rand, runRand)
import qualified Data.ByteString                    as BS
import           Data.List                          (find, foldl')
import           Data.List.NonEmpty                 (nonEmpty)
import           Data.Map                           (Map)
import qualified Data.Map.Strict                    as Map
import           Data.Maybe                         (catMaybes, fromMaybe,
                                                     isNothing, listToMaybe)
import           Data.Set                           (Set)
import qualified Data.Set                           as Set
import           Data.Text                          (Text, pack)
import           System.Random                      (StdGen, mkStdGen, randomR)

import           Tox.Application.Node
import           Tox.Application.State              (App, Context (..),
                                                     GlobalState (..),
                                                     Output (..), RelayOwner,
                                                     afterEvents, gets,
                                                     initState)
import           Tox.Core.Log                       (LogLevel (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Crypto.Core.Key                (PublicKey)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair)
import qualified Tox.DHT.DhtState                   as DhtState
import           Tox.Network.Core.HostAddress       (HostAddress)
import           Tox.Network.Core.Networked         (maxLinkQueue)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.PortNumber        (PortNumber)
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol)
import qualified Tox.Network.TCP.Server             as Server
import qualified Tox.Session.Connection             as Connection

-- | The link between any two nodes. Relay connections get the delay too, but
-- lose nothing.
data Link = Link
  { linkDelay  :: TimeDiff
  , linkJitter :: TimeDiff -- ^ Up to this much more, at random, so packets don't all come at once.
  , linkLoss   :: Double -- ^ The chance a packet is lost.
  }

-- | Model the line of a node with a limited speed and queue.
data Line = Line
  { lineSpeed :: Double -- ^ Bytes per second.
  , lineQueue :: TimeDiff
    -- ^ A packet that would have to wait longer gets lost. A relay connection is busy
    -- instead.
  }

-- | Model an RFC 4787 NAT. Nodes with the same public host are in the same local
-- network. They reach each other there, but not at their public addresses. Outbound
-- TCP connections always pass through the NAT.
data Nat = Nat
  { natHost      :: HostAddress
  , natMapping   :: Mapping
  , natFiltering :: Filtering
  , natTimeout   :: TimeDiff -- ^ How long a mapping lasts with nothing going out on it.
  }

-- | Mapping of outgoing packets to public ports.
data Mapping
  = SamePort -- ^ The same for every destination (endpoint-independent).
  | PortPerDestination -- ^ The next one up for each new destination (address and port dependent), as symmetric NATs do.

-- | The packets to a public port that get through.
data Filtering
  = FromAnyone -- ^ Endpoint-independent.
  | FromHostsSentTo -- ^ Address-dependent.
  | FromAddressesSentTo -- ^ Address and port dependent.

-- | Store a NAT configuration and mapped ports with destination addresses and
-- last-send timestamps.
data Box = Box
  { boxNat   :: Nat
  , boxPorts :: Map PortNumber (Map SocketAddress Timestamp)
  , boxNext  :: PortNumber
  }

data Peer = Peer
  { peerNode   :: Node
  , peerEvents :: [(Timestamp, Event)] -- ^ Newest first.
  , peerLog    :: [(Timestamp, Text)] -- ^ Info and above, newest first.
  , peerWakes  :: Int -- ^ Times what was due ran.
  , peerAgain  :: (Timestamp, Int) -- ^ How often in a row it ran at that time, with no input between.
  , peerEdge   :: Map Traffic.Counted Traffic.Count -- ^ What its shell would count.
  , peerDue    :: Maybe Timestamp -- ^ Its node's next deadline, as of its last step.
  , peerRoom   :: Int -- ^ The number of events that its client takes at each wake.
  }

-- | A layer can schedule immediate work for another layer. A node may run due
-- work several times at the same timestamp. Exceeding this limit means the node
-- never sleeps.
spinLimit :: Int
spinLimit = 100

-- | A relay connection between a client and a relay.
data Stream = Stream
  { streamClient :: SocketAddress
  , streamOwner  :: RelayOwner
  , streamRelay  :: PublicKey
  , streamSocket :: Int
  , streamServer :: SocketAddress
  , streamId     :: Server.ClientId
  , streamLost   :: Bool -- ^ Carries nothing any more, but neither end knows.
  , streamUntold :: Int -- ^ Bytes on the way that the client's node still counts as waiting.
  }

data Sim = Sim
  { simTime     :: Timestamp
  , simPeers    :: Map SocketAddress Peer
  , simDues     :: Set (Timestamp, SocketAddress) -- ^ The peers' deadlines, so the next is cheap to find.
  , simArrivals :: Map (Timestamp, Int) (SocketAddress, Input)
    -- ^ Map of in-flight inputs ordered by arrival time and send order.
  , simSent     :: Int
  , simDown     :: Set SocketAddress
  , simSilent   :: Set SocketAddress
  , simCuts     :: Set (SocketAddress, SocketAddress) -- ^ Lower address first.
  , simNoRelay  :: Set (SocketAddress, SocketAddress) -- ^ See 'setRelayCut'.
  , simRelays   :: Set SocketAddress -- ^ Nodes that take relay connections.
  , simStreams  :: [Stream]
  , simClients  :: Server.ClientId -- ^ The next relay client's number.
  , simRandom   :: StdGen
  , simLink     :: Link
  , simLast     :: Map (SocketAddress, SocketAddress) Timestamp
    -- ^ Map of latest arrival timestamps per sender-receiver pair including jitter.
  , simLines    :: Map SocketAddress (Line, Timestamp) -- ^ And when the last packet in the queue has left.
  , simNats     :: Map SocketAddress Box -- ^ By the node behind each.
  , simHosts    :: Map HostAddress [SocketAddress] -- ^ The nodes behind each NAT's public host.
  , simFar      :: Map SocketAddress TimeDiff -- ^ See 'setDistance'.
  }

newSim :: Int -> Link -> Sim
newSim seed link = Sim (Time.fromSeconds 1000) Map.empty Set.empty Map.empty 0 Set.empty Set.empty Set.empty Set.empty Set.empty [] 0 (mkStdGen seed) link Map.empty Map.empty Map.empty Map.empty Map.empty

-- | Add a new node with generated keys.
addNode :: Setup -> SocketAddress -> Sim -> Sim
addNode setup addr sim = place setup (newKeyPair >>= \dht -> newKeyPair >>= initState (simTime sim) dht) addr sim

-- | Add a node using the given long-term friend keys and a new DHT key.
addNodeWith :: Setup -> KeyPair.KeyPair -> SocketAddress -> Sim -> Sim
addNodeWith setup keys addr sim = place setup (newKeyPair >>= \dht -> initState (simTime sim) dht keys) addr sim

place :: Setup -> Rand StdGen GlobalState -> SocketAddress -> Sim -> Sim
place setup state addr sim = moveDue addr oldDue (nextDeadline node)
  sim
    { simPeers = Map.insert addr (Peer node [] [] 0 (simTime sim, 0) Map.empty (nextDeadline node) maxBound) (simPeers sim)
    , simDown = Set.delete addr (simDown sim)
    , simRandom = g
    }
  where
    oldDue = peerDue =<< Map.lookup addr (simPeers sim)
    (node, g) = runRand (newNode setup (simTime sim) <$> state) (simRandom sim)

-- | Add a node that hosts a TCP relay and uses it.
addRelay :: Setup -> SocketAddress -> Sim -> Sim
addRelay setup addr = command addr (useOwnRelay addr) . listen . addNode setup addr
  where listen sim = sim { simRelays = Set.insert addr (simRelays sim) }

-- | Mark a node down or up. While down, the node sends and receives no packets
-- and drops relay connections. Remote peers detect the break immediately; the
-- node detects it on the next send.
setDown :: SocketAddress -> Bool -> Sim -> Sim
setDown addr False sim = sim { simDown = Set.delete addr (simDown sim) }
setDown addr True sim = foldl' broken sim { simDown = Set.insert addr (simDown sim) } touching
  where
    touching = filter (\s -> addr `elem` [streamClient s, streamServer s]) (simStreams sim)
    broken s stream
      | streamServer stream == addr = clientHears s stream
      | otherwise = serverHears s stream

-- | Drop all packets to and from the node without an error. Relay connections
-- stay open, unlike with 'setDown'.
setSilent :: SocketAddress -> Bool -> Sim -> Sim
setSilent addr silent sim = sim { simSilent = (if silent then Set.insert else Set.delete) addr (simSilent sim) }

-- | Break the relay connections of the node without an error. This happens when
-- its network changes.
loseRelays :: SocketAddress -> Sim -> Sim
loseRelays addr sim = sim { simStreams = [ s { streamLost = streamLost s || streamClient s == addr } | s <- simStreams sim ] }

-- | Block UDP traffic between two node addresses.
setUdpCut :: SocketAddress -> SocketAddress -> Bool -> Sim -> Sim
setUdpCut a b cut sim = sim { simCuts = (if cut then Set.insert else Set.delete) (pair a b) (simCuts sim) }

-- | Block connections from a client to a relay.
setRelayCut :: SocketAddress -> SocketAddress -> Bool -> Sim -> Sim
setRelayCut client relay cut sim = sim { simNoRelay = (if cut then Set.insert else Set.delete) (client, relay) (simNoRelay sim) }

-- | Limit how many events the client consumes per wake to simulate a slow
-- client. By default the client consumes all events.
setClientRoom :: SocketAddress -> Int -> Sim -> Sim
setClientRoom addr room sim = sim { simPeers = Map.adjust (\p -> p { peerRoom = room }) addr (simPeers sim) }

-- | Send everything from the node over this line.
setLine :: SocketAddress -> Line -> Sim -> Sim
setLine addr line sim = sim { simLines = Map.insert addr (line, simTime sim) (simLines sim) }

-- | Delay all packets from and to the node by this much.
setDistance :: SocketAddress -> TimeDiff -> Sim -> Sim
setDistance addr delay sim = sim { simFar = Map.insert addr delay (simFar sim) }

-- | Send a packet of this size over the line of the node. Returns the time it needs.
-- The second time says by how much the queue is too long.
queued :: SocketAddress -> Int -> Sim -> (TimeDiff, TimeDiff, Sim)
queued from size sim = case Map.lookup from (simLines sim) of
  Nothing -> (0, 0, sim)
  Just (line, free) -> (need, wait - lineQueue line, sim { simLines = Map.insert from (line, Time.addTime (simTime sim) need) (simLines sim) })
    where
      wait = max 0 (Time.diffTime free (simTime sim))
      need = wait + Time.ofSeconds (fromIntegral size / lineSpeed line)

-- | Place the node behind a NAT with a random initial port. Direct packets to
-- the node address only work in the same local network.
setNat :: SocketAddress -> Nat -> Sim -> Sim
setNat addr nat sim = sim
  { simNats = Map.insert addr (Box nat Map.empty (fromInteger first)) (simNats sim)
  , simHosts = Map.insertWith (<>) (natHost nat) [addr] (Map.map (filter (/= addr)) (simHosts sim))
  , simRandom = g
  }
  where (first, g) = randomR (1024, 60000) (simRandom sim)

-- | Check if two different nodes are behind the same NAT.
sameNetwork :: SocketAddress -> SocketAddress -> Sim -> Bool
sameNetwork a b sim = a /= b && fromMaybe False ((==) <$> publicHost a <*> publicHost b)
  where publicHost addr = natHost . boxNat <$> Map.lookup addr (simNats sim)

-- | The address a packet from the node to the given address seems to come
-- from, once it passes the NAT of the node, if any.
outbound :: SocketAddress -> SocketAddress -> Sim -> (SocketAddress, Sim)
outbound from to sim = case Map.lookup from (simNats sim) of
  Just box | not (sameNetwork from to sim) ->
    let nat = boxNat box
        live = Map.filter (any (\t -> Time.addTime t (natTimeout nat) > now)) (boxPorts box)
        existing = case natMapping nat of
          SamePort           -> fst <$> Map.lookupMin live
          PortPerDestination -> fst <$> find (Map.member to . snd) (Map.toList live)
        port = fromMaybe (boxNext box) existing
        box' = box
          { boxPorts = Map.insertWith Map.union port (Map.singleton to now) live
          , boxNext = if isNothing existing then boxNext box + 1 else boxNext box
          }
    in (SocketAddress (natHost nat) port, sim { simNats = Map.insert from box' (simNats sim) })
  _ -> (from, sim)
  where now = simTime sim

-- | Resolve the destination node for an inbound packet if the receiver NAT
-- allows it.
inbound :: SocketAddress -> SocketAddress -> Sim -> Maybe SocketAddress
inbound source to@(SocketAddress host port) sim = case Map.lookup host (simHosts sim) of
  Just behind | sourceHost /= host -> listToMaybe
    [ addr
    | addr <- behind
    , Just box <- [Map.lookup addr (simNats sim)]
    , Just sent <- [Map.filter (\t -> Time.addTime t (natTimeout (boxNat box)) > simTime sim) <$> Map.lookup port (boxPorts box)]
    , not (Map.null sent) && admits (natFiltering (boxNat box)) (Map.keys sent)
    ]
  Nothing | sameNetwork source to sim || not (Map.member to (simNats sim)) -> Just to
  _ -> Nothing
  where
    admits FromAnyone _             = True
    admits FromHostsSentTo sent     = any (\(SocketAddress h _) -> h == sourceHost) sent
    admits FromAddressesSentTo sent = source `elem` sent
    SocketAddress sourceHost _ = source

pair :: SocketAddress -> SocketAddress -> (SocketAddress, SocketAddress)
pair a b = (min a b, max a b)

-- | An API call, now.
command :: SocketAddress -> App () -> Sim -> Sim
command addr act sim = arrive (simTime sim) addr (Command act) sim

peekAt :: SocketAddress -> App a -> Sim -> a
peekAt addr act = peek act . peerNode . (Map.! addr) . simPeers

addresses :: Sim -> [SocketAddress]
addresses = Map.keys . simPeers

-- | Return the long-term public key of the node.
realKey :: SocketAddress -> Sim -> PublicKey
realKey addr = peekAt addr (gets (KeyPair.publicKey . Connection.ourRealKeys . connManager))

-- | Return the DHT node info or TCP relay info at address.
dhtNode :: TransportProtocol -> SocketAddress -> Sim -> NodeInfo
dhtNode transport addr = NodeInfo transport addr . peekAt addr (gets (KeyPair.publicKey . DhtState.dhtKeyPair . dhtState))

-- | Oldest first.
eventsOf :: SocketAddress -> Sim -> [(Timestamp, Event)]
eventsOf addr = reverse . peerEvents . (Map.! addr) . simPeers

-- | Oldest first.
logOf :: SocketAddress -> Sim -> [(Timestamp, Text)]
logOf addr = reverse . peerLog . (Map.! addr) . simPeers

wakeUps :: SocketAddress -> Sim -> Int
wakeUps addr = peerWakes . (Map.! addr) . simPeers

-- | Return total bytes and packets sent and received by core and shell.
trafficOf :: SocketAddress -> Sim -> Map Traffic.Counted Traffic.Count
trafficOf addr sim = Map.unionWith Traffic.addCount (peekAt addr (gets counted) sim) (peerEdge (simPeers sim Map.! addr))

nextKind :: Sim -> Maybe Text
nextKind sim = next sim >>= \case
  (_, Due _)       -> Just (pack "due work")
  (_, Arrival key) -> inputName . snd <$> Map.lookup key (simArrivals sim)

-- | Return the count of in-flight inputs.
inFlight :: Sim -> Int
inFlight = Map.size . simArrivals

-- | The number of events and log lines the simulator keeps for all nodes.
kept :: Sim -> Int
kept = sum . map (\p -> length (peerEvents p) + length (peerLog p)) . Map.elems . simPeers

runFor :: TimeDiff -> Sim -> Sim
runFor d sim = runUntil (Time.addTime (simTime sim) d) sim

runUntil :: Timestamp -> Sim -> Sim
runUntil end sim = maybe sim { simTime = end } (runUntil end . snd) (stepUntil end sim)

-- | Run the next arrival or due work, if it's before the end, and return the
-- node it woke (none for a packet to a node that's down). If a node left work
-- due earlier, it runs now, as in the shell, because the clock never goes back.
stepUntil :: Timestamp -> Sim -> Maybe (Maybe SocketAddress, Sim)
stepUntil end sim = case next sim of
  Just (t, happening) | t <= end -> Just $ happen happening sim { simTime = max t (simTime sim) }
  _                              -> Nothing

-- | An arrival, or a node with something due. If both happen at the same time,
-- the arrival is first, because the shell handles an input before the work
-- that's due.
data Happening = Arrival (Timestamp, Int) | Due SocketAddress
  deriving (Eq, Ord)

next :: Sim -> Maybe (Timestamp, Happening)
next sim = minimum <$> nonEmpty (arrivals ++ dues)
  where
    arrivals = [ (t, Arrival key) | Just (key@(t, _), _) <- [Map.lookupMin (simArrivals sim)] ]
    dues = [ (t, Due addr) | Just (t, addr) <- [Set.lookupMin (simDues sim)] ]

happen :: Happening -> Sim -> (Maybe SocketAddress, Sim)
happen (Due addr) sim = (Just addr, wake addr Nothing sim)
happen (Arrival key) sim = case Map.lookup key (simArrivals sim) of
  Just (addr, input) | not (Set.member addr (simDown sim)) -> (Just addr, wake addr (Just input) sim')
  _                                                      -> (Nothing, sim')
  where sim' = sim { simArrivals = Map.delete key (simArrivals sim) }

-- | Wake the node, deliver the optional input and run due work.
wake :: SocketAddress -> Maybe Input -> Sim -> Sim
wake addr input sim = case Map.lookup addr (simPeers sim) of
  Nothing -> sim
  Just peer ->
    let ctx = Context now (fromIntegral (Time.timestampToMicroseconds now `div` 1000000)) (peerRoom peer)
        Stepped node outputs events = maybe (Stepped (peerNode peer) [] []) (\i -> handleInput ctx i (peerNode peer)) input
        due = maybe False (<= now) (nextDeadline node)
        Stepped node' outputs' events'
          | due = handleDue (afterEvents events ctx) node
          | otherwise = Stepped node [] []
        logged = [ (now, line) | Log level line <- outputs ++ outputs', level >= LevelInfo ]
        again = case peerAgain peer of
          (t, n) | t == now && due && isNothing input -> (now, n + 1)
          _                                           -> (now, fromEnum due)
        edge = foldl' (\m (what, n) -> Map.insertWith Traffic.addCount what (Traffic.Count 1 (fromIntegral n)) m) (peerEdge peer)
          . catMaybes $ (inputCounted =<< input) : map outputCounted (outputs ++ outputs')
        peer' = Peer node' (reverse (map (now,) (events ++ events')) ++ peerEvents peer)
          (reverse logged ++ peerLog peer) (peerWakes peer + fromEnum due) again edge (nextDeadline node') (peerRoom peer)
    in if snd again > spinLimit
      then error $ "the node at " <> show addr <> " never sleeps"
      else foldl' (send addr) (moveDue addr (peerDue peer) (peerDue peer') sim { simPeers = Map.insert addr peer' (simPeers sim) }) (outputs ++ outputs')
  where
    now = simTime sim

-- | Update the peer deadline in the index.
moveDue :: SocketAddress -> Maybe Timestamp -> Maybe Timestamp -> Sim -> Sim
moveDue addr old new sim = sim { simDues = foldr (Set.insert . (, addr)) (foldr (Set.delete . (, addr)) (simDues sim) old) new }

-- | Dispatch a node output like the shell without expecting direct replies.
send :: SocketAddress -> Sim -> Output -> Sim
send from sim = \case
  SendUdp to bytes
    | Set.member from (simDown sim) -> sim'
    -- The NAT creates a mapping even if the network drops it.
    | over > 0 -> natted
    | lost -> onLine
    | otherwise -> case inbound source to onLine of
        Just addr | not (Set.member addr (simDown sim) || Set.member (pair from addr) (simCuts sim)) ->
          laterBy time from addr (Datagram source bytes) onLine
        _ -> onLine
    where
      -- With the headers of UDP and IPv4.
      (time, over, onLine) = queued from (BS.length bytes + 28) natted
      (chance, g) = randomR (0, 1) (simRandom sim)
      lost = chance < linkLoss (simLink sim)
      sim' = sim { simRandom = g }
      (source, natted) = outbound from to sim'
  RelayConnect owner relay socket
    | Set.member server (simRelays replaced), Set.notMember (from, server) (simNoRelay sim), not (any (`Set.member` simDown sim) [from, server]) ->
        later from server (ClientAccepted (simClients replaced)) replaced
          { simStreams = Stream from owner (publicKey relay) socket server (simClients replaced) False 0 : simStreams replaced
          , simClients = simClients replaced + 1
          }
    | otherwise -> later from from (RelayClosed owner (publicKey relay) socket) replaced
    where
      server = address relay
      -- Like the shell, close any earlier connection to this relay.
      replaced = maybe sim (serverHears sim) (ours owner (publicKey relay))
  RelaySend owner pk socket bytes -> case ours owner pk of
    Just stream | streamSocket stream == socket ->
      if streamLost stream then sim else laterBy time from (streamServer stream) (ClientBytes (streamId stream) bytes) (written stream)
    _ -> later from from (RelayClosed owner pk socket) sim
    where
      -- With the headers of TCP and IPv4.
      (time, over, onLine) = queued from (BS.length bytes + 40) sim
      -- Like the shell, don't wake the node for each packet.
      written stream
        | untold < maxLinkQueue `div` 2 = keep untold onLine
        | otherwise = arrive (Time.addTime (simTime sim) (max 0 over)) from (RelayWritten owner pk socket untold) (keep 0 onLine)
        where
          untold = streamUntold stream + BS.length bytes
          keep n s = s { simStreams = [ if sameStream stream other then other { streamUntold = n } else other | other <- simStreams s ] }
  RelayClose owner pk -> maybe sim (serverHears sim) (ours owner pk)
  ClientSend client bytes -> case theirs client of
    Just s | not (streamLost s) -> later from (streamClient s) (RelayBytes (streamOwner s) (streamRelay s) (streamSocket s) bytes) $
      arrive (simTime sim) from (ClientWritten client (BS.length bytes)) sim
    _                           -> sim
  ClientClose client -> maybe sim (clientHears sim) (theirs client)
  _ -> sim
  where
    ours owner pk = find (\s -> (streamClient s, streamOwner s, streamRelay s) == (from, owner, pk)) (simStreams sim)
    theirs client = find (\s -> (streamServer s, streamId s) == (from, client)) (simStreams sim)

-- | End the stream and tell the relay.
serverHears :: Sim -> Stream -> Sim
serverHears sim stream
  | streamLost stream = closed stream sim
  | otherwise = later (streamClient stream) (streamServer stream) (ClientClosed (streamId stream)) (closed stream sim)

-- | End the stream and tell the client.
clientHears :: Sim -> Stream -> Sim
clientHears sim stream
  | streamLost stream = closed stream sim
  | otherwise = later (streamServer stream) (streamClient stream)
      (RelayClosed (streamOwner stream) (streamRelay stream) (streamSocket stream)) (closed stream sim)

closed :: Stream -> Sim -> Sim
closed stream sim = sim { simStreams = filter (not . sameStream stream) (simStreams sim) }

sameStream :: Stream -> Stream -> Bool
sameStream a b = (streamServer a, streamId a) == (streamServer b, streamId b)

-- | Deliver an input from the sender to the receiver after the link delay, plus
-- some jitter.
later :: SocketAddress -> SocketAddress -> Input -> Sim -> Sim
later = laterBy 0

-- | Like 'later', but add this to the link delay.
laterBy :: TimeDiff -> SocketAddress -> SocketAddress -> Input -> Sim -> Sim
laterBy more from to input sim
  | from /= to && any (`Set.member` simSilent sim) [from, to] = sim
  | linkJitter link == 0 = arrive (Time.addTime (simTime sim) delay) to input sim
  | otherwise = arrive t to input sim { simRandom = g, simLast = Map.insert (from, to) t (simLast sim) }
  where
    link = simLink sim
    delay = linkDelay link + more + sum [ Map.findWithDefault 0 end (simFar sim) | end <- [from, to] ]
    (extra, g) = randomR (0, Time.toMilliseconds (linkJitter link) * 1000000) (simRandom sim)
    -- Clamp arrival time to preserve packet order along a single
    -- sender-receiver path.
    t = maybe id max (Map.lookup (from, to) (simLast sim)) $
      Time.addTime (simTime sim) (delay + fromInteger extra)

arrive :: Timestamp -> SocketAddress -> Input -> Sim -> Sim
arrive t addr input sim = sim
  { simArrivals = Map.insert (t, simSent sim) (addr, input) (simArrivals sim)
  , simSent = simSent sim + 1
  }
