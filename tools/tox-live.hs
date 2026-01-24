{-# LANGUAGE LambdaCase    #-}
{-# LANGUAGE StrictData    #-}
{-# LANGUAGE TupleSections #-}
-- | Run multiple Tox instances in one process over real local UDP sockets to
-- validate the simulator. Seed nodes only serve the DHT and bootstrap the rest.
-- Warm-up nodes run with random friends before joiner nodes start with
-- pre-registered keys. Report joiner friendship connection times. Any node role
-- can use c-toxcore for interoperability testing. With --relays the seeds also
-- run TCP relays, and with --tcp-warm the warm nodes reach the others only
-- through them, as a TCP-only home does.
module Main (main) where

import           Control.Concurrent                 (forkIO, newEmptyMVar,
                                                     putMVar, takeMVar,
                                                     threadDelay)
import           Control.Concurrent.STM             (TVar, atomically,
                                                     flushTQueue, modifyTVar',
                                                     newTQueueIO, newTVarIO,
                                                     readTVarIO, writeTQueue)
import           Control.Monad                      (filterM, foldM, forM,
                                                     forM_, forever, replicateM,
                                                     unless, void, when, (>=>))
import           Control.Monad.Random               (Rand, evalRand, getRandomR)
import           Crypto.Saltine                     (sodiumInit)
import qualified Crypto.Saltine.Class               as Saltine
import           Data.Either                        (fromRight)
import           Data.List                          (isPrefixOf, sort)
import           Data.Map.Strict                    (Map)
import qualified Data.Map.Strict                    as Map
import           Data.Maybe                         (fromMaybe, mapMaybe)
import           Data.Set                           (Set)
import qualified Data.Set                           as Set
import           Data.Text                          (Text)
import qualified Data.Text                          as Text
import           Data.Word                          (Word16)
import qualified Network.Socket                     as Socket
import qualified Network.Tox.C                      as C
import           Options.Applicative
import qualified System.Clock                       as Clock
import           System.IO                          (BufferMode (..),
                                                     hSetBuffering, stdout)
import           System.Random                      (StdGen, mkStdGen)
import           Text.Printf                        (printf)

import qualified Tox.Application.Tox                as Tox
import           Tox.Core.Log                       (LogLevel (..))
import           Tox.Crypto.Core.Key                (CryptoNumber, Key,
                                                     PublicKey, SecretKey)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair)
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.PortNumber        (PortNumber)
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))

data Options = Options
  { optNodes   :: Int
  , optFriends :: Int
  , optSeeds   :: Int
  , optJoiners :: Int
  , optWarmup  :: Int
  , optSeconds :: Int
  , optSeed    :: Int
  , optCSeeds  :: Bool
  , optCWarm   :: Bool
  , optCJoin   :: Bool
  , optRelays  :: Bool
  , optTcpWarm :: Bool
  }

options :: Parser Options
options = Options
  <$> option auto (long "nodes" <> value 100 <> showDefault <> help "Nodes with friends")
  <*> option auto (long "friends-each" <> value 10 <> showDefault <> help "Friends per node, on average")
  <*> option auto (long "seeds" <> value 4 <> showDefault <> help "Nodes that only serve the DHT, which everyone bootstraps from")
  <*> option auto (long "joiners" <> value 10 <> showDefault <> help "Nodes that start after the warm-up, the only ones measured")
  <*> option auto (long "warmup" <> value 120 <> showDefault <> help "Seconds the others run before the joiners start")
  <*> option auto (long "seconds" <> value 60 <> showDefault <> help "Seconds to watch the joiners for")
  <*> option auto (long "seed" <> value 1 <> showDefault <> help "For the friends and the joiners' keys")
  <*> switch (long "c-seeds" <> help "The seeds run c-toxcore")
  <*> switch (long "c-warm" <> help "The nodes started before the joiners run c-toxcore")
  <*> switch (long "c-joiners" <> help "The joiners run c-toxcore")
  <*> switch (long "relays" <> help "The seeds also run TCP relays, which every node adds")
  <*> switch (long "tcp-warm" <> help "The warm nodes use only TCP, through the seeds' relays")

-- | Friendships as pairs of node numbers, lower first: each node picks half its
-- friends at random, like tox-sim.
friendPairs :: Options -> Set (Int, Int)
friendPairs opts = evalRand (foldM pick Set.empty picks) (mkStdGen (optSeed opts))
  where
    n = optNodes opts
    picks = [ i | i <- [1 .. n], _ <- [1 .. optFriends opts `div` 2] ]
    pick :: Set (Int, Int) -> Int -> Rand StdGen (Set (Int, Int))
    pick pairs i = do
      j <- getRandomR (1, n)
      let p = (min i j, max i j)
      if j == i || Set.member p pairs then pick pairs i else return (Set.insert p pairs)

-- | A node's UDP address: all are on this machine.
local :: PortNumber -> SocketAddress
local = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1)))

-- | Shared observations across instances: first-online friend timestamps and
-- info log lines per node, newest first.
data Seen = Seen
  { seenOnline :: TVar (Map (PublicKey, PublicKey) Clock.TimeSpec)
  , seenLogs   :: TVar (Map Int [(Clock.TimeSpec, Text)])
  }

-- | Record when we first saw the friend online.
cameOnline :: Seen -> PublicKey -> PublicKey -> IO ()
cameOnline seen us them = do
  now <- Clock.getTime Clock.Monotonic
  atomically . modifyTVar' (seenOnline seen) $ Map.insertWith (\_ old -> old) (us, them) now

-- | What an instance runs.
data Setup = Setup
  { setupC       :: Bool
    -- ^ c-toxcore, not hs-toxcore.
  , setupTcpOnly :: Bool
    -- ^ Without UDP, only through the TCP relays.
  , setupRelay   :: Maybe Word16
    -- ^ The port of a TCP relay that it runs.
  }

-- | A TCP port that nothing on this machine listens on now.
freePort :: IO Word16
freePort = do
  sock <- Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol
  Socket.bind sock (Socket.SockAddrInet 0 0)
  port <- Socket.socketPort sock
  Socket.close sock
  return (fromIntegral port)

-- | A Tox instance of either library.
data Node = Node
  { nodeKey       :: PublicKey
  , nodeDht       :: NodeInfo
  , nodeRelay     :: Maybe NodeInfo
    -- ^ The TCP relay that it runs.
  , nodeBootstrap :: NodeInfo -> IO ()
  , nodeBefriend  :: PublicKey -> IO ()
  , nodeOnline    :: IO Bool
    -- ^ Whether it's connected to the network.
  }

-- | An instance of the library the setup picks, bootstrapping from the seeds
-- and adding the relays. Without UDP, the seeds still give the onion its
-- first path nodes, as for real clients.
start :: Setup -> Seen -> Int -> Maybe SecretKey -> [NodeInfo] -> [NodeInfo] -> IO Node
start setup = if setupC setup then startC setup else startHs setup

-- | The relay that an instance with this DHT key runs, if any.
relayOf :: Setup -> PublicKey -> Maybe NodeInfo
relayOf setup dht = (\p -> NodeInfo TCP (local (fromIntegral p)) dht) <$> setupRelay setup

startHs :: Setup -> Seen -> Int -> Maybe SecretKey -> [NodeInfo] -> [NodeInfo] -> IO Node
startHs setup seen i key seeds relays = do
  -- Record info logs, outbound DHT key announcements, and the routes and OOB
  -- packets that relays pass on.
  let relayed line = any ((`Text.isPrefixOf` line) . Text.pack) ["Route ", "OOB "]
      logged level line = when (level >= LevelInfo || relayed line || Text.pack "Sent our DHT public key" `Text.isPrefixOf` line) $ do
        now <- Clock.getTime Clock.Monotonic
        atomically . modifyTVar' (seenLogs seen) $ Map.insertWith (++) i [(now, line)]
  tox <- Tox.new Tox.defaultOptions
    { Tox.optSaveData = maybe Tox.NoSaveData Tox.SecretKey key, Tox.optLocalDiscovery = False, Tox.optUdpPorts = (0, 0)
    , Tox.optIpv6Enabled = False, Tox.optLogger = logged
    , Tox.optUdpEnabled = not (setupTcpOnly setup), Tox.optTcpPort = setupRelay setup }
    >>= either (failed i "any" (setupRelay setup)) return
  mapM_ (Tox.bootstrap tox) seeds
  mapM_ (Tox.addTcpRelay tox) relays
  let us = Tox.selfPublicKey tox
  void . forkIO . forever $ Tox.nextEvent tox >>= \case
    Tox.FriendConnectionChanged pk status | status /= Tox.NotConnected -> cameOnline seen us pk
    _ -> return ()
  return Node
    { nodeKey = us
    , nodeDht = NodeInfo UDP (local (fromIntegral (Tox.selfUdpPort tox))) (Tox.selfDhtId tox)
    , nodeRelay = relayOf setup (Tox.selfDhtId tox)
    , nodeBootstrap = Tox.bootstrap tox
    , nodeBefriend = void . Tox.friendAddNoRequest tox
    , nodeOnline = (/= Tox.NotConnected) <$> Tox.selfConnectionStatus tox }

-- | Run a c-toxcore instance on a single dedicated thread.
startC :: Setup -> Seen -> Int -> Maybe SecretKey -> [NodeInfo] -> [NodeInfo] -> IO Node
startC setup seen i key seeds relays = do
  defaults <- C.defaultOptions >>= either (fail . show) return
  -- Its default ports are the ones Tox clients on this machine use.
  let from = 20000 + fromIntegral ((i + 32) * 50 `mod` 40000)
      opts = defaults
        { C.ipv6Enabled = False, C.localDiscoveryEnabled = False, C.startPort = C.Port from, C.endPort = C.Port (from + 49)
        , C.savedataType = maybe C.OptionsSavedataTypeNone (const C.OptionsSavedataTypeSecretKey) key
        , C.savedata = maybe mempty Saltine.encode key
        , C.udpEnabled = not (setupTcpOnly setup), C.tcpPort = C.Port (fromMaybe 0 (setupRelay setup)) }
  calls <- newTQueueIO
  ready <- newEmptyMVar
  -- Record the onion's progress and the DHT key sends and receipts, if this
  -- build logs them.
  let logged _ _ _ _ line = when (any (`isPrefixOf` line) ["Onion run: ", "Friend \"", "Onion DHT key to ", "DHT key from "]) $ do
        now <- Clock.getTime Clock.Monotonic
        atomically . modifyTVar' (seenLogs seen) $ Map.insertWith (++) i [(now, Text.pack line)]
  void . forkIO $ C.withToxLogging opts logged (\tox -> do
    us <- fromC <$> C.toxSelfGetPublicKey tox
    dht <- fromC <$> C.toxSelfGetDhtId tox
    C.Port port <- fromRight (C.Port 0) <$> C.toxSelfGetUdpPort tox
    putMVar ready (Right (us, NodeInfo UDP (local (fromIntegral port)) dht))
    forever $ do
      atomically (flushTQueue calls) >>= mapM_ ($ tox)
      events <- fromRight [] <$> C.toxEventsIterate tox
      forM_ [ C.friendConnectionStatusFriendNumber e | C.FriendConnectionStatus e <- events, C.friendConnectionStatus e /= C.ConnectionNone ] $
        C.toxFriendGetPublicKey tox >=> either (const (return ())) (cameOnline seen us . fromC)
      C.toxIterationInterval tox >>= threadDelay . (1000 *) . fromIntegral)
    >>= either (putMVar ready . Left) return
  (us, dht) <- takeMVar ready >>= either (failed i (show from <> "-" <> show (from + 49)) (setupRelay setup)) return
  let later = atomically . writeTQueue calls
      bootstrapC (NodeInfo _ (SocketAddress _ port) pk) = later $ \tox ->
        void (C.toxBootstrap tox (Just "127.0.0.1") (C.Port (fromIntegral port)) (Just (toC pk)))
      relayC (NodeInfo _ (SocketAddress _ port) pk) = later $ \tox ->
        void (C.toxAddTcpRelay tox (Just "127.0.0.1") (C.Port (fromIntegral port)) (Just (toC pk)))
      connect = mapM_ bootstrapC seeds >> mapM_ relayC relays
      online = do
        answer <- newEmptyMVar
        later $ C.toxSelfGetConnectionStatus >=> putMVar answer . (/= C.ConnectionNone)
        takeMVar answer
  connect
  -- c-toxcore never re-bootstraps automatically. Re-bootstrap while offline,
  -- like normal clients.
  void . forkIO . forever $ do
    threadDelay 5000000
    online >>= flip unless connect
  return Node
    { nodeKey = us
    , nodeDht = dht
    , nodeRelay = relayOf setup (publicKey dht)
    , nodeBootstrap = bootstrapC
    , nodeBefriend = \pk -> later $ \tox -> void (C.toxFriendAddNorequest tox (toC pk))
    , nodeOnline = online }

-- | Stop because node @i@ couldn't start, saying where it listens.
failed :: Show e => Int -> String -> Maybe Word16 -> e -> IO a
failed i udp relay e =
  fail ("node " <> show i <> " (UDP ports " <> udp <> ", relay " <> maybe "none" show relay <> "): " <> show e)

-- | Both keys are 32 bytes.
fromC :: (C.FixedBytes a, CryptoNumber b) => a -> Key b
fromC = fromMaybe (error "not a key") . Saltine.decode . C.toBytes

toC :: (C.FixedBytes a, CryptoNumber b) => Key b -> a
toC = fromMaybe (error "not a key") . C.fromBytes . Saltine.encode

main :: IO ()
main = do
  -- Our instances need libsodium set up too, even when no c-toxcore instance
  -- runs.
  sodiumInit
  hSetBuffering stdout LineBuffering
  opts <- execParser $ info (options <**> helper) (fullDesc <> progDesc "Times Tox friends connecting over real UDP on this machine")
  seen <- Seen <$> newTVarIO Map.empty <*> newTVarIO Map.empty
  seedNodes <- forM [1 .. optSeeds opts] $ \s -> do
    relay <- if optRelays opts then Just <$> freePort else return Nothing
    start (Setup (optCSeeds opts) False relay) seen (negate s) Nothing [] []
  let seeds = map nodeDht seedNodes
      relays = mapMaybe nodeRelay seedNodes
  forM_ seedNodes $ \s -> mapM_ (nodeBootstrap s) [ n | n <- seeds, n /= nodeDht s ]
  let pairs = friendPairs opts
      joiners = [1 .. optJoiners opts]
      joinerKeys = Map.fromList . zip joiners $ evalRand (replicateM (optJoiners opts) newKeyPair) (mkStdGen (optSeed opts + 1))
  warm <- Map.fromList <$> forM [optJoiners opts + 1 .. optNodes opts] (\i ->
    (i,) <$> start (Setup (optCWarm opts) (optTcpWarm opts) Nothing) seen i Nothing seeds relays)
  let keyOf i = maybe (nodeKey (warm Map.! i)) KeyPair.publicKey (Map.lookup i joinerKeys)
      friendsOf i = [ keyOf (a + b - i) | (a, b) <- Set.toList pairs, i `elem` [a, b] ]
  forM_ (Map.toList warm) $ \(i, node) -> mapM_ (nodeBefriend node) (friendsOf i)
  let lib c = if c then "c-toxcore" else "hs-toxcore" :: String
  printf "%d nodes, %d friendships, %d seeds (%s); %d join after %d s (%s, the others %s)\n"
    (optNodes opts) (Set.size pairs) (optSeeds opts) (lib (optCSeeds opts)) (optJoiners opts) (optWarmup opts)
    (lib (optCJoin opts)) (lib (optCWarm opts))
  threadDelay (optWarmup opts * 1000000)
  t0 <- Clock.getTime Clock.Monotonic
  -- Start joiners with pre-configured friends and record the timestamp, because
  -- startup is slow.
  joined <- Map.fromList <$> forM joiners (\i -> do
    started <- Clock.getTime Clock.Monotonic
    node <- start (Setup (optCJoin opts) False Nothing) seen i (Just (KeyPair.secretKey (joinerKeys Map.! i))) seeds relays
    mapM_ (nodeBefriend node) (friendsOf i)
    return (i, (started, node)))
  t1 <- Clock.getTime Clock.Monotonic
  threadDelay (optSeconds opts * 1000000)
  online <- readTVarIO (seenOnline seen)
  logs <- readTVarIO (seenLogs seen)
  let measured = [ p | p@(i, j) <- Set.toList pairs, i `elem` joiners || j `elem` joiners ]
      startOf (i, j) = maximum (t0 : [ t | k <- [i, j], Just (t, _) <- [Map.lookup k joined] ])
      after from t = fromIntegral (Clock.toNanoSecs (t - from)) / 1e9 :: Double
      both p@(i, j) = (\a b -> after (startOf p) (max a b)) <$> Map.lookup (keyOf i, keyOf j) online <*> Map.lookup (keyOf j, keyOf i) online
      times = sort (mapMaybe both measured)
      at :: Double -> Double
      at q = if null times then 0 else times !! min (length times - 1) (floor (q * fromIntegral (length times)))
  printf "the joiners took %.1f s to start\n" (after t0 t1)
  printf "connected %d of %d joiner friendships\n" (length times) (length measured)
  printf "seconds after the later end started: median %.1f, p90 %.1f, p99 %.1f, max %.1f\n"
    (at 0.5) (at 0.9) (at 0.99) (if null times then 0 else last times)
  when (length times < length measured) $
    printf "not connected: %s\n" (show [ p | p <- measured, both p == Nothing ])
  -- Report any nodes that failed to connect.
  let nodes = Map.toList (warm <> (snd <$> joined)) <> zip (map negate [1 ..]) seedNodes
  offline <- map fst <$> filterM (fmap not . nodeOnline . snd) nodes
  printf "not connected to the network: %s\n" (show offline)
  printf "saw no friend online: %s\n" $ show
    [ i | (i, _) <- nodes, i > 0, not (any (\(a, b) -> i `elem` [a, b] && Map.member (keyOf i, keyOf (a + b - i)) online) pairs) ]
  -- Print per-pair connection steps from both sides, slowest first.
  let firstAt prefix suffix i j = let from = startOf (min i j, max i j) in case [ t | (t, line) <- reverse (Map.findWithDefault [] i logs)
                                           , (Text.pack (prefix <> show (keyOf j) <> suffix)) `Text.isPrefixOf` line ] of
        []    -> "   -  "
        t : _ -> printf "%6.1f" (after from t) :: String
      side i j = unwords [ firstAt "Received DHT public key of " "" i j, firstAt "News of " ": its address" i j
                         , firstAt "Connecting to " " at " i j ]
  putStrLn "each joiner friendship, slowest first; each end: DHT key, address, handshake"
  forM_ (reverse (sort [ (t, p) | p <- measured, Just t <- [both p] ])) $ \(t, (i, j)) ->
    printf "  %4d %4d  connected %6.1f | %4d: %s | %4d: %s\n" i j t i (side i j) j (side j i)
  -- Print mutual log lines for the slowest pair.
  forM_ (take 1 (reverse (sort [ (t, p) | p <- measured, Just t <- [both p] ]))) $ \(_, p@(i, j)) ->
    forM_ [(i, j), (j, i)] $ \(a, b) -> do
      printf "node %d about %d:\n" a b
      forM_ [ (t, line) | (t, line) <- reverse (Map.findWithDefault [] a logs), Text.pack (show (keyOf b)) `Text.isInfixOf` line ] $ \(t, line) ->
        printf "  %6.1f %s\n" (after (startOf p) t) (Text.unpack line)
  -- Print the slowest pair's own onion passes, until they connected.
  forM_ (take 1 (reverse (sort [ (t, p) | p <- measured, Just t <- [both p] ]))) $ \(t, p@(i, j)) ->
    forM_ [i, j] $ \a -> do
      printf "node %d onion:\n" a
      forM_ [ (when', line) | (when', line) <- reverse (Map.findWithDefault [] a logs), Text.pack "Onion run: " `Text.isPrefixOf` line
                            , after (startOf p) when' >= -1, after (startOf p) when' <= t + 1 ] $ \(when', line) ->
        printf "  %6.1f %s\n" (after (startOf p) when') (Text.unpack line)
  -- Print what the relays saw of the slowest pair, naming nodes by DHT key.
  let name = foldr (\(n, node) f -> Text.replace (Text.pack (show (publicKey (nodeDht node)))) (Text.pack ("node " <> show n)) . f) id nodes
  forM_ (take 1 (reverse (sort [ (t, p) | p <- measured, Just t <- [both p] ]))) $ \(_, p@(i, j)) -> do
    let keys = [ Text.pack (show (publicKey (nodeDht node))) | (n, node) <- nodes, n `elem` [i, j] ]
    printf "relays about %d and %d:\n" i j
    forM_ (sort [ (t, s, line) | (s, _) <- nodes, s < 0, (t, line) <- Map.findWithDefault [] s logs, any (`Text.isInfixOf` line) keys ]) $ \(t, s, line) ->
      printf "  %6.1f relay %d: %s\n" (after (startOf p) t) (negate s) (Text.unpack (name line))
