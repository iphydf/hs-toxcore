{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE StrictData #-}
-- | Run local Tox instances across standard workloads and fail if live heap
-- size grows after major GC. Print the cost per workload. Space leaks may only
-- appear under optimisation because -O0 leaves fields boxed and lets GC collect
-- referenced values. Run this in the optimised cabal build as well.
module Main (main) where

import           Control.Concurrent                 (forkIO, threadDelay)
import           Control.Exception                  (handleJust)
import           Control.Monad                      (forM, forM_, forever,
                                                     replicateM_, unless, void,
                                                     when)
import qualified Data.Binary                        as Binary
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.IORef                         (IORef, atomicModifyIORef',
                                                     newIORef, readIORef,
                                                     writeIORef)
import           Data.List                          (sortOn)
import qualified Data.List                          as List
import qualified Data.Map.Strict                    as Map
import           Data.Ord                           (Down (..))
import qualified Data.Text                          as Text
import qualified GHC.Stats                          as Stats
import qualified Network.Socket                     as Socket
import qualified Network.Socket.ByteString          as SocketBS
import           System.Environment                 (getArgs)
import           System.Exit                        (exitFailure)
import           System.IO                          (BufferMode (..),
                                                     hSetBuffering, stdout)
import           System.Mem                         (performMajorGC)
import           System.Timeout                     (timeout)
import           Text.Printf                        (printf)

import           Tox.Application.Lanes              (Lane (..))
import qualified Tox.Application.Tox                as Tox
import           Tox.Application.Tox                (Event (..), Tox)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import qualified Tox.Crypto.Core.Nonce              as Nonce
import qualified Tox.DHT.DhtPacket                  as DhtPacket
import           Tox.DHT.NodesRequest               (NodesRequest (..))
import           Tox.DHT.RpcPacket                  (RequestId (..),
                                                     RpcPacket (..))
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.PortNumber        (PortNumber (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))

-- | Timing and threshold settings. The defaults keep CI runs short; pass
-- @--intense@ locally for longer warm-up, longer measurement and a tighter
-- growth limit.
data Config = Config
  { cfgSettle        :: Int
  , cfgWarmUp        :: Int
  , cfgHostileWarmUp :: Int
  , cfgLength        :: Int
  , cfgMaxGrowth     :: Double
  }

defaultConfig, intenseConfig :: Config
defaultConfig = Config
  { cfgSettle        = 10
  , cfgWarmUp        = 3
  , cfgHostileWarmUp = 20
  , cfgLength        = 15
  , cfgMaxGrowth     = 50000
  }

-- | Steady work stays within 27 KB/s over a long run, and the space leak fixed
-- on 2026-11-07 grew around 100 KB/s.
intenseConfig = Config
  { cfgSettle        = 20
  , cfgWarmUp        = 10
  , cfgHostileWarmUp = 90
  , cfgLength        = 60
  , cfgMaxGrowth     = 30000
  }

-- | Parse @--intense@, optional run length in seconds, and optional workload
-- names (all workloads if none are named).
parseArgs :: [String] -> (Config, [String])
parseArgs args =
  let (intense, rest) = case args of
        "--intense" : xs -> (True, xs)
        xs               -> (False, xs)
      base = if intense then intenseConfig else defaultConfig
  in case rest of
    s : ns | [(seconds, "")] <- reads s -> (base { cfgLength = seconds }, ns)
    ns                                  -> (base, ns)

-- | Forward instance events to the active workload handler.
data Peer = Peer
  { peerTox     :: Tox
  , peerHandler :: IORef (Event -> IO ())
  }

newPeer :: IO Peer
newPeer = do
  tox <- Tox.new Tox.defaultOptions { Tox.optLocalDiscovery = False } >>= either (fail . show) pure
  handler <- newIORef (const (pure ()))
  -- Loop until stopped.
  void . forkIO . handleJust stopped pure . forever $ Tox.nextEvent tox >>= \e -> readIORef handler >>= ($ e)
  pure (Peer tox handler)

stopped :: Tox.ToxStopped -> Maybe ()
stopped _ = Just ()

nodeOf :: Tox -> NodeInfo
nodeOf t = NodeInfo UDP
  (SocketAddress (IPv4 (Socket.tupleToHostAddress (127, 0, 0, 1))) (PortNumber (Tox.selfUdpPort t)))
  (Tox.selfDhtId t)

-- | A workload, given the peers that run it. It returns an action that stops
-- it.
type Workload = Peer -> Peer -> Peer -> IO (IO ())

every :: Int -> IO () -> IO (IO ())
every millis act = do
  running <- newIORef True
  void . forkIO . handleJust stopped pure $
    let go = readIORef running >>= \r -> when r (act >> threadDelay (millis * 1000) >> go) in go
  pure (writeIORef running False)

handle :: Peer -> (Event -> IO ()) -> IO ()
handle p = writeIORef (peerHandler p)

idle :: Workload
idle _ _ _ = pure (pure ())

-- | Simulate a device answering requests from home.
lossless :: Workload
lossless a b _ = do
  handle b $ \case
    FriendLosslessPacket pk _ -> void $ Tox.friendSendLosslessPacket (peerTox b) pk (BS.cons 160 (BS.replicate 400 7))
    _ -> pure ()
  every 100 . void $ Tox.friendSendLosslessPacket (peerTox a) (Tox.selfPublicKey (peerTox b)) (BS.pack [160, 1, 2, 3])

messages :: Workload
messages a b _ = do
  handle b $ \case
    FriendMessage pk ty text -> void $ Tox.friendSendMessage (peerTox b) pk ty text
    _ -> pure ()
  every 50 . void $ Tox.friendSendMessage (peerTox a) (Tox.selfPublicKey (peerTox b)) Tox.MessageNormal (BS.replicate 200 65)

-- | Transfer a 1 MB file repeatedly after completion.
files :: Workload
files a b _ = do
  let file = BS.replicate 1000000 7
      to = Tox.selfPublicKey (peerTox b)
      send = void $ Tox.fileSend (peerTox a) to Tox.fileKindData (fromIntegral (BS.length file)) Nothing (BS.pack [102])
  handle a $ \case
    FileChunkRequest pk _ _ 0 | pk == to -> send
    FileChunkRequest pk n position len | pk == to ->
      void $ Tox.fileSendChunk (peerTox a) pk n position (BS.take len (BS.drop (fromIntegral position) file))
    _ -> pure ()
  handle b $ \case
    FileReceive pk n _ _ _ _ -> void $ Tox.fileControl (peerTox b) pk (Tox.Incoming n) Tox.FileResume
    _ -> pure ()
  send
  pure (pure ())

-- | Run a three-peer conference with periodic messages.
conference :: Workload
conference a b c = do
  forM_ [b, c] $ \p -> handle p $ \case
    ConferenceInvite friend _ cookie -> void $ Tox.conferenceJoin (peerTox p) friend cookie
    _ -> pure ()
  g <- Tox.conferenceNew (peerTox a) >>= maybe (fail "No conference") pure
  forM_ [b, c] $ \p -> Tox.conferenceInvite (peerTox a) (Tox.selfPublicKey (peerTox p)) g
  stops <- forM [a, b, c] $ \p -> every 200 $
    Tox.conferenceList (peerTox p) >>= mapM_ (\g' -> Tox.conferenceSendMessage (peerTox p) g' Tox.MessageNormal (BS.replicate 100 66))
  pure (sequence_ stops >> void (Tox.conferenceDelete (peerTox a) g))

-- | A friend sends as fast as it can to a client that is slow to take events.
flood :: Workload
flood a b _ = do
  handle b $ const (threadDelay 10000)
  every 1 . replicateM_ 10 . void $
    Tox.friendSendLosslessPacket (peerTox a) (Tox.selfPublicKey (peerTox b)) (BS.cons 160 (BS.replicate 1000 7))

-- | Flood Nodes Requests at maximum rate using a fresh key per packet.
requests :: Workload
requests _ b _ = do
  sock <- Socket.socket Socket.AF_INET Socket.Datagram Socket.defaultProtocol
  let to = Socket.SockAddrInet (fromIntegral (Tox.selfUdpPort (peerTox b))) (Socket.tupleToHostAddress (127, 0, 0, 1))
      send = do
        keys <- KeyPair.newKeyPair
        nonce <- Nonce.newNonce
        key <- KeyPair.publicKey <$> KeyPair.newKeyPair
        let request = RpcPacket (NodesRequest key) (RequestId 0)
        forM_ (DhtPacket.encode keys (Tox.selfDhtId (peerTox b)) nonce request) $ \dhtPkt -> do
          let packet = Packet PacketKind.NodesRequest dhtPkt
          void $ SocketBS.sendTo sock (LBS.toStrict (Binary.encode packet)) to
  -- Leave the socket open because a send may still be in flight.
  every 1 (replicateM_ 2 send)

-- | Live bytes after a major GC.
live :: IO Double
live = performMajorGC >> fromIntegral . Stats.gcdetails_live_bytes . Stats.gc <$> Stats.getRTSStats

-- | Growth per second, with a sample each second, from the lowest value in the
-- first third to the lowest in the last third. Live bytes swing with the
-- contents of capped queues, but a leak raises the lowest value.
growth :: [Double] -> Double
growth ys = (minimum (drop (n - third) ys) - minimum (take third ys)) / fromIntegral (n - third)
  where
    n = length ys
    third = max 1 (n `div` 3)

-- | Return 'True' if live memory remains under 'cfgMaxGrowth' and all sizes fit
-- limits.
measure :: Config -> (String, Int, Workload) -> Peer -> Peer -> Peer -> IO Bool
measure cfg (name, warm, workload) a b c = do
  let seconds = cfgLength cfg
      limit = cfgMaxGrowth cfg
  stop <- workload a b c
  threadDelay (warm * 1000000)
  before <- Stats.getRTSStats
  measured <- forM [1 .. seconds] $ \_ -> threadDelay 1000000 >> ((,) <$> live <*> overLimit)
  after <- Stats.getRTSStats
  busiest <- take 3 . sortOn (Down . laneTotal . snd) . Map.toList . Map.unionsWith add
    <$> mapM (Tox.timings . peerTox) [a, b, c]
  largest <- take 3 . sortOn (Down . Tox.sizeCount) . concat <$> mapM (Tox.sizes . peerTox) [a, b, c]
  stop
  mapM_ (\p -> handle p (const (pure ()))) [a, b, c]
  let samples = map fst measured
      over = List.nub (concatMap snd measured)
      grown = growth samples
      spent f = fromIntegral (f after - f before) :: Double
      perSecond = fromIntegral seconds :: Double
      megabytes = (/ 1e6)
      ok = grown <= limit && null over
  printf "%-11s live %5.1f to %5.1f MB, %6.1f KB/s; allocated %6.1f MB/s; GC %4.1f%% of CPU%s\n"
    name (megabytes (sum (take 1 samples))) (megabytes (sum (take 1 (reverse samples)))) (grown / 1000)
    (megabytes (spent Stats.allocated_bytes) / perSecond)
    (100 * spent Stats.gc_cpu_ns / max 1 (spent Stats.cpu_ns))
    ((if grown <= limit then "" else "  GROWS") ++ concatMap ("  OVER " ++) over)
  -- Last 10 s across all three peers.
  printf "            busiest: %s\n" $ List.intercalate ", "
    [ printf "%s %d ms in %d" (Text.unpack name') (laneTotal l `div` 1000000) (laneCount l) :: String | (name', l) <- busiest ]
  printf "            largest: %s\n" $ List.intercalate ", "
    [ printf "%s %d" (Text.unpack (Tox.sizeName z)) (Tox.sizeCount z) :: String | z <- largest ]
  pure ok
  where
    add (Lane n t w) (Lane n' t' w') = Lane (n + n') (t + t') (max w w')
    overLimit = map (Text.unpack . Tox.sizeName) . filter Tox.overLimit . concat <$> mapM (Tox.sizes . peerTox) [a, b, c]

-- | Make the two friends, and wait until each is online to the other.
befriend :: Peer -> Peer -> IO ()
befriend p q = do
  online <- newIORef (0 :: Int)
  let seen = atomicModifyIORef' online (\n -> (n + 1, ()))
  forM_ [(p, q), (q, p)] $ \(x, y) -> do
    handle x $ \case
      FriendConnectionChanged pk status | pk == Tox.selfPublicKey (peerTox y), status /= Tox.NotConnected -> seen
      _ -> pure ()
    void $ Tox.friendAddNoRequest (peerTox x) (Tox.selfPublicKey (peerTox y))
  let wait = readIORef online >>= \n -> unless (n >= 2) (threadDelay 100000 >> wait)
  timeout (60 * 1000000) wait >>= maybe (fail "The friends didn't come online") pure

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  (cfg, names) <- parseArgs <$> getArgs
  let chosen = [ w | w@(name, _, _) <- workloads cfg, null names || name `elem` names ]
  enabled <- Stats.getRTSStatsEnabled
  unless enabled $ fail "Run with +RTS -T"
  helpers <- mapM (const newPeer) [1 .. 3 :: Int]
  [a, b, c] <- mapM (const newPeer) [1 .. 3 :: Int]
  let everyone = map peerTox (a : b : c : helpers)
  sequence_ [Tox.bootstrap p (nodeOf q) | p <- everyone, q <- everyone, Tox.selfPublicKey p /= Tox.selfPublicKey q]
  befriend a b
  befriend a c
  threadDelay (cfgSettle cfg * 1000000)
  oks <- forM chosen $ \w -> measure cfg w a b c
  mapM_ Tox.kill everyone
  unless (and oks) exitFailure
  where
    workloads cfg =
      [ ("idle", cfgWarmUp cfg, idle)
      , ("lossless", cfgWarmUp cfg, lossless)
      , ("messages", cfgWarmUp cfg, messages)
      , ("files", cfgWarmUp cfg, files)
      , ("conference", cfgWarmUp cfg, conference)
      , ("flood", cfgHostileWarmUp cfg, flood)
      , ("requests", cfgHostileWarmUp cfg, requests)
      ]
