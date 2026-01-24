{-# LANGUAGE DeriveFunctor              #-}
{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE ScopedTypeVariables        #-}
module Tox.Onion.PathSpec (spec) where

import           Test.Hspec
import           Test.QuickCheck

import           Control.Monad                      (forM_, replicateM)
import           Control.Monad.Identity             (Identity, runIdentity)
import           Control.Monad.Random               (RandT, evalRandT)
import           Control.Monad.State                (MonadState, StateT, get,
                                                     put, runStateT)
import           Control.Monad.Trans                (lift)
import           Data.Binary                        (encode)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (nub)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust, isJust)
import           System.Random                      (StdGen, mkStdGen)

import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import           Tox.Crypto.Core.Key                (CombinedKey, Nonce,
                                                     PublicKey)
import qualified Tox.Crypto.Core.Keyed              as Keyed
import           Tox.Crypto.Core.Keyed              (runNullKeyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..))
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TimedT            (TimedT, runTimedT)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (TCP, UDP))
import           Tox.Onion.Path
import qualified Tox.Onion.Tunnel                   as Tunnel

newtype TestOnionMonad a = TestOnionMonad (TimedT (RandT StdGen (StateT OnionPathState Identity)) a)
  deriving (Functor, Applicative, Monad, Timed, MonadRandomBytes)

instance MonadState OnionPathState TestOnionMonad where
  get = TestOnionMonad $ lift $ lift get
  put = TestOnionMonad . lift . lift . put

instance Keyed.Keyed TestOnionMonad where
  getCombinedKey sk pk = return $ Keyed.runNullKeyed $ Keyed.getCombinedKey sk pk

instance OnionPathMonad TestOnionMonad

runTestOnion :: Timestamp -> OnionPathState -> TestOnionMonad a -> (a, OnionPathState)
runTestOnion time s (TestOnionMonad m) =
  runIdentity
    . (`runStateT` s)
    . (`evalRandT` mkStdGen 42)
    . (`runTimedT` time)
    $ m

spec :: Spec
spec = do
  describe "isPathAlive" $ do
    it "returns True for a new path" $ property $
      \(now :: Timestamp) (path :: OnionPath) ->
        let path' = path { pathExpires = now `Time.addTime` Time.seconds 1
                         , pathLastAttempt = Nothing
                         }
        in isPathAlive now path' `shouldBe` True

    it "returns False for an expired path" $ property $
      \(now :: Timestamp) (path :: OnionPath) ->
        let path' = path { pathExpires = now `Time.addTime` Time.seconds (-1) }
        in isPathAlive now path' `shouldBe` False

    it "returns False for a timed-out unconfirmed path" $ property $
      \(now :: Timestamp) (path :: OnionPath) ->
        let path' = path { pathExpires = now `Time.addTime` Time.seconds 100
                         , pathConfirmed = False
                         , pathLastAttempt = Just $ now `Time.addTime` Time.seconds (-5)
                         , pathTries = 2
                         }
      in isPathAlive now path' `shouldBe` False

    it "lets a busy confirmed dead path expire after confirmedPathTimeout" $ do
      hops <- mapM (\p -> NodeInfo UDP (SocketAddress (IPv4 0x0100007f) p) . KeyPair.publicKey <$> KeyPair.newKeyPair) [1, 2, 3]
      let t0 = Time.fromSeconds 1000
          (p0, _) = runTestOnion t0 emptyPathState $ createPath hops 1 (Time.addTime t0 pathLifetime)
          s0 = withPaths [] [p0 { pathConfirmed = True }]
          -- Send every 3 s on the dead path. Once pathTries reaches 4,
          -- pathLastAttempt must freeze so the path times out 10 s later.
          step s t = snd $ runTestOnion (Time.fromSeconds t) s (markPathUsed 1)
          sAfter = foldl step s0 [1000, 1003, 1006, 1009, 1012, 1015, 1018]
          pAfter = fromJust . Map.lookup (slotOf 1) $ searchPaths sAfter
      pathLastAttempt pAfter `shouldBe` Just (Time.fromSeconds 1009)
      isPathAlive (Time.fromSeconds 1018) pAfter `shouldBe` True
      isPathAlive (Time.fromSeconds 1019) pAfter `shouldBe` False

  describe "relaying" $
    it "delivers a request through three relays and the response back to the sender" $ property $
      \(kpA :: KeyPair) (kpB :: KeyPair) (kpC :: KeyPair) (kp1 :: KeyPair) (kp2 :: KeyPair) (kp3 :: KeyPair)
        (retA :: CombinedKey) (retB :: CombinedKey) (retC :: CombinedKey) (nonce :: Nonce) (now :: Timestamp) ->
          let addr i = SocketAddress (IPv4 i) 33445
              node kp i = NodeInfo UDP (addr i) (KeyPair.publicKey kp)
              path = OnionPath [node kpA 2, node kpB 3, node kpC 4] [kp1, kp2, kp3] True 0 (now `Time.addTime` pathLifetime) Nothing 0
              (mReq0, _) = runTestOnion now emptyPathState (wrapPath path (addr 5) nonce (BS.pack [0x83, 1, 2, 3]))
              payload (Tunnel.Relayed _ pkt) = unRawPayload (packetPayload pkt)
              relay kp ret hop from bytes = runNullKeyed $ Tunnel.relayRequest kp ret nonce hop from bytes
              result = do
                req0 <- mReq0
                toB <- relay kpA retA 1 (addr 1) (LBS.toStrict $ encode req0)
                toC <- relay kpB retB 2 (addr 2) (payload toB)
                toD@(Tunnel.Relayed dest (Packet kind _)) <- relay kpC retC 3 (addr 3) (payload toC)
                let (request, ret3) = BS.splitAt 3 (payload toD)
                backToB <- Tunnel.relayResponse retC 3 (ret3 <> BS.pack [0x84, 9, 9])
                backToA <- Tunnel.relayResponse retB 2 (payload backToB)
                atSender <- Tunnel.relayResponse retA 1 (payload backToA)
                return (dest, kind, request, atSender)
          in result `shouldBe` Just (Tunnel.ToUdp (addr 5), PacketKind.AnnounceRequest, BS.pack [1, 2, 3],
                                     Tunnel.Relayed (Tunnel.ToUdp (addr 1)) (Packet PacketKind.AnnounceResponse (RawPayload $ BS.pack [9, 9])))

  describe "selectOrCreatePath" $ do
    it "lazily populates only the selected slot, leaving the other table empty" $ property $
      \(now :: Timestamp) (nodes :: [NodeInfo]) dest ->
        length nodes >= 3 ==>
          let (mPath, finalState) = runTestOnion now emptyPathState (selectOrCreatePath Announcing False [] nodes nodes dest Nothing)
          in isJust mPath && Map.size (announcePaths finalState) == 1 && Map.null (searchPaths finalState)

    -- With new first hops for every path, we would get a bad one sooner or later.
    it "keeps the first hops when paths expire, and one for each friend" $ do
      (dest, known) <- network
      let selects = concat [ [ selectOrCreatePath (Searching friend) False [] known known dest Nothing | friend <- [0 .. 2] ] | _ <- [1 .. 20 :: Int] ]
          go (s, used) hour = (s', used ++ [ hopNumbered paths ])
            where (paths, s') = runTestOnion (Time.fromSeconds (3600 * hour)) s (sequence selects)
          hopNumbered paths = [ nub [ NodeInfo.publicKey <$> take 1 (pathNodes path) | (k, Just path) <- zip [0 ..] paths, k `mod` 3 == friend ] | friend <- [0 .. 2 :: Int] ]
          (_, hops) = foldl go (emptyPathState, []) [1 .. 5]
      map length (concat hops) `shouldBe` replicate 15 1
      length (nub hops) `shouldBe` 1
      length (nub (concat (concat (take 1 hops)))) `shouldBe` 3

    it "replaces a first hop that doesn't answer on two paths, but not for one" $ do
      (dest, known) <- network
      let use = selectOrCreatePath (Searching 0) False [] known known dest Nothing
          startOf = maybe [] (take 1 . pathNodes)
          (paths, s1) = runTestOnion (Time.fromSeconds 1000) emptyPathState (replicateM 20 use)
          nums = nub [ pathNum path | Just path <- paths ]
          unanswered t s used = snd $ runTestOnion (Time.fromSeconds t) s (mapM_ expectAnswer used)
          startsAt t s = let (path, _) = runTestOnion (Time.fromSeconds t) s use in startOf path
          silent = unanswered 1000 s1 (concat (replicate 2 nums))
          answered = snd $ runTestOnion (Time.fromSeconds 1001) silent (mapM_ markPathConfirmed (take 1 nums))
          old = concat (take 1 (map startOf paths))
      length nums `shouldBe` 2
      -- A later node on the path may be the reason.
      startsAt 1010 (unanswered 1000 s1 (replicate 9 (minimum nums))) `shouldBe` old
      -- It needs time to answer.
      startsAt 1003 silent `shouldBe` old
      startsAt 1010 answered `shouldBe` old
      (null (startsAt 1004 silent), startsAt 1004 silent == old) `shouldBe` (False, False)

    it "starts at a relay only while UDP doesn't work" $ do
      (dest, known) <- network
      let relays = [ node { protocol = TCP } | node <- take 3 known ]
          select tcpOnly = selectOrCreatePath Announcing tcpOnly relays (if tcpOnly then relays else known) known dest Nothing
          (paths, _) = runTestOnion (Time.fromSeconds 1000) emptyPathState (mapM select [False, True, False])
      map (fmap (map protocol . take 1 . pathNodes)) paths `shouldBe` [Just [UDP], Just [TCP], Just [UDP]]

    it "takes the path of the first request again, even if it has another first hop now" $ do
      (dest, known) <- network
      let relays = [ node { protocol = TCP } | node <- take 3 known ]
          select count = selectOrCreatePath Announcing True (take count relays) (take count relays) known dest
          (paths, first) = runTestOnion (Time.fromSeconds 1000) emptyPathState (replicateM 50 (select 1 Nothing))
          nums = nub [ pathNum path | Just path <- paths ]
          again num = fst $ runTestOnion (Time.fromSeconds 1001) first (select 3 (Just num))
      length nums `shouldBe` 6
      map (fmap pathNum . again) nums `shouldBe` map Just nums

    -- Our first relay is connected before the others.
    it "doesn't keep one relay as all first hops once there are more" $ do
      (dest, known) <- network
      let relays = [ node { protocol = TCP } | node <- take 3 known ]
          select count = selectOrCreatePath Announcing True (take count relays) (take count relays) known dest Nothing
          starts s = length . nub . map (NodeInfo.publicKey . hopNode) $ Map.elems (firstHops s)
          (_, first) = runTestOnion (Time.fromSeconds 1000) emptyPathState (replicateM 50 (select 1))
          (_, later) = runTestOnion (Time.fromSeconds 1010) first (replicateM 50 (select 3))
      (starts first, starts later) `shouldBe` (1, 3)

    -- The destination must not find out who we are.
    it "doesn't start at the destination, even if there are only a few nodes" $ do
      dest <- KeyPair.publicKey <$> KeyPair.newKeyPair
      others <- replicateM 7 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let starts use count = [ NodeInfo.publicKey <$> take 1 (pathNodes path) | Just path <- paths ]
            where
              known = [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 .. count] (dest : others) ]
              select = selectOrCreatePath (use known) False [] known known dest Nothing
              (paths, _) = runTestOnion (Time.fromSeconds 1000) emptyPathState (replicateM 100 select)
      forM_ [starts use count | use <- [const Announcing, Trying], count <- [3, 8]] $ \firsts -> do
        length firsts `shouldBe` 100
        firsts `shouldNotContain` [[dest]]

    it "takes a new path through the given nodes for each try, and a late answer still finds it" $ do
      (dest, known) <- network
      let some = take 3 known
          try = selectOrCreatePath (Trying some) False [] known some dest Nothing
          (tried, s1) = runTestOnion (Time.fromSeconds 1000) emptyPathState (replicateM 40 try)
          nums = [ pathNum path | Just path <- tried ]
          answer num = fst . runTestOnion (Time.fromSeconds 1008) s1 $ markPathConfirmed num >> findPath num
      length (nub nums) `shouldBe` 40
      concat [ drop 1 (pathNodes path) | Just path <- tried ] `shouldSatisfy` all (`elem` some)
      map (fmap pathNum . answer) nums `shouldBe` map Just nums

    it "rejects UDP paths in TCP-only mode and TCP paths whose relay disconnected" $ do
      hops <- mapM (\p -> NodeInfo UDP (SocketAddress (IPv4 0x0100007f) p) . KeyPair.publicKey <$> KeyPair.newKeyPair) [1, 2, 3]
      relay <- NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 443) . KeyPair.publicKey <$> KeyPair.newKeyPair
      let t0 = Time.fromSeconds 1000
          (udpPath, _) = runTestOnion t0 emptyPathState $ createPath hops 1 (Time.addTime t0 pathLifetime)
          (tcpPath, _) = runTestOnion t0 emptyPathState $ createPath (relay : drop 1 hops) 2 (Time.addTime t0 pathLifetime)
      isPathUsable t0 False [] udpPath `shouldBe` True
      isPathUsable t0 True [] udpPath `shouldBe` False
      isPathUsable t0 True [relay] tcpPath `shouldBe` True
      isPathUsable t0 True [] tcpPath `shouldBe` False

  describe "pickNodes" $ do
    it "always returns exactly 3 nodes if available" $ property $
      \(nodes :: [NodeInfo]) ->
        length nodes >= 3 ==>
          let (pNodes, _) = runTestOnion (Time.fromMillis 0) emptyPathState (pickNodes nodes)
          in length pNodes == 3

    it "takes each node from another host, if it can" $ do
      keys <- map KeyPair.publicKey <$> replicateM 23 KeyPair.newKeyPair
      let hosts = replicate 20 1 ++ [2, 3, 4]
          nodes = [ NodeInfo UDP (SocketAddress (IPv4 host) port) key | (host, port, key) <- zip3 hosts [33445 ..] keys ]
          (picked, _) = runTestOnion (Time.fromMillis 0) emptyPathState (replicateM 100 (pickNodes nodes))
          hostOf node = let SocketAddress host _ = address node in host
      map (length . nub . map hostOf) picked `shouldBe` replicate 100 3

    it "prefers distinct addresses when a restarted node shares a port with its old key" $ do
      k1 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      k2 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      k3 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      k4 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let addr p = SocketAddress (IPv4 0x0100007f) p
          -- k1 and k4 share port 10; k2 and k3 have distinct ports.
          nodes = [ NodeInfo UDP (addr 10) k1, NodeInfo UDP (addr 20) k2
                  , NodeInfo UDP (addr 30) k3, NodeInfo UDP (addr 10) k4 ]
          (pNodes, _) = runTestOnion (Time.fromMillis 0) emptyPathState (pickNodes nodes)
      length (nub (map address pNodes)) `shouldBe` 3

-- | A destination, and enough nodes on different hosts.
network :: IO (PublicKey, [NodeInfo])
network = do
  dest <- KeyPair.publicKey <$> KeyPair.newKeyPair
  keys <- replicateM 20 (KeyPair.publicKey <$> KeyPair.newKeyPair)
  return (dest, [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 ..] keys ])
