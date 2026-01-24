{-# LANGUAGE DeriveFunctor              #-}
{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE ScopedTypeVariables        #-}
module Tox.Onion.PathSpec (spec) where

import           Test.Hspec
import           Test.QuickCheck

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
import           Tox.Crypto.Core.Key                (CombinedKey, Nonce)
import qualified Tox.Crypto.Core.Keyed              as Keyed
import           Tox.Crypto.Core.Keyed              (runNullKeyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..))
import           Tox.Network.Core.HostAddress       (HostAddress (..))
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
      \(now :: Timestamp) (nodes :: [NodeInfo]) ->
        length nodes >= 3 ==>
          let (mPath, finalState) = runTestOnion now emptyPathState (selectOrCreatePath True False [] nodes nodes Nothing)
          in isJust mPath && Map.size (announcePaths finalState) == 1 && Map.null (searchPaths finalState)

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
