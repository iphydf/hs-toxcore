{-# LANGUAGE RankNTypes          #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.DHT.NatSpec (spec) where

import           Control.Monad.Identity             (runIdentity)
import           Control.Monad.Random               (evalRandT)
import           Control.Monad.State                (runStateT)
import           Data.List                          (foldl', nub)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Core.Log                       (runNoLog)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (Timestamp)
import           Tox.Crypto.Core.Key                (PublicKey)
import qualified Tox.Crypto.Core.Keyed              as KeyedT
import qualified Tox.DHT.DhtState                   as DhtState
import           Tox.DHT.DhtState                   (DhtState)
import qualified Tox.DHT.Nat                        as Nat
import qualified Tox.DHT.Operation                  as Operation
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import qualified Tox.Network.Core.Networked         as Networked
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.TimedT            as TimedT
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))

-- | Build a documentation-range address not treated as a LAN address.
at :: Int -> SocketAddress
at n = SocketAddress (IPv4 $ tupleToHostAddress (198, 51, 100, fromIntegral n)) 33445

-- | Build a searched node reported at a single address by client list nodes.
reported :: Timestamp -> PublicKey -> [PublicKey] -> DhtState -> DhtState
reported time friend keys st0 = foldl' (\st n -> DhtState.recordReturned time n target st) added nodes
  where
    nodes = zipWith (\i pk -> NodeInfo UDP (at i) pk) [1 ..] keys
    target = NodeInfo UDP (at 100) friend
    added = foldl' (flip (DhtState.addNode time)) (DhtState.addSearchKey time friend st0) nodes

-- | Run a node action and return the sent packets.
run :: Operation.ArbStdGen -> Timestamp -> DhtState -> (forall m. Operation.DhtNodeMonad m => m a)
    -> ((a, DhtState), [Networked.NetworkAction])
run seed time st act = runIdentity
  . Networked.runNetworkLogged
  . (`runStateT` st)
  . runNoLog
  . (`evalRandT` Operation.unwrapArbStdGen seed)
  . (`TimedT.runTimedT` time)
  . (`KeyedT.evalKeyedT` KeyedT.emptyKeyRing)
  $ act

-- | Count sent NAT pings.
punch :: Operation.ArbStdGen -> Timestamp -> DhtState -> (Int, DhtState)
punch seed time st =
  let ((_, st'), sent) = run seed time st Nat.runDue
  in (length [ () | Networked.SendPacket _ (Packet PacketKind.Crypto _) <- sent ], st')

spec :: Spec
spec = describe "Hole punching" $ do
  it "pings a node that others report, once they do and then every 3 s" $ property $
    \(seed :: Operation.ArbStdGen) (time :: Timestamp) (friend :: PublicKey) ->
      forAll (nub <$> vectorOf 4 arbitrary) $ \keys -> length keys == 4 && friend `notElem` keys ==>
        let st = reported time friend keys (Operation.initTestDhtState seed time)
            (pings, st') = punch seed time st
        in (Nat.nextDue st, pings > 0, Nat.nextDue st')
             `shouldBe` (Just time, True, Just (Time.addTime time (Time.seconds 3)))

  it "doesn't ping a node it reaches itself, until that runs out" $ property $
    \(seed :: Operation.ArbStdGen) (time :: Timestamp) (friend :: PublicKey) ->
      forAll (nub <$> vectorOf 4 arbitrary) $ \keys -> length keys == 4 && friend `notElem` keys ==>
        let st = DhtState.addNode time (NodeInfo UDP (at 100) friend)
               $ reported time friend keys (Operation.initTestDhtState seed time)
            (pings, st') = punch seed time st
        in (pings, Nat.nextDue st') `shouldBe` (0, Just (Time.addTime time (Time.seconds 122)))

  it "sends directly to a node that it reaches itself" $ property $
    \(seed :: Operation.ArbStdGen) (time :: Timestamp) (friend :: PublicKey) ->
      forAll (nub <$> vectorOf 4 arbitrary) $ \keys -> length keys == 4 && friend `notElem` keys ==>
        let known = reported time friend keys (Operation.initTestDhtState seed time)
            node = NodeInfo UDP (at 100) friend
            packet = Packet PacketKind.Crypto (RawPayload mempty)
            receivers st = [ to | Networked.SendPacket to _ <- snd (run seed time st (Nat.routeToFriend friend packet)) ]
        in (length (receivers known), receivers (DhtState.addNode time node known)) `shouldBe` (4, [node])
