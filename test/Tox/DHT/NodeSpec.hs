{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.DHT.NodeSpec (spec) where

import           Test.Hspec
import           Test.QuickCheck

import           Control.Monad.Identity      (runIdentity)
import           Control.Monad.Random        (evalRandT)
import           Control.Monad.State         (runStateT)
import qualified Data.ByteString             as BS
import           Data.Maybe                  (fromJust)
import           Data.Word                   (Word8)

import           Tox.Core.Log                (runNoLog)
import           Tox.Core.Time
import qualified Tox.Crypto.Core.Box         as Box
import qualified Tox.Crypto.Core.CombinedKey as CombinedKey
import           Tox.Crypto.Core.Key         (Nonce, PublicKey)
import qualified Tox.Crypto.Core.Keyed       as KeyedT
import qualified Tox.Crypto.Core.KeyPair     as KP
import qualified Tox.DHT.DhtPacket           as DhtPacket
import           Tox.DHT.DhtRequestPacket    (DhtRequestPacket (..))
import           Tox.DHT.DhtState            as DhtState
import           Tox.DHT.Node
import           Tox.DHT.Operation
import qualified Tox.DHT.PingPacket          as Ping
import           Tox.DHT.RpcPacket
import qualified Tox.Network.Core.Encoding   as Encoding
import qualified Tox.Network.Core.Networked  as Networked
import           Tox.Network.Core.NodeInfo
import           Tox.Network.Core.Packet
import           Tox.Network.Core.PacketKind as PacketKind
import qualified Tox.Network.Core.TimedT     as TimedT

spec :: Spec
spec = do
  describe "handleIncomingPacket" $ do
    it "ignores malformed packets" $ property $
      \(seed :: ArbStdGen) (time :: Timestamp) (from :: NodeInfo) ->
        let dhtState = initTestDhtState seed time
            packet = Packet PacketKind.PingRequest "malformed"
            (_, finalState) = runTestDhtNode seed time dhtState (handleIncomingPacket from packet)
        in finalState `shouldBe` dhtState

    it "dispatches valid PingRequest" $ property $
      \(seed :: ArbStdGen) (time :: Timestamp) (sender :: KP.KeyPair) (from :: NodeInfo) (rid :: RequestId) ->
        let dhtState = initTestDhtState seed time
            kp = dhtKeyPair dhtState
            rpc = RpcPacket Ping.PingRequest rid
            nonce = read "\"000000000000000000000000000000000000000000000000\""
            dhtPkt = fromJust $ DhtPacket.encode sender (KP.publicKey kp) nonce rpc
            packet = Packet PacketKind.PingRequest (Encoding.encode dhtPkt)

            ((_, _), events) = runIdentity
              . Networked.runNetworkLogged
              . (`runStateT` dhtState)
              . runNoLog
              . (`evalRandT` unwrapArbStdGen seed)
              . (`TimedT.runTimedT` time)
              . (`KeyedT.evalKeyedT` KeyedT.emptyKeyRing)
              $ handleIncomingPacket from packet
        in KP.publicKey sender /= KP.publicKey kp ==>
             any (\(Networked.SendPacket _ (Packet kind _)) -> kind == PacketKind.PingResponse) events

  describe "requestToUs" $
    it "reads a DHT request for us, and not one for another key" $ property $
      \(seed :: ArbStdGen) (time :: Timestamp) (sender :: KP.KeyPair) (other :: PublicKey) (nonce :: Nonce) (plain :: [Word8]) ->
        let dhtState = initTestDhtState seed time
            ours = KP.publicKey (dhtKeyPair dhtState)
            bytes = BS.pack plain
            shared = fromJust $ CombinedKey.precompute (KP.secretKey sender) ours
            request to = Encoding.encode . DhtRequestPacket to $
              DhtPacket.DhtPacket (KP.publicKey sender) nonce (Box.encrypt shared nonce (Box.PlainText bytes))
            read' to = evalTestDhtNode seed time dhtState (requestToUs (request to))
        in KP.publicKey sender /= ours && other /= ours ==>
             (read' ours, read' other) `shouldBe` (Just (KP.publicKey sender, bytes), Nothing)
