{-# LANGUAGE OverloadedStrings #-}
module Tox.SpecComplianceSpec (spec) where

import           Control.Monad.Identity             (runIdentity)
import           Data.Binary                        (Binary)
import qualified Data.Binary                        as Binary
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Maybe                         (fromJust)
import           Test.Hspec

import qualified Tox.Core.Time                      as Time
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (PlainText (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Keyed              as Keyed
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import qualified Tox.DHT.DhtPacket                  as DhtPacket
import           Tox.DHT.DhtRequestPacket           (DhtRequestPacket (..))
import           Tox.DHT.NodesRequest               (NodesRequest (..))
import           Tox.DHT.NodesResponse              (NodesResponse (..))
import           Tox.DHT.PingPacket                 (PingPacket (..))
import           Tox.DHT.RpcPacket                  (RequestId (..),
                                                     RpcPacket (..))
import           Tox.FromToxcore
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (NodeInfo))
import           Tox.Network.Core.Packet            (Packet (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Client             as Client
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Onion.RPC                      as RPC

encode :: Binary a => a -> ByteString
encode = LBS.toStrict . Binary.encode

spec :: Spec
spec = describe "DHT, onion and relay packets" $
  it "are the same as in toxcore" $ do
    let nonce = same 0x42
        (us, them, real) = (sameKeys 0x12, sameKeys 0x22, sameKeys 0x11)
        v4 n = SocketAddress (IPv4 (tupleToHostAddress (198, 51, 100, n)))
        v6 n = SocketAddress (IPv6 (0x20010db8, 0, 0, n))
        node transport key addr = NodeInfo transport addr (publicKey (sameKeys key))
        nodes = [node UDP 1 (v4 1 33445), node UDP 2 (v6 2 33446), node TCP 3 (v4 3 3389), node TCP 4 (v6 4 443)]
        there = v4 9 33445

        sealed from to = Box.encrypt (fromJust $ CombinedKey.precompute (secretKey from) (publicKey to)) nonce
        toThem = fromJust . DhtPacket.encrypt us (publicKey them) nonce
        -- The first one is what toxcore uses in requests.
        (asked, answered) = (RequestId 0x0042424242424242, RequestId 0x0102030405060708)
        rpc kind number payload = encode . Packet kind . toThem . Box.encode $ RpcPacket payload number

        announce = encode . Packet PacketKind.AnnounceRequest . RPC.AnnounceRequest nonce (publicKey real) . sealed real them . Box.encode $
          RPC.AnnounceRequestPayload (same 0x77) (publicKey real) (publicKey (sameKeys 0x34)) 0x0102030405060708
        path = Path.OnionPath [node UDP 1 (v4 1 33445), node UDP 2 (v4 2 33446), node UDP 3 (v6 3 33447)] (map sameKeys [0x31, 0x32, 0x33])
          False 0 (Time.fromMillis 0) Nothing 0
        onion = runIdentity $ Keyed.evalKeyedT (Path.wrapPath path there nonce announce) Keyed.emptyKeyRing
    [ ("nodes", BS.concat (map encode nodes))
      , ("ping request", rpc PacketKind.PingRequest asked PingRequest)
      , ("ping response", rpc PacketKind.PingResponse answered PingResponse)
      , ("nodes request", rpc PacketKind.NodesRequest asked (NodesRequest (publicKey (sameKeys 5))))
      , ("nodes response", rpc PacketKind.NodesResponse answered (NodesResponse (take 1 nodes)))
      , ("NAT ping", encode . Packet PacketKind.Crypto . DhtRequestPacket (publicKey them) . toThem . PlainText $ BS.pack (0xfe : 0 : [1 .. 8]))
      , ("announce request", announce)
      , ("onion", encode (Packet PacketKind.OnionRequest0 (fromJust onion)))
      , ("data request", encode . Packet PacketKind.OnionDataRequest $
          RPC.DataRouteRequest (publicKey (sameKeys 0x21)) nonce (publicKey (sameKeys 0x42)) (sealed (sameKeys 0x42) (sameKeys 0x35) (PlainText "\x40hello")))
      , ("relay handshake", snd . fromJust $ Client.newRelayConnection us (sameKeys 0x42) nonce nonce (node TCP 0x22 there))
      ] `shouldEqual`
      [ ("nodes", "f764a1c185c9836a962272b9916eeb716fcb4304a107b4fd70799ef896732e2f")
      , ("ping request", "430f80b196952c15782161a870979b6ab7b2ab52a6fee64a1d50cb4ba88e7be4")
      , ("ping response", "b0bf71f400733f29d75480eefdc33fdb984d1edff3fed25cd68ba21dece64c53")
      , ("nodes request", "c2319ce9f0209b482fb58821ee6fd81f3d63395ca00e100dcc73e3db3b60b6a3")
      , ("nodes response", "b7c6188da77fb57e36f7924b82e42fc22b9a471b90bd3d364531026a62c04819")
      , ("NAT ping", "cc3e7ac870b206d5acc07ce58f4c5d53d686845be70a75606458ad392e599dee")
      , ("announce request", "16feed4e34abad7d8645a76d66d4625e7c1e8d79f1569833a6001665f8c40f88")
      , ("onion", "ddd7944044f03fcf179d1f983f701d429c65e0c4ad3a469cf853c4f7e8fd9f26")
      , ("data request", "601006226a17493c5e702f9a83c3cef5b1358597e0427f8952600cc4ac0ed373")
      , ("relay handshake", "34ff66d8b386f08217e480491d3b1b1f4d40bbb53f45ad67d4651befd92b884d")
      ]
