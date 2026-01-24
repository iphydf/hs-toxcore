{-# LANGUAGE FlexibleContexts    #-}
{-# LANGUAGE RankNTypes          #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.DHT.Node where

import           Data.Binary                 (Binary)
import qualified Data.ByteString             as BS
import           Data.Foldable               (forM_)
import           Tox.Crypto.Core.Box         (PlainText (..))
import           Tox.Crypto.Core.Key         (PublicKey)
import qualified Tox.Crypto.Core.KeyPair     as KeyPair
import           Tox.DHT.DhtPacket           as DhtPacket
import           Tox.DHT.DhtRequestPacket    (DhtRequestPacket (..))
import           Tox.DHT.DhtState            as DhtState
import           Tox.DHT.Operation           (DhtNodeMonad (..), bootstrapNode,
                                              doDHT, getsDht,
                                              handleDhtRequestPacket,
                                              handleNodesRequest,
                                              handleNodesResponse,
                                              handlePingRequest,
                                              handlePingResponse)
import qualified Tox.Network.Core.Encoding   as Encoding
import           Tox.Network.Core.NodeInfo   (NodeInfo (..))
import           Tox.Network.Core.Packet     (Packet (..))
import           Tox.Network.Core.PacketKind as PacketKind

-- | Decrypt the DHT envelope and dispatch by packet kind.
handleIncomingPacket :: forall m. DhtNodeMonad m => NodeInfo -> Packet BS.ByteString -> m ()
handleIncomingPacket from (Packet kind payload) = do
    kp <- getsDht DhtState.dhtKeyPair
    let decodeDht :: forall a. Binary a => (NodeInfo -> a -> m ()) -> m ()
        decodeDht handler = case Encoding.decode payload of
            Nothing -> return ()
            Just packet -> do
                mDecoded <- DhtPacket.decodeKeyed kp packet
                forM_ mDecoded (handler from { publicKey = DhtPacket.senderPublicKey packet })
    case kind of
        PacketKind.PingRequest   -> decodeDht handlePingRequest
        PacketKind.PingResponse  -> decodeDht handlePingResponse
        PacketKind.NodesRequest  -> decodeDht handleNodesRequest
        PacketKind.NodesResponse -> decodeDht handleNodesResponse
        PacketKind.Crypto        -> mapM_ handleDhtRequestPacket (Encoding.decode payload :: Maybe DhtRequestPacket)
        _ -> return ()

-- | The sender's DHT key and the plain text of a DHT request for us.
requestToUs :: DhtNodeMonad m => BS.ByteString -> m (Maybe (PublicKey, BS.ByteString))
requestToUs payload = do
    kp <- getsDht DhtState.dhtKeyPair
    case Encoding.decode payload of
        Just (DhtRequestPacket addressee packet)
            | addressee == KeyPair.publicKey kp
            , DhtPacket.senderPublicKey packet /= KeyPair.publicKey kp ->
            fmap (\(PlainText bytes) -> (DhtPacket.senderPublicKey packet, bytes))
                <$> DhtPacket.decryptKeyed kp packet
        _ -> return Nothing

handleMaintenance :: DhtNodeMonad m => m ()
handleMaintenance = doDHT

handleBootstrap :: DhtNodeMonad m => NodeInfo -> m ()
handleBootstrap = bootstrapNode
