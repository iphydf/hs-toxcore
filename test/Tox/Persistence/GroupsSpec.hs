{-# LANGUAGE OverloadedStrings #-}
module Tox.Persistence.GroupsSpec (spec) where

import qualified Crypto.Saltine.Class               as Sodium (decode, encode)
import qualified Data.Binary.Put                    as Put
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.Maybe                         (fromMaybe)
import           Data.MessagePack                   (defaultConfig, toObject)
import           Data.MessagePack.Types             (Object (..), fromObject)
import           Data.Proxy                         (Proxy (..))
import           Test.Hspec
import           Test.QuickCheck                    (property)
import           Tox.Network.Core.EncodingSpec      (binarySpec)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Persistence.Groups

spec :: Spec
spec = do
  describe "Groups" $
    binarySpec (Proxy :: Proxy Groups)

  describe "Memories" $
    binarySpec (Proxy :: Proxy Memories)

  describe "AllMembers" $
    binarySpec (Proxy :: Proxy AllMembers)

  describe "SavedPeers" $ do
    let packed = LBS.toStrict . Put.runPut . mapM_ putSavedPeer
        parsed bytes = savedPeers <$> fromObject (toObject defaultConfig (BS.length bytes, ObjectBin bytes))
        -- Without the first byte of an address in a key, there's only one way to
        -- read a list.
        clear peer = peer
          { savedRelay = (\ni -> ni { publicKey = clearKey (publicKey ni) }) <$> savedRelay peer
          , savedPublicKey = clearKey (savedPublicKey peer)
          }
        clearKey key = fromMaybe key . Sodium.decode . BS.map (\b -> if b `elem` [2, 10, 130, 138] then 0 else b) $ Sodium.encode key

    -- toxcore can mistake the start of a key for a relay.
    it "always has a relay after an address" . property $ \addr key ->
      packed [SavedPeer (Just addr) Nothing key]
        == LBS.toStrict (Put.runPut (SocketAddress.putSocketAddress UDP addr)) <> BS.cons 130 (BS.replicate 38 0) <> Sodium.encode key

    -- toxcore writes such lists after it mistook a key for a relay.
    it "keeps the peers before the first one that it can't read" . property $ \(SavedPeers arbitraryPeers) rest ->
      let peers = map clear arbitraryPeers in
      parsed (packed peers <> BS.pack (0 : rest)) == Just peers
