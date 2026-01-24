{-# LANGUAGE StrictData  #-}
{-# LANGUAGE Trustworthy #-}
module Tox.DHT.ClientListSpec where

import           Test.Hspec
import           Test.QuickCheck

import           Control.Monad                 (unless)
import           Data.List                     (sortOn)
import qualified Data.Map                      as Map
import           Data.Proxy                    (Proxy (..))
import qualified Tox.Crypto.Core.Distance      as Distance
import qualified Tox.DHT.ClientList            as ClientList
import           Tox.DHT.ClientList            (ClientList)
import qualified Tox.DHT.ClientNode            as ClientNode
import           Tox.Network.Core.EncodingSpec
import qualified Tox.Network.Core.NodeInfo     as NodeInfo


spec :: Spec
spec = do
  readShowSpec (Proxy :: Proxy ClientList)

  it "has no more than maxSize elements" $
    property $ \clientList ->
      Map.size (ClientList.nodes clientList) `shouldSatisfy` (<= ClientList.maxSize clientList)

  it "removing a node twice has no effect" $
    property $ \baseKey nodeInfo size ->
      let
        empty        = ClientList.empty baseKey
        afterAdd     = ClientList.addNode nodeInfo $ empty size
        afterRemove0 = ClientList.removeNode (NodeInfo.publicKey nodeInfo) afterAdd
        afterRemove1 = ClientList.removeNode (NodeInfo.publicKey nodeInfo) afterRemove0
      in
      afterRemove0 `shouldBe` afterRemove1

  it "adding a node twice has no effect" $
    property $ \baseKey nodeInfo size ->
      let
        empty        = ClientList.empty baseKey
        afterAdd0    = ClientList.addNode nodeInfo $ empty size
        afterAdd1    = ClientList.addNode nodeInfo afterAdd0
      in
      afterAdd0 `shouldBe` afterAdd1

  it "adding a node already there keeps when it was checked" $
    property $ \baseKey nodeInfo size time ->
      let
        added   = ClientList.addNode nodeInfo $ ClientList.empty baseKey size
        checked = added { ClientList.nodes = (\n -> n { ClientNode.lastCheck = Just time }) <$> ClientList.nodes added }
      in
      ClientList.addNode nodeInfo checked `shouldBe` checked

  it "adding a non-viable node has no effect" $
    property $ \clientList nodeInfo ->
      let
        viable   = ClientList.viable nodeInfo clientList
        afterAdd = ClientList.addNode nodeInfo clientList
      in
      unless viable $ afterAdd `shouldBe` clientList

  it "a node, new or already there, is viable when adding it keeps it in the list" $
    property $ \nodeInfo clientList ->
      let
        nodes = nodeInfo : ClientList.nodeInfos clientList
        kept n = ClientList.lookup (NodeInfo.publicKey n) (ClientList.addNode n clientList) == Just n
      in
      map (`ClientList.viable` clientList) nodes `shouldBe` map kept nodes

  describe "addNode" $
    it "keeps the k nodes closest to the base key" $
      property $ \clientList nodeInfo ->
        let
          allNodes          = (nodeInfo:) $ ClientList.nodeInfos clientList
          keptNodes         = ClientList.nodeInfos $ ClientList.addNode nodeInfo clientList
          nodeDistance node = Distance.xorDistance (ClientList.baseKey clientList) (NodeInfo.publicKey node)
          sortNodes         = sortOn nodeDistance
        in
        take (ClientList.maxSize clientList) (sortNodes allNodes) `shouldBe` sortNodes keptNodes

  describe "foldNodes" $
    it "iterates over nodes in order of distance from the base key" $
      property $ \clientList ->
        let
          nodes             = reverse $ ClientList.foldNodes (flip (:)) [] clientList
          nodeDistance node = Distance.xorDistance (ClientList.baseKey clientList) (NodeInfo.publicKey node)
          sortNodes         = sortOn nodeDistance
        in
        nodes `shouldBe` sortNodes nodes
