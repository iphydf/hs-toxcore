{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.GroupSyncSpec (spec) where

import           Control.Monad                    (replicateM)
import qualified Data.Map                         as Map
import           Data.Maybe                       (fromJust)
import           Test.Hspec

import           Tox.Application.AppTest          (runApp)
import           Tox.Chat.GroupChat
import           Tox.Chat.GroupChatPackets        (packPeerInfo)
import qualified Tox.Crypto.Core.KeyPair          as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes (newKeyPair)
import           Tox.Network.Core.HostAddress     (HostAddress (..),
                                                   tupleToHostAddress)
import           Tox.Network.Core.SocketAddress   (SocketAddress (..))
import           Tox.Onion.GroupAnnounce          (Announce (..), packAnnounce)
import qualified Tox.Onion.Operation              as Onion

spec :: Spec
spec =
  describe "Group sync" $ do
    it "only meets the peers in sync responses we asked for, up to the peer limit" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          strangers n = map KeyPair.publicKey <$> replicateM n newKeyPair
          offer g pk stranger = handleSyncResponse g pk (packAnnounce $ Announce stranger (Just addr) Nothing)
          met g = maybe 0 (Map.size . grPeers) <$> getGroup g
      counts <- runApp $ do
        g <- fromJust <$> createGroup False "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        strangers 1 >>= mapM_ (offer g pk)
        metUnasked <- met g
        _ <- sendSyncRequest g pk 0
        limit <- maybe 0 peerLimit <$> getGroup g
        strangers (limit + 1) >>= mapM_ (offer g pk)
        metAsked <- met g
        return (metUnasked, metAsked - metUnasked, limit)
      let (metUnasked, added, limit) = counts
      (metUnasked, added) `shouldBe` (1, limit)

    it "has the onion look for peers only while it has none" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      states <- runApp $ do
        g <- fromJust <$> createGroup False "group" "nick"
        key <- (>>= grSearchKey) <$> getGroup g
        let searching = maybe (return Nothing) (\k -> Onion.getsOnion (fmap Onion.ogSearching . Map.lookup k . Onion.onionGroups)) key
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyGroup g $ \gr -> gr { grPeers = Map.map (\p -> p { peerConfirmed = True }) (grPeers gr) }
        _ <- runDue
        withPeer <- searching
        modifyGroup g $ \gr -> gr { grPeers = Map.empty }
        _ <- runDue
        alone <- searching
        return (withPeer, alone)
      states `shouldBe` (Just False, Just True)

    -- A member coming back while we still count it as here sends name and
    -- status again, which may have changed while away.
    it "reports a known member's new name and status from its member info" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (g, n, pk, events) <- runApp $ do
        g <- fromJust <$> createGroup False "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        n <- maybe 0 peerId <$> addPeer g pk (Just addr) Nothing
        events <- mapM (handlePeerInfo g pk) [packPeerInfo "old name" 0, packPeerInfo "new name" 1, packPeerInfo "new name" 1]
        return (g, n, pk, events)
      events `shouldBe`
        [ [GroupPeerJoin g n pk]
        , [GroupPeerName g n "new name", GroupPeerStatus g n 1]
        , []
        ]
