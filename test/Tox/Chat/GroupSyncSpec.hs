{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections     #-}
module Tox.Chat.GroupSyncSpec (spec) where

import           Control.Monad                      (forM, forM_, replicateM,
                                                     replicateM_, void, when)
import           Control.Monad.State.Class          (modify)
import qualified Data.ByteString                    as BS
import           Data.Either                        (isRight)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust, isJust,
                                                     isNothing)
import           Test.Hspec

import           Tox.Application.AppTest            (runApp)
import           Tox.Application.State              (GlobalState (..),
                                                     Output (..), takeOutbox)
import           Tox.Chat.GroupChat
import           Tox.Chat.GroupChatPackets
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (askTime)
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair, randomNonce)
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Onion.GroupAnnounce            (Announce (..),
                                                     packAnnounce)
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Persistence.Groups             as PG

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

    it "meets peers that a member tells us about, up to the peer limit" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (added, limit) <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True }
        limit <- maybe 0 peerLimit <$> getGroup g
        new <- map KeyPair.publicKey <$> replicateM (limit + 1) newKeyPair
        mapM_ (\n -> handleSyncResponse g pk (packAnnounce $ Announce n (Just addr) Nothing)) new
        added <- maybe 0 (subtract 1 . Map.size . grPeers) <$> getGroup g
        return (added, limit)
      added `shouldBe` limit

    it "tells others about a new peer if they can't know it yet" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          -- We have three members and three unconfirmed peers. In each group, one
          -- never got our peer list, one got it long ago, and one just now.
          heard private newAskedUs = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup private "group" "nick"
            let ago = Time.addTime now . negate . Time.seconds
                peer confirmed asked = do
                  pk <- KeyPair.publicKey <$> newKeyPair
                  _ <- addPeer g pk (Just addr) Nothing
                  modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = confirmed, peerLastSyncReply = ago <$> asked }
                  return pk
            others <- sequence [ peer confirmed asked | confirmed <- [True, False], asked <- [Nothing, Just 20, Just 5] ]
            new <- peer False (if newAskedUs then Just 1 else Nothing)
            _ <- handlePeerInfo g new (packPeerInfo "new" 0)
            told <- mapM (fmap (maybe 0 (Map.size . Map.filter ((== gpSyncResponse) . sentType) . peerSendArray)) . getPeer g) (new : others)
            return $ splitAt 3 <$> splitAt 1 told
      sequence [ heard private newAskedUs | private <- [True, False], newAskedUs <- [True, False] ] `shouldReturn`
        [ ([0], ([1, 1, 1], [0, 0, 1]))
        , ([0], ([0, 0, 1], [0, 0, 1]))
        , ([0], ([0, 0, 0], [0, 0, 1]))
        , ([0], ([0, 0, 1], [0, 0, 1])) ]

    it "introduces itself once to a peer it asked, and not to one that tells us about a new peer" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      counts <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True }
        let hear = do
              new <- KeyPair.publicKey <$> newKeyPair
              void $ handleSyncResponse g pk (packAnnounce $ Announce new (Just addr) Nothing)
            introduced = maybe 0 (length . filter ((== gpPeerInfoResponse) . sentType) . Map.elems . peerSendArray) <$> getPeer g pk
        hear
        told <- introduced
        _ <- sendSyncRequest g pk syncPeers
        replicateM_ 3 hear
        asked <- introduced
        return (told, asked)
      counts `shouldBe` (0, 1)

    it "introduces itself to a peer it knows once that is a member" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          -- We are in the group and in contact with a peer that is not a
          -- member for us yet.
          introducedAfter act = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup False "group" "nick"
            let peer = do
                  pk <- KeyPair.publicKey <$> newKeyPair
                  _ <- addPeer g pk (Just addr) Nothing
                  pk <$ modifyPeer g pk (\p -> p { peerHandshaked = True, peerRecvId = 1 })
            member <- peer
            known <- peer
            modifyPeer g member $ \p -> p { peerConfirmed = True, peerSyncResponses = Just 1 }
            modifyGroup g $ \gr -> gr { grConnectedAt = Just now, grLastSync = Just now }
            _ <- act g member known
            maybe 0 (Map.size . Map.filter ((== gpPeerInfoResponse) . sentType) . peerSendArray) <$> getPeer g known
      introducedAfter (\_ _ _ -> return []) `shouldReturn` 0
      -- First another member tells us about it. Then it lets us in.
      introducedAfter (\g member known -> handleSyncResponse g member (packAnnounce $ Announce known (Just addr) Nothing)) `shouldReturn` 1
      introducedAfter (\g _ known -> handleLossless g known gpInviteResponse 2 "") `shouldReturn` 1
      -- Once is enough.
      introducedAfter (\g member known -> do
        _ <- handleSyncResponse g member (packAnnounce $ Announce known (Just addr) Nothing)
        handleLossless g known gpInviteResponse 2 "") `shouldReturn` 1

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

    -- A member can confirm another before the sync completes.
    it "sends messages while connecting only if there are confirmed members" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (alone, together, queued) <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        modifyGroup g $ \gr -> gr { grState = Connecting }
        alone <- sendMessage g MessageNormal "hello"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True }
        together <- sendMessage g MessageNormal "hello"
        queued <- maybe 0 (Map.size . peerSendArray) <$> getPeer g pk
        return (alone, together, queued)
      alone `shouldBe` Left GroupSendNotConnected
      together `shouldSatisfy` isRight
      queued `shouldBe` 1

    -- The peer needs all packets before our answer to get the new key. Here, all of
    -- them get lost once.
    it "uses the old key after it answered a key rotation until the peer uses the new one" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          lossless sent = [ BS.drop 1 bytes | SendUdp _ bytes <- sent, BS.take 1 bytes == BS.singleton 0x5b ]
      (old, new, before', after') <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        (ours, theirs) <- (,) <$> newKeyPair <*> newKeyPair
        now <- askTime
        let old = CombinedKey.precompute (KeyPair.secretKey ours) (KeyPair.publicKey theirs)
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p
          { peerHandshaked = True, peerConfirmed = True, peerShared = old
          , peerLastRotation = Time.addTime now (Time.seconds (-600)) }
        sendLossless g pk gpCustomPacket "first"
        handleKeyRotation g pk (BS.cons 0 (keyBytes (KeyPair.publicKey theirs)))
        p <- fromJust <$> getPeer g pk
        resend g p (Time.addTime now (Time.seconds 10))
        before' <- takeOutbox
        nonce <- randomNonce
        let new = CombinedKey.precompute (KeyPair.secretKey theirs) (KeyPair.publicKey (peerSession p))
        _ <- handlePacket (Just addr) PacketKind.GroupLossy (BS.drop 1 (wrapPacket False pk (fromJust new) nonce gpCustomPacket Nothing "hello"))
        getPeer g pk >>= mapM_ (\p' -> resend g p' (Time.addTime now (Time.seconds 20)))
        after' <- takeOutbox
        return (fromJust old, fromJust new, lossless before', lossless after')
      let types key = map (fmap (\(ty, _, _) -> ty) . unwrapPacket True key)
      types old before' `shouldBe` concat (replicate 2 [Just gpCustomPacket, Just gpKeyRotation])
      types new after' `shouldBe` [Just gpCustomPacket, Just gpKeyRotation]

    it "reads the old key of a rotation until the peer uses the new one" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      heard <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        (ours, next, theirs) <- (,,) <$> newKeyPair <*> newKeyPair <*> newKeyPair
        let shared keys = fromJust (CombinedKey.precompute (KeyPair.secretKey keys) (KeyPair.publicKey theirs))
            hears key text = do
              nonce <- randomNonce
              events <- handlePacket (Just addr) PacketKind.GroupLossy (BS.drop 1 (wrapPacket False pk key nonce gpCustomPacket Nothing text))
              return [ bytes | GroupCustomPacket _ _ bytes <- events ]
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerShared = Just (shared ours), peerRotating = Just next }
        handleKeyRotation g pk (BS.cons 1 (keyBytes (KeyPair.publicKey theirs)))
        mapM (uncurry hears) [(shared ours, "old"), (shared next, "new"), (shared ours, "too late")]
      heard `shouldBe` [["old"], ["new"], []]

    -- Other clients close the connection if a key rotation is late.
    it "starts to count the time to the next key rotation with each session" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (now, rotation) <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        self <- newExtKeys
        session <- newKeyPair
        let pk = extEncPk self
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerLastRotation = Time.addTime now (Time.seconds (-200)) }
        _ <- handleHandshake g (Just addr) pk (Handshake handshakeRequest (KeyPair.publicKey session) (extSigPk self) requestInvite joinPrivate Nothing)
        staged <- (>>= peerPendingSession) <$> getPeer g pk
        nonce <- randomNonce
        forM_ staged $ \(_, _, shared, _) ->
          handlePacket (Just addr) PacketKind.GroupLossless (BS.drop 1 (wrapPacket True pk shared nonce gpHsResponseAck (Just 2) ""))
        (,) now . fmap peerLastRotation <$> getPeer g pk
      rotation `shouldBe` Just now

    it "schedules a sync retry on syncPeers and clears it on sync response" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (dueConn, retryAfterResp, dueJittered) <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyGroup g $ \gr -> gr
          { grState = Connecting
          , grRelaysChecked = Just (Time.addTime now (Time.seconds 60))
          , grPeersLoaded = Just (Time.addTime now (Time.seconds 60))
          }
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerLastRecv = now }
        _ <- sendSyncRequest g pk syncPeers
        gr1 <- fromJust <$> getGroup g
        _ <- handleSyncResponse g pk BS.empty
        gr2 <- fromJust <$> getGroup g
        -- Connected syncPeers retry is jittered in [syncRequestLimit, syncRequestLimit + syncRetryJitterMs).
        modifyGroup g $ \gr -> gr { grLastSync = Nothing }
        _ <- sendSyncRequest g pk syncPeers
        gr3 <- fromJust <$> getGroup g
        return
          ( Time.diffTime (groupDue now gr1) now
          , grSyncRetry gr2
          , (\(_, t, _) -> Time.diffTime t now) <$> grSyncRetry gr3
          )
      dueConn `shouldBe` syncRequestLimit
      retryAfterResp `shouldBe` Nothing
      dueJittered `shouldSatisfy` \case
        Just dt -> dt >= syncRequestLimit && dt < syncRequestLimit + Time.milliseconds (fromIntegral syncRetryJitterMs)
        Nothing -> False

    it "does not lock peerLastSyncReply when peerListLimit drops a syncPeers-only reply" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (firstReply, secondReply) <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        pk1 <- KeyPair.publicKey <$> newKeyPair
        pk2 <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk1 (Just addr) Nothing
        _ <- addPeer g pk2 (Just addr) Nothing
        -- Both already received an initial sync earlier, so peerListLimit applies.
        let earlier = Time.addTime now (negate (Time.seconds 30))
        modifyPeer g pk1 $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerLastSyncReply = Just earlier }
        modifyPeer g pk2 $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerLastSyncReply = Just earlier }
        sendSync g pk1 syncPeers
        sendSync g pk2 syncPeers
        r1 <- (>>= peerLastSyncReply) <$> getPeer g pk1
        r2 <- (>>= peerLastSyncReply) <$> getPeer g pk2
        return (r1 == Just now, r2 == Just earlier)
      (firstReply, secondReply) `shouldBe` (True, True)

    it "remembers private-group introductions across unconfirmed timeouts until introducedTtl" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (acceptedWhileFresh, rejectedWhenExpired, rejectedStranger) <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        introducer <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g introducer (Just addr) Nothing
        modifyPeer g introducer $ \p -> p { peerHandshaked = True, peerConfirmed = True }
        _ <- sendSyncRequest g introducer syncPeers
        peerExt <- newExtKeys
        strangerExt <- newExtKeys
        let peerPk = extEncPk peerExt
            strangerPk = extEncPk strangerExt
        _ <- handleSyncResponse g introducer (packAnnounce $ Announce peerPk (Just addr) Nothing)
        -- Peer times out before confirming and is removed from grPeers.
        _ <- deletePeer g peerPk ExitTimeout BS.empty
        sess1 <- KeyPair.publicKey <$> newKeyPair
        let hsFor ext sess = Handshake handshakeRequest sess (extSigPk ext) requestPeerInfoExchange joinPrivate Nothing
        _ <- handleHandshake g (Just addr) peerPk (hsFor peerExt sess1)
        fresh <- isJust <$> getPeer g peerPk
        -- After expiry (and removal from grPeers), the same peer is no longer admitted.
        _ <- deletePeer g peerPk ExitTimeout BS.empty
        modifyGroup g $ \gr -> gr { grIntroduced = [(Announce peerPk Nothing Nothing, Time.addTime now (negate (introducedTtl + Time.seconds 1)))] }
        sess2 <- KeyPair.publicKey <$> newKeyPair
        _ <- handleHandshake g (Just addr) peerPk (hsFor peerExt sess2)
        expired <- isNothing <$> getPeer g peerPk
        -- An unintroduced stranger is still rejected.
        sess3 <- KeyPair.publicKey <$> newKeyPair
        _ <- handleHandshake g (Just addr) strangerPk (hsFor strangerExt sess3)
        stranger <- isNothing <$> getPeer g strangerPk
        return (fresh, expired, stranger)
      (acceptedWhileFresh, rejectedWhenExpired, rejectedStranger) `shouldBe` (True, True, True)

    -- toxcore doesn't introduce new members. They give up after 12 s. A kicked member with a
    -- new key can try again all the time.
    it "asks up to three members when a stranger tries to connect again, but not all the time" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          asked kicked members = runApp $ do
            start <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            keys <- replicateM members (KeyPair.publicKey <$> newKeyPair)
            stranger <- newExtKeys
            forM_ keys $ \pk -> do
              _ <- addPeer g pk (Just addr) Nothing
              modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerInformed = True }
            when kicked . modifyGroup g $ \gr -> gr { grKicked = [(extEncPk stranger, Just start)] }
            counts <- forM [0, 3, 5, 6, 9, 12] $ \n -> do
              modify $ \gs -> gs { stepTime = Time.addTime start (Time.seconds n) }
              session <- KeyPair.publicKey <$> newKeyPair
              _ <- handleHandshake g Nothing (extEncPk stranger) (Handshake handshakeRequest session (extSigPk stranger) requestPeerInfoExchange joinPrivate Nothing)
              requests <- forM keys $ \pk -> maybe 0 (length . filter ((== gpSyncRequest) . sentType) . Map.elems . peerSendArray) <$> getPeer g pk
              found <- isJust <$> getPeer g (extEncPk stranger)
              return (sum requests :: Int, found)
            canSync <- or <$> mapM (\pk -> sendSyncRequest g pk syncState) keys
            return (map fst counts, any snd counts, canSync)
      asked False 2 `shouldReturn` ([0, 2, 2, 4, 6, 6], False, True)
      asked False 5 `shouldReturn` ([0, 3, 3, 6, 9, 9], False, True)
      asked True 2 `shouldReturn` ([0, 0, 0, 0, 0, 0], False, True)
      -- About 8 of 100 ask at once.
      silent <- length . filter (\(counts, _, _) -> all (== 0) $ take 2 counts) <$> replicateM 20 (asked False 99)
      silent `shouldSatisfy` (> 0)

    it "introduces a stranger that it asked about to all members, once it has shown the password" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          introduced questions password = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            _ <- setPassword g "secret"
            (new, member) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
            forM_ [new, member] $ \pk -> addPeer g pk (Just addr) Nothing >> modifyPeer g pk (\p -> p { peerHandshaked = True })
            modifyPeer g member $ \p -> p { peerConfirmed = True, peerInformed = True }
            modifyGroup g $ \gr -> gr { grStrangers = [(new, now)], grQuestions = [ (new, now) | questions ] }
            _ <- handlePeerInfo g new (optionalPassword password <> packPeerInfo "new" 0)
            told <- maybe 0 (length . filter ((== gpSyncResponse) . sentType) . Map.elems . peerSendArray) <$> getPeer g member
            (told,) . length . grStrangers . fromJust <$> getGroup g
      mapM (uncurry introduced) [(True, "secret"), (True, "wrong"), (False, "secret")] `shouldReturn` [(1, 0), (0, 1), (0, 0)]

    -- The founder only sends one list every 3 s. New members need it more than we do.
    it "doesn't ask for a list of members that it knows, but tries to reach them again" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          tried knows = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            (gone, member) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
            _ <- addPeer g member (Just addr) Nothing
            modifyPeer g member $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerInformed = True }
            when knows . modifyGroup g $ recordIntroduced now (Announce gone (Just addr) Nothing)
            info <- pingInfo . fromJust <$> getGroup g
            p <- fromJust <$> getPeer g member
            _ <- handlePing g p info { piPeersChecksum = piPeersChecksum info + peerChecksum gone, piConfirmed = piConfirmed info + 1 }
            requests <- maybe 0 (length . filter ((== gpSyncRequest) . sentType) . Map.elems . peerSendArray) <$> getPeer g member
            (,) requests . isJust <$> getPeer g gone
      mapM tried [False, True] `shouldReturn` [(1, False), (0, True)]

    -- toxcore waits for the password of everybody who contacts it.
    it "lets a member contact us that only answered our handshake" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          result withheld = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            (slow, member) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
            modifyGroup g $ recordIntroduced now (Announce slow (Just addr) Nothing)
            forM_ [slow, member] $ \pk -> addPeer g pk (Just addr) Nothing
            modifyPeer g slow $ \p -> p { peerHandshaked = True, peerInviteWithheld = withheld }
            modifyPeer g member $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerInformed = True }
            _ <- deletePeer g slow ExitTimeout ""
            info <- pingInfo . fromJust <$> getGroup g
            p <- fromJust <$> getPeer g member
            _ <- handlePing g p info { piPeersChecksum = piPeersChecksum info + peerChecksum slow, piConfirmed = piConfirmed info + 1 }
            contacted <- isJust <$> getPeer g slow
            knows <- maybe False (\gr -> isKnownPrivate now gr slow) <$> getGroup g
            return (contacted, knows)
      mapM result [False, True] `shouldReturn` [(True, True), (False, True)]

    it "removes a kicked confirmed peer from saved peers and rejects its private-group handshake" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (savedAfterKick, rejectedAfterKick) <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        peerExt <- newExtKeys
        let peerPk = extEncPk peerExt
        _ <- addPeer g peerPk (Just addr) Nothing
        modifyPeer g peerPk $ \p -> p { peerHandshaked = True, peerConfirmed = True }
        _ <- deletePeer g peerPk ExitKicked BS.empty
        saved <- maybe [] grSavedPeers <$> getGroup g
        sess <- KeyPair.publicKey <$> newKeyPair
        _ <- handleHandshake g (Just addr) peerPk
          (Handshake handshakeRequest sess (extSigPk peerExt) requestPeerInfoExchange joinPrivate Nothing)
        rejoined <- isJust <$> getPeer g peerPk
        return (length saved, not rejoined)
      (savedAfterKick, rejectedAfterKick) `shouldBe` (0, True)

    -- We may be unable to use its settings. toxcore lets the founder set a peer
    -- limit of 0.
    it "leaves a member that has newer settings but doesn't send them for a minute" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          staysAfter act = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            pk <- KeyPair.publicKey <$> newKeyPair
            _ <- addPeer g pk (Just addr) Nothing
            modifyPeer g pk $ \p -> p
              { peerHandshaked = True, peerConfirmed = True, peerNewerSince = Just (Time.addTime now (negate confirmedTimeout)) }
            _ <- act g pk
            version <- maybe 0 stateVersion <$> getGroup g
            _ <- handleLossy g pk gpPing (packPing (PingInfo 0 0 (version + 1) 0 0 0 0) Nothing)
            isJust <$> getPeer g pk
      staysAfter (\_ _ -> return ()) `shouldReturn` False
      staysAfter (\g pk -> void $ dispatchLossless g pk gpSharedState "") `shouldReturn` True
      -- It has even newer ones now.
      staysAfter (\g _ -> void $ setPeerLimit g 5) `shouldReturn` True

    -- toxcore only introduces itself again if we ask.
    it "asks a member that made a new handshake who it is, even if it can't sync now" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      sent <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerAwaitedSince = Just now }
        modifyGroup g $ \gr -> gr { grLastSync = Just now }
        _ <- dispatchLossless g pk gpInviteResponse ""
        maybe [] (map sentType . Map.elems . peerSendArray) <$> getPeer g pk
      sent `shouldBe` [gpPeerInfoResponse, gpPeerInfoRequest]

    -- Members ignore messages from strangers.
    it "introduces itself before its client hears of a new member" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      sent <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True }
        joins <- handlePeerInfo g pk (packPeerInfo "member" 0)
        forM_ [ () | GroupPeerJoin {} <- joins ] $ \_ -> sendMessage g MessageNormal "hello"
        maybe [] (map sentType . Map.elems . peerSendArray) <$> getPeer g pk
      sent `shouldBe` [gpPeerInfoResponse, gpBroadcast]

    -- A modified client can try all the time.
    it "answers a member that it kicked at most once a minute" $ do
      answers <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        modifyGroup g $ \gr -> gr { grKicked = [(pk, Nothing)] }
        told <- maybe Nothing (admits now pk) <$> getGroup g
        return (isJust told, [ isJust (admits (Time.addTime now (Time.seconds n)) pk =<< told) | n <- [1, 57, 58] ])
      answers `shouldBe` (True, [False, False, True])

    -- toxcore only listens to members that introduced themselves.
    it "introduces itself to a member that missed its kick, but only if that knows the password" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          sentTo password = runApp $ do
            g <- fromJust <$> createGroup True "group" "nick"
            _ <- setPassword g "secret"
            pk <- KeyPair.publicKey <$> newKeyPair
            shared <- (\ours theirs -> CombinedKey.precompute (KeyPair.secretKey ours) (KeyPair.publicKey theirs)) <$> newKeyPair <*> newKeyPair
            modifyGroup g $ \gr -> gr { grKicked = [(pk, Nothing)] }
            _ <- addPeer g pk (Just addr) Nothing
            now <- askTime
            modifyPeer g pk $ \p -> p { peerHandshaked = True, peerShared = shared, peerLastDirect = Just now }
            _ <- dispatchLossless g pk gpInviteRequest (optionalPassword password)
            packets <- takeOutbox
            gone <- isNothing <$> getPeer g pk
            return (gone, [ ty | SendUdp _ bytes <- packets
                               , Just (ty, _, _) <- [unwrapPacket (BS.take 1 bytes == BS.singleton 0x5b) (fromJust shared) (BS.drop 1 bytes)] ])
      mapM sentTo ["secret", "wrong"]
        `shouldReturn` [(True, [gpPeerInfoResponse, gpBroadcast, gpInviteResponseReject]), (True, [gpBroadcast, gpInviteResponseReject])]

    -- Anyone can connect to us. Unconfirmed peers don't count.
    it "looks for its members until one of them introduces itself" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      looking <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        (member, other) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
        modifyGroup g $ \gr -> gr { grSavedPeers = [PG.SavedPeer (Just addr) Nothing member] }
        _ <- addPeer g other (Just addr) Nothing
        modifyPeer g other $ \p -> p { peerHandshaked = True }
        connected <- fmap seeking <$> getGroup g
        _ <- handlePeerInfo g other (packPeerInfo "other" 0)
        (,) connected . fmap seeking <$> getGroup g
      looking `shouldBe` (Just True, Just False)

    it "misses the founder, even if it never met him" $ do
      missing <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        self <- newExtKeys
        gr <- fromJust <$> getGroup g
        return (map missesMember [gr, gr { grSelf = self }])
      missing `shouldBe` [False, True]

    -- The founder unlocked the topic after a change that we missed.
    it "sets a topic that others accept, even if it has an old one" $ do
      version <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        modifyGroup g $ \gr -> gr { grSharedState = (\(s, signed) -> (s { ssTopicLock = 5 }, signed)) <$> grSharedState gr }
        _ <- setTopic g "new"
        fmap (tiVersion . fst) . (>>= grTopic) <$> getGroup g
      version `shouldBe` Just 5

    it "changes nothing if it can't lock or unlock the topic" $ do
      let seen g = fmap (\gr -> (fst <$> grSharedState gr, fst <$> grTopic gr, grSanctions gr)) <$> getGroup g
          changes locked = runApp $ do
            g <- fromJust <$> createGroup True "group" "nick"
            _ <- setTopicLock g (not locked)
            modifyGroup g $ \gr -> gr { grSanctions = ([makeSanction (extSign $ grSelf gr) sanctionTimeSet (selfEncPk gr)], snd (grSanctions gr)) }
            _ <- disconnect g
            before <- seen g
            (,) <$> setTopicLock g locked <*> ((== before) <$> seen g)
      mapM changes [False, True] `shouldReturn` replicate 2 (False, True)

    -- Others can have been kicked. In a public group, everybody can come back.
    it "only contacts friends that it knows as members in a private group" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          contacts private together pick = runApp $ do
            g <- fromJust <$> createGroup private "group" "nick"
            founder <- maybe (error "no group") selfEncPk <$> getGroup g
            self <- newExtKeys
            keys <- map KeyPair.publicKey <$> replicateM 5 newKeyPair
            let (friend, member, saved, relay, stranger) = case keys of { [a, b, c, d, e] -> (a, b, c, d, e); _ -> error "five" }
                pk = pick (founder, saved, stranger)
            Messenger.addFriend friend
            modifyGroup g $ \gr -> gr { grSelf = self, grSavedPeers = [PG.SavedPeer (Just addr) Nothing saved] }
            _ <- addPeer g member (Just addr) Nothing
            modifyPeer g member $ \p -> p { peerHandshaked = True, peerConfirmed = together }
            chatId <- maybe "" grChatId <$> getGroup g
            _ <- handleFriendPacket friend $ BS.pack [packetIdGroupInvite, friendInviteMarker, inviteProbeResponse]
              <> chatId <> keyBytes pk <> packRelays [NodeInfo TCP addr relay]
            isJust <$> getPeer g pk
          picks = [\(founder, _, _) -> founder, \(_, saved, _) -> saved, \(_, _, stranger) -> stranger]
      sequence [ contacts True together pick | together <- [True, False], pick <- picks ]
        `shouldReturn` [True, True, False, True, True, False]
      mapM (\together -> contacts False together (picks !! 2)) [True, False] `shouldReturn` [False, True]

    it "answers friends that it knows as members, but nobody who was kicked" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          answers relation = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            friend <- newExtKeys
            let pk = extEncPk friend
            _ <- addPeer g pk (Just addr) Nothing
            modifyGroup g (relation now friend pk)
            maybe False (\gr -> mayAsk now gr (extSigPk friend, pk)) <$> getGroup g
          known =
            [ \_ _ pk gr -> gr { grPeers = Map.adjust (\p -> p { peerConfirmed = True }) pk (grPeers gr) }
            , \_ _ pk gr -> gr { grSavedPeers = [PG.SavedPeer (Just addr) Nothing pk] }
            , \_ _ pk gr -> gr { grMembers = [pk] }
            , \_ _ pk gr -> gr { grAccepted = [pk] }
            , \now _ pk gr -> gr { grIntroduced = [(Announce pk Nothing Nothing, now)] }
            , \now _ pk gr -> gr { grLost = [(pk, now)] }
            , \_ friend _ gr -> gr { grModList = [extSigPk friend] } ]
          others =
            [ \_ _ _ gr -> gr
            , \_ friend _ gr -> gr { grSelf = friend, grModList = [extSigPk friend] }
            , \_ _ pk gr -> gr { grMembers = [pk], grKicked = [(pk, Nothing)] } ]
      mapM answers known `shouldReturn` replicate (length known) True
      mapM answers others `shouldReturn` replicate (length others) False

    -- We only learn the key from the answer, so we ignore the first handshake.
    it "lets a friend in whose handshake is faster than the answer to our invite" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      sent <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        friend <- KeyPair.publicKey <$> newKeyPair
        self <- newExtKeys
        session <- KeyPair.publicKey <$> newKeyPair
        Messenger.addFriend friend
        modifyGroup g $ \gr -> gr { grInvites = [friend] }
        chatId <- maybe "" grChatId <$> getGroup g
        let pk = extEncPk self
            handshake = handleHandshake g (Just addr) pk (Handshake handshakeRequest session (extSigPk self) requestInvite joinPrivate Nothing)
        _ <- handshake
        early <- isJust <$> getPeer g pk
        _ <- handleFriendPacket friend $ BS.pack [packetIdGroupInvite, friendInviteMarker, inviteAccepted] <> chatId <> keyBytes pk
        _ <- handshake
        _ <- dispatchLossless g pk gpInviteRequest ""
        (,) early . fmap (map sentType . Map.elems . peerSendArray) <$> getPeer g pk
      sent `shouldBe` (False, Just [gpInviteResponse])

    it "backs off periodic friend probing up to maxProbeInterval and resets on confirm" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      (backoffs, connectedDue, afterConfirm) <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        modifyGroup g $ \gr -> gr
          { grState = Connecting
          , grLastProbe = Just now
          , grRelaysChecked = Just (Time.addTime now (Time.seconds 2000))
          }
        let step (t, acc) _ = do
              gr <- fromJust <$> getGroup g
              let due = groupDue t gr
              reprobeFriends g due
              return (due, Time.diffTime due t : acc)
        (_, revIntervals) <- foldl (\m i -> m >>= (`step` i)) (return (now, [])) ([1 .. 6] :: [Int])
        modifyGroup g $ \gr -> gr { grState = Connected }
        grConn <- fromJust <$> getGroup g
        pk <- KeyPair.publicKey <$> newKeyPair
        _ <- addPeer g pk (Just addr) Nothing
        _ <- handlePeerInfo g pk (packPeerInfo "peer" 0)
        grConf <- fromJust <$> getGroup g
        return
          ( reverse revIntervals
          , Time.diffTime (groupDue now grConn) now
          , (grLastProbe grConf, grProbeBackoff grConf)
          )
      backoffs `shouldBe`
        [ Time.seconds 22
        , Time.seconds 44
        , Time.seconds 88
        , Time.seconds 176
        , maxProbeInterval
        , maxProbeInterval
        ]
      connectedDue `shouldBe` Time.seconds 2000 + relayCheckInterval
      afterConfirm `shouldBe` (Nothing, loadPeersInterval)

    -- The founder can only change the password a minute after that.
    it "notes when it starts, and when it meets the first member" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          unnoted = modifyGroup 0 (\gr -> gr { grAloneUntil = Nothing })
          noted act = runApp $ do
            now <- askTime
            _ <- createGroup True "group" "nick"
            _ <- act
            (== Just (Just now)) . fmap grAloneUntil <$> getGroup 0
          meets = do
            pk <- KeyPair.publicKey <$> newKeyPair
            _ <- addPeer 0 pk (Just addr) Nothing
            modifyPeer 0 pk $ \p -> p { peerHandshaked = True }
            void $ handlePeerInfo 0 pk (packPeerInfo "member" 0)
          restarts = do
            saved <- (>>= saveGroup) <$> getGroup 0
            _ <- leave 0 ""
            mapM_ (uncurry restoreGroup) saved
          joins = do
            chatId <- maybe "" grChatId <$> getGroup 0
            _ <- leave 0 ""
            void $ joinPublicGroup chatId "nick" ""
      mapM noted [return (), restarts, joins, unnoted, unnoted >> meets, meets >> unnoted >> meets, unnoted >> void (rejoin 0 "" "")]
        `shouldReturn` [True, True, True, False, True, False, True]

    it "doesn't count a member as lost once it is back" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      lost <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        keys <- map KeyPair.publicKey <$> replicateM 2 newKeyPair
        modifyGroup g $ \gr -> gr { grLost = map (, now) keys }
        forM keys $ \pk -> do
          _ <- addPeer g pk (Just addr) Nothing
          modifyPeer g pk $ \p -> p { peerHandshaked = True }
          _ <- handlePeerInfo g pk (packPeerInfo "member" 0)
          maybe 0 (length . grLost) <$> getGroup g
      lost `shouldBe` [1, 0]

    it "tells everybody who comes back about its kicks once" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      told <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        (pk, kicked) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (map KeyPair.publicKey <$> replicateM 2 newKeyPair)
        modifyGroup g $ \gr -> gr { grKicked = map (, Nothing) kicked }
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True }
        mapM_ (\nick -> handlePeerInfo g pk (packPeerInfo nick 0)) ["member", "new nick"]
        sent <- maybe [] (map sentPayload . Map.elems . peerSendArray) <$> getPeer g pk
        return [ length (filter (BS.isInfixOf (keyBytes k)) sent) | k <- kicked ]
      told `shouldBe` [1, 1]

    -- We can miss that we lost our role before the kick.
    it "leaves when anyone with a higher role kicks it" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          kickedBy setter role = runApp $ do
            g <- fromJust <$> createGroup True "group" "nick"
            founder <- maybe (error "no group") selfEncPk <$> getGroup g
            (self, moderator) <- (,) <$> newExtKeys <*> newExtKeys
            let pk = if setter == Founder then founder else extEncPk moderator
            modifyGroup g $ \gr -> gr
              { grSelf = self
              , grModList = extSigPk moderator : [ extSigPk self | role == Moderator ]
              , grSanctions = ([ Sanction (extSigPk moderator) (extEncPk self) "" | role == Observer ], snd (grSanctions gr)) }
            _ <- addPeer g pk (Just addr) Nothing
            modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerSigPk = Just (extSigPk moderator) }
            _ <- dispatchLossless g pk gpBroadcast (BS.cons bcKickPeer (keyBytes (extEncPk self)))
            maybe Disconnected grState <$> getGroup g
      sequence [ kickedBy setter role | setter <- [Founder, Moderator], role <- [Moderator, User, Observer] ]
        `shouldReturn` [Disconnected, Disconnected, Disconnected, Connected, Disconnected, Disconnected]

    -- Everybody could come back until then. A minute is enough to hear of the change.
    it "forgets its kicks if the group gets private while it is alone, and drops strangers" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          closes sees since = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup False "group" "nick"
            keys <- map KeyPair.publicKey <$> replicateM 4 newKeyPair
            let (kicked, member, away, stranger) = case keys of { [a, b, c, d] -> (a, b, c, d); _ -> error "four" }
            modifyGroup g $ \gr -> gr { grKicked = [(kicked, Nothing)] }
            forM_ [(member, sees), (away, False), (stranger, False)] $ \(pk, confirmed) -> do
              _ <- addPeer g pk (Just addr) Nothing
              modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = confirmed }
            modifyGroup g $ \gr -> gr
              { grSavedPeers = map (PG.SavedPeer (Just addr) Nothing) [member, away], grAloneUntil = Just (Time.addTime now (Time.seconds (negate since))) }
            gr <- fromJust <$> getGroup g
            let (s, _) = fromJust (grSharedState gr)
            _ <- dispatchLossless g member gpSharedState (signSharedState (fromJust (grChatKeys gr)) s { ssVersion = ssVersion s + 1, ssPrivacy = 1 })
            (\gr' -> (length (grKicked gr'), map (`Map.member` grPeers gr') [member, away, stranger])) . fromJust <$> getGroup g
      sequence [closes True 58, closes True 57, closes False 58] `shouldReturn` [ (n, [True, True, False]) | n <- [1, 0, 0] ]

    -- Everybody does this after an outage. Peers only accept a few handshakes at once.
    it "looks for 12 lost members at once" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      tried <- runApp $ do
        now <- askTime
        g <- fromJust <$> createGroup True "group" "nick"
        lost <- map KeyPair.publicKey <$> replicateM 30 newKeyPair
        modifyGroup g $ \gr -> gr { grSavedPeers = map (PG.SavedPeer (Just addr) Nothing) lost, grLost = map (, now) lost }
        retryLost g now
        maybe 0 (Map.size . grPeers) <$> getGroup g
      tried `shouldBe` 12

    -- Older versions of toxcore resend these packets with the new key.
    it "takes the answer to its key rotation before the packets that it misses" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      heard <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        pk <- KeyPair.publicKey <$> newKeyPair
        (ours, next, theirs) <- (,,) <$> newKeyPair <*> newKeyPair <*> newKeyPair
        let shared keys = fromJust (CombinedKey.precompute (KeyPair.secretKey keys) (KeyPair.publicKey theirs))
            hears keys n ty body = do
              nonce <- randomNonce
              handlePacket (Just addr) PacketKind.GroupLossless (BS.drop 1 (wrapPacket True pk (shared keys) nonce ty (Just n) body))
        _ <- addPeer g pk (Just addr) Nothing
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerConfirmed = True, peerShared = Just (shared ours), peerRotating = Just next, peerRecvId = 5 }
        _ <- hears ours 7 gpKeyRotation (BS.cons 1 (keyBytes (KeyPair.publicKey theirs)))
        events <- hears next 6 gpCustomPacket "missed"
        return [ bytes | GroupCustomPacket _ _ bytes <- events ]
      heard `shouldBe` ["missed"]

    -- We can get a new password after our request.
    it "takes the response of a peer that can't have its password yet" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
      connected <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        _ <- setPassword g "secret"
        (peer, session) <- (,) <$> newExtKeys <*> newKeyPair
        let pk = extEncPk peer
        _ <- addPeer g pk (Just addr) Nothing
        _ <- handleHandshake g (Just addr) pk (Handshake handshakeResponse (KeyPair.publicKey session) (extSigPk peer) requestInvite joinPublic Nothing)
        fmap (\p -> (peerHandshaked p, map sentType . Map.elems $ peerSendArray p)) <$> getPeer g pk
      connected `shouldBe` Just (True, [gpHsResponseAck])

    -- Our user entered a password for the first friend.
    it "leaves an invite to its client if another friend invited it before" $ do
      reported <- runApp $ do
        g <- fromJust <$> createGroup True "group" "nick"
        (friend, other, inviter) <- (,,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
        mapM_ Messenger.addFriend [friend, other]
        modifyGroup g $ \gr -> gr { grState = Connecting, grSharedState = Nothing }
        chatId <- maybe "" grChatId <$> getGroup g
        forM [friend, friend, other] $ \from -> do
          events <- handleFriendPacket from $ BS.pack [packetIdGroupInvite, friendInviteMarker, inviteGroup] <> chatId <> keyBytes inviter <> "group"
          (,) (length events) . (== Just friend) . (>>= grInvitedBy) <$> getGroup g
      reported `shouldBe` [(0, True), (0, True), (1, True)]

    it "only contacts the friend who invited it before it is in the group" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          contacts invited = runApp $ do
            g <- fromJust <$> createGroup True "group" "nick"
            keys <- map KeyPair.publicKey <$> replicateM 4 newKeyPair
            let (friend, other, pk, relay) = case keys of { [a, b, c, d] -> (a, b, c, d); _ -> error "four" }
            Messenger.addFriend friend
            modifyGroup g $ \gr -> gr { grState = Connecting, grSharedState = Nothing, grInvitedBy = Just (if invited then friend else other) }
            chatId <- maybe "" grChatId <$> getGroup g
            _ <- handleFriendPacket friend $ BS.pack [packetIdGroupInvite, friendInviteMarker, inviteProbeResponse]
              <> chatId <> keyBytes pk <> packRelays [NodeInfo TCP addr relay]
            isJust <$> getPeer g pk
      mapM contacts [True, False] `shouldReturn` [True, False]

    -- toxcore waits for our password if we contact it. It ignores a handshake that is
    -- too early.
    it "lets a friend who accepted its invite start the handshake, who repeats it once we know him" $ do
      let addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445
          handshakes ty waits = runApp $ do
            now <- askTime
            g <- fromJust <$> createGroup True "group" "nick"
            (friend, pk) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
            Messenger.addFriend friend
            modifyGroup g $ \gr -> gr { grInvites = [friend] }
            when waits $ do
              _ <- addPeer g pk (Just addr) (Just friend)
              modifyPeer g pk $ \p -> p { peerLastHandshake = Just now }
            chatId <- maybe "" grChatId <$> getGroup g
            _ <- handleFriendPacket friend $ BS.pack [packetIdGroupInvite, friendInviteMarker, ty] <> chatId <> keyBytes pk
            modifyPeer g pk $ \p -> p { peerAddr = Just addr }
            forM [0, 2, 3] $ \n -> do
              getPeer g pk >>= mapM_ (\p -> doPeer g p (Time.addTime now (Time.seconds n)))
              length . (\packets -> [ () | SendUdp _ _ <- packets ]) <$> takeOutbox
      handshakes inviteAccepted False `shouldReturn` [0, 0, 1]
      handshakes inviteConfirmation True `shouldReturn` [1, 0, 1]
