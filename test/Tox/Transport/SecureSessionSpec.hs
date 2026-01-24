{-# LANGUAGE FlexibleContexts           #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE OverloadedStrings          #-}
{-# LANGUAGE ScopedTypeVariables        #-}
{-# LANGUAGE StrictData                 #-}

module Tox.Transport.SecureSessionSpec where

import           Control.Monad                      (foldM)
import           Control.Monad.State                (MonadState)
import qualified Data.Binary                        as Binary
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (mapAccumL)
import           Data.Maybe                         (fromJust)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Core.Log                       (MonadLog)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (Timestamp)
import           Tox.Core.Timed                     (Timed)
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import           Tox.Crypto.Core.Key                (CombinedKey)
import           Tox.Crypto.Core.Keyed              (Keyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes)
import qualified Tox.Crypto.Core.Nonce              as Nonce
import           Tox.FromToxcore
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.Networked         (NetworkAction (..),
                                                     Networked)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TestStack         (TestStack, runTestStack,
                                                     runTestStackWith)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Transport.Reliability          as Reliability
import           Tox.Transport.SecureSession
import qualified Tox.Transport.Stream               as Stream

newtype SessionM a = SessionM
  { unSessionM :: TestStack SecureSessionState a }
  deriving (Functor, Applicative, Monad, MonadState SecureSessionState, Timed, MonadRandomBytes, Keyed, Networked, MonadLog)

runSession :: Int -> Timestamp -> SecureSessionState -> SessionM a -> (a, SecureSessionState, [Packet BS.ByteString])
runSession seed now ss = sentPackets . runTestStack seed now ss . unSessionM

sentPackets :: (a, s, [NetworkAction]) -> (a, s, [Packet BS.ByteString])
sentPackets (a, s, actions) = (a, s, [fmap unRawPayload pkt | SendPacket _ pkt <- actions])

data Peer = Peer
  { peerReal      :: KeyPair
  , peerDht       :: KeyPair
  , peerCookieKey :: CombinedKey
  , peerNode      :: NodeInfo
  }

newPeer :: Int -> IO Peer
newPeer port = do
  real <- KeyPair.newKeyPair
  dht <- KeyPair.newKeyPair
  cookie <- KeyPair.newKeyPair
  return Peer
    { peerReal      = real
    , peerDht       = dht
    , peerCookieKey = fromJust $ CombinedKey.precompute (KeyPair.secretKey cookie) (KeyPair.publicKey cookie)
    , peerNode      = NodeInfo UDP (SocketAddress (IPv4 0x7f000001) (fromIntegral port)) (KeyPair.publicKey dht)
    }

onlyPacket :: [Packet BS.ByteString] -> IO (Packet BS.ByteString)
onlyPacket [pkt] = return pkt
onlyPacket pkts  = expectationFailure ("expected one packet, got " ++ show pkts) >> fail "unreachable"

-- | Create an established session between A and B plus initial peer packets.
established :: IO (Peer, Peer, SecureSessionState, Packet BS.ByteString, Packet BS.ByteString, Packet BS.ByteString)
established = do
  a <- newPeer 1
  b <- newPeer 2
  let t = Time.fromSeconds 100
      noSession = error "stateless" :: SecureSessionState
      (s0, _, _) = runSession 1 t noSession $
        fromJust <$> initSession LegacyOnly (peerReal a) (KeyPair.publicKey $ peerReal b) (peerDht a) (KeyPair.publicKey $ peerDht b) (peerNode b)
      (_, s1, sent1) = runSession 2 t s0 maintainSession
  cookieRequest <- onlyPacket sent1
  let (_, _, sent2) = runSession 3 t noSession $
        handleCookieRequest (peerCookieKey b) (KeyPair.publicKey $ peerReal b) (peerDht b) (peerNode a) (packetPayload cookieRequest)
  cookieResponse <- onlyPacket sent2
  let (_, s2, sent3) = runSession 4 t s1 $ handlePacket (peerCookieKey a) (peerNode b) cookieResponse
  handshakeA <- onlyPacket sent3
  let (opened, _, _) = runSession 5 t noSession $
        openHandshake (peerCookieKey b) (KeyPair.secretKey $ peerReal b) (packetPayload handshakeA)
  Just oh <- return opened
  let (b0, _, sent4) = runSession 6 t noSession $ fromJust <$> acceptSession LegacyOnly (peerCookieKey b) (peerReal b) (peerDht b) (peerNode a) oh
  handshakeB <- onlyPacket sent4
  let (_, s3, _) = runSession 7 t s2 $ handlePacket (peerCookieKey a) (peerNode b) handshakeB
      (_, s4, sent5) = runSession 8 t s3 maintainSession
  requestA <- onlyPacket [pkt | pkt <- sent5, packetKind pkt == PacketKind.CryptoData]
  let (_, b1, _) = runSession 9 t b0 $ handlePacket (peerCookieKey b) (peerNode a) requestA
      (_, _, sent6) = runSession 10 t b1 $ sendLossless "\x40hello"
  dataB <- onlyPacket sent6
  let (events, s5, _) = runSession 11 t s4 $ handlePacket (peerCookieKey a) (peerNode b) dataB
      (taken, s6, _) = runSession 12 t s5 $ takeLossless maxBound
  (events, taken) `shouldBe` ([SessionEstablished], ["\x40hello"])
  return (a, b, s6, handshakeB, dataB, cookieResponse)

spec :: Spec
spec = describe "SecureSession" $ do
  it "makes the same packets as toxcore" $ do
    let node n = NodeInfo UDP (SocketAddress (IPv4 0x7f000001) (fromIntegral n)) . KeyPair.publicKey
        peer n = Peer (sameKeys (n + 1)) (sameKeys (n + 2)) (same (n + 3)) (node n (sameKeys (n + 2)))
        (a, b) = (peer 0x10, peer 0x20)
        -- toxcore puts the time into cookies in the byte order of the machine.
        -- This time is the same in both.
        run byte ss = sentPackets . runTestStackWith byte (Time.fromSeconds 0x101000000) ss . unSessionM
        (runA, runB) = (run 0x42, run 0x43)
        noSession = error "stateless" :: SecureSessionState
        real = KeyPair.publicKey . peerReal
        dht = KeyPair.publicKey . peerDht

        missing = fromJust $ Reliability.setReceivedEnd 700 =<< foldM (\rs n -> Reliability.addReceived Reliability.bufferSize n "x" rs) Reliability.initState
          (filter (`notElem` [0, 3, 4, 300, 600]) [0 .. 699])
        (created, _, _) = runA noSession $ initSession LegacyOnly (peerReal a) (real b) (peerDht a) (dht b) (peerNode b)
        (_, a1, sent1) = runA (fromJust created) maintainSession
    request <- onlyPacket sent1
    let (_, _, sent2) = runB noSession $ handleCookieRequest (peerCookieKey b) (real b) (peerDht b) (peerNode a) (packetPayload request)
    response <- onlyPacket sent2
    let (_, a2, sent3) = runA a1 $ handlePacket (peerCookieKey a) (peerNode b) response
    handshake <- onlyPacket sent3
    let (b0, _, sent4) = runB noSession $
          openHandshake (peerCookieKey b) (KeyPair.secretKey (peerReal b)) (packetPayload handshake)
            >>= acceptSession LegacyOnly (peerCookieKey b) (peerReal b) (peerDht b) (peerNode a) . fromJust
    back <- onlyPacket sent4
    let (_, a3, _) = runA a2 $ handlePacket (peerCookieKey a) (peerNode b) back
        (_, _, sent5) = runA a3 maintainSession
    asked <- onlyPacket sent5
    let (_, b1, _) = runB (fromJust b0) $ handlePacket (peerCookieKey b) (peerNode a) asked
        (_, _, sent6) = runB b1 $ mapM_ sendLossless ["\x40hello", BS.replicate Reliability.maxCryptoDataSize 0x40]
    zip ["cookie request", "cookie response", "handshake", "handshake back", "first request", "data", "most data"]
        (map (LBS.toStrict . Binary.encode . fmap RawPayload) ([request, response, handshake, back, asked] ++ sent6))
      ++ [("request for missing packets", Reliability.requestPacket Reliability.bufferSize Reliability.maxCryptoDataSize missing)]
      `shouldEqual`
      [ ("cookie request", "446690f4a9407e524fd091c61c950a50c19d7032177958bba3d088645e2ac8bd")
      , ("cookie response", "1dfb2cf41d019c764a0ea6d6c6e6cb0ed49392b469d38239e92af2df9843df3b")
      , ("handshake", "7997a273da76e89c6c5462682b74d23153ac6ff1919f7019f7ba6d139fd377bc")
      , ("handshake back", "3e2ba355daf39dc5b4c9fdf2be741330c386649a73dc1ba60bd0b77dce19999c")
      , ("first request", "1b4242378f1d3375e79483be021fd25db1734ae36ad026d0f29db2e130b37c6f")
      , ("data", "1b43431fd99a242da775f0682f1e452ff8ff89347eb13cc86d4353b5dcd8dc3bed13a37fc761b91c")
      , ("most data", "d37b811ec77d05b7568e337b82c5978b8fcf5c92cbcb2ad9f13a607eac6dabe3")
      , ("request for missing packets", "010103010029002d")
      ]

  it "doesn't open a handshake that was moved to another cookie" $ do
    a <- newPeer 1
    b <- newPeer 2
    let now = Time.fromSeconds 100
        stateless = runSession 2 now (error "stateless" :: SecureSessionState)
        cookie seed = let (c, _, _) = runSession seed now (error "stateless" :: SecureSessionState) $
                            createCookie (peerCookieKey b) (cookieTime now) (KeyPair.publicKey (peerReal a)) (KeyPair.publicKey (peerDht a)) in c
        (sa, _, _) = stateless $ fromJust <$> initSession LegacyOnly (peerReal a) (KeyPair.publicKey (peerReal b)) (peerDht a) (KeyPair.publicKey (peerDht b)) (peerNode b)
        (handshake, _, _) = runSession 3 now sa $ unRawPayload . packetPayload . fromJust <$> createHandshake (peerCookieKey a) (cookie 1)
        moved = LBS.toStrict (Binary.encode (cookie 9)) <> BS.drop cookieLength handshake
        opens bytes = let (oh, _, _) = stateless (openHandshake (peerCookieKey b) (KeyPair.secretKey (peerReal b)) bytes) in ohPeerRealPk <$> oh
    map opens [handshake, moved] `shouldBe` [Just (KeyPair.publicKey (peerReal a)), Nothing]

  it "tells new packets from ones it had, among the last 64" . property $
    \key (NonNegative below) (steps :: [Int]) ->
      let start = Nonce.nonceLimit - below
          nonces = map ((`mod` Nonce.nonceLimit) . (start +) . toInteger . (`rem` 80)) steps
          keys = newSessionKeys (LegacyCipher key) (Nonce.integerToNonce start)
          fresh = snd $ mapAccumL (\k n -> let (new, k') = recordNonce (Nonce.integerToNonce n) k in (k', new)) keys nonces
          -- Same as above without wrapping around. This keeps all numbers.
          expected = snd $ mapAccumL (\had n -> (n : had, null had || n > maximum had || maximum had - n < 64 && n `notElem` had)) [] (map (`rem` 80) steps)
      in fresh === expected

  it "establishes a session with a peer and delivers lossless data both ways" $ do
    a <- newPeer 1
    b <- newPeer 2
    let t = Time.fromSeconds 100
        noSession = error "stateless" :: SecureSessionState

    -- A requests a cookie and B answers without keeping state.
    let (s0, _, _) = runSession 1 t noSession $
          fromJust <$> initSession LegacyOnly (peerReal a) (KeyPair.publicKey $ peerReal b) (peerDht a) (KeyPair.publicKey $ peerDht b) (peerNode b)
        (_, s1, sent1) = runSession 2 t s0 maintainSession
    cookieRequest <- onlyPacket sent1
    packetKind cookieRequest `shouldBe` PacketKind.CookieRequest
    let (_, _, sent2) = runSession 3 t noSession $
          handleCookieRequest (peerCookieKey b) (KeyPair.publicKey $ peerReal b) (peerDht b) (peerNode a) (packetPayload cookieRequest)
    cookieResponse <- onlyPacket sent2

    -- Peer A sends a handshake. Peer B accepts and replies.
    let (_, s2, sent3) = runSession 4 t s1 $ handlePacket (peerCookieKey a) (peerNode b) cookieResponse
    handshakeA <- onlyPacket sent3
    packetKind handshakeA `shouldBe` PacketKind.CryptoHandshake
    let (opened, _, _) = runSession 5 t noSession $
          openHandshake (peerCookieKey b) (KeyPair.secretKey $ peerReal b) (packetPayload handshakeA)
    Just oh <- return opened
    ohPeerRealPk oh `shouldBe` KeyPair.publicKey (peerReal a)
    let (b0, _, sent4) = runSession 6 t noSession $
          fromJust <$> acceptSession LegacyOnly (peerCookieKey b) (peerReal b) (peerDht b) (peerNode a) oh
    handshakeB <- onlyPacket sent4

    -- A accepts the handshake from B, then the request packet of A confirms the
    -- session at B.
    let (_, s3, _) = runSession 7 t s2 $ handlePacket (peerCookieKey a) (peerNode b) handshakeB
        (_, s4, sent5) = runSession 8 t s3 maintainSession
    ssStatus s3 `shouldBe` NotConfirmed
    requestA <- onlyPacket [pkt | pkt <- sent5, packetKind pkt == PacketKind.CryptoData]
    let (events1, b1, _) = runSession 9 t b0 $ handlePacket (peerCookieKey b) (peerNode a) requestA
    events1 `shouldBe` [SessionEstablished]

    -- Data from peer B confirms the session at peer A.
    let (sent, b2, sent6) = runSession 10 t b1 $ sendLossless "\x40hello"
    dataB <- onlyPacket sent6
    let (events2, s5', _) = runSession 11 t s4 $ handlePacket (peerCookieKey a) (peerNode b) dataB
        (taken, s5, _) = runSession 12 t s5' $ takeLossless maxBound
    (events2, taken) `shouldBe` ([SessionEstablished], ["\x40hello"])
    ssStatus s5 `shouldBe` Established

    -- The reply from A tells B that the data arrived.
    num <- maybe (fail "not sent") return sent
    isDelivered num b2 `shouldBe` False
    let (_, _, sent7) = runSession 12 t s5 $ sendLossless "\x40hi"
    dataA <- onlyPacket sent7
    let (_, b3, _) = runSession 13 t b2 $ handlePacket (peerCookieKey b) (peerNode a) dataA
    isDelivered num b3 `shouldBe` True

  it "takes the peer's handshake that came another way, keeping its session key" $ do
    a <- newPeer 1
    b <- newPeer 2
    let t = Time.fromSeconds 100
        noSession = error "stateless" :: SecureSessionState
        relay = NodeInfo TCP (SocketAddress (IPv4 0x7f000003) 33445) (KeyPair.publicKey $ peerDht b)
        (s0, _, _) = runSession 1 t noSession $
          fromJust <$> initSession LegacyOnly (peerReal a) (KeyPair.publicKey $ peerReal b) (peerDht a) (KeyPair.publicKey $ peerDht b) (peerNode b)
        (_, s1, sent1) = runSession 2 t s0 maintainSession
    cookieRequest <- onlyPacket sent1
    let (_, _, sent2) = runSession 3 t noSession $
          handleCookieRequest (peerCookieKey b) (KeyPair.publicKey $ peerReal b) (peerDht b) (peerNode a) (packetPayload cookieRequest)
    cookieResponse <- onlyPacket sent2
    let (_, s2, sent3) = runSession 4 t s1 $ handlePacket (peerCookieKey a) (peerNode b) cookieResponse
    handshakeA <- onlyPacket sent3
    awaitsHandshake s2 `shouldBe` True

    -- Peer B replies to the handshake. Peer A receives the reply via relay.
    let (openedA, _, _) = runSession 5 t noSession $
          openHandshake (peerCookieKey b) (KeyPair.secretKey $ peerReal b) (packetPayload handshakeA)
    Just ohA <- return openedA
    let (b0, _, sent4) = runSession 6 t noSession $
          fromJust <$> acceptSession LegacyOnly (peerCookieKey b) (peerReal b) (peerDht b) (peerNode a) ohA
    handshakeB <- onlyPacket sent4
    let (openedB, _, _) = runSession 7 t noSession $
          openHandshake (peerCookieKey a) (KeyPair.secretKey $ peerReal a) (packetPayload handshakeB)
    Just ohB <- return openedB
    let (_, s3, _) = runSession 8 t s2 $ adoptHandshake (peerCookieKey a) relay ohB
    (ssStatus s3, ssPeerNodeInfo s3) `shouldBe` (NotConfirmed, relay)

    -- Peer A shares the session keys. The request packet confirms the session
    -- at B.
    let (_, _, sent5) = runSession 9 t s3 maintainSession
    requestA <- onlyPacket [pkt | pkt <- sent5, packetKind pkt == PacketKind.CryptoData]
    let (events, _, _) = runSession 10 t b0 $ handlePacket (peerCookieKey b) (peerNode a) requestA
    events `shouldBe` [SessionEstablished]

  it "forgets the speed when it takes another link" $ do
    (_, b, start, _, _, _) <- established
    let fast = start { ssCongestion = (ssCongestion start) { Stream.ccBest = 1000 } }
        (_, moved, _) = runSession 1 (Time.fromSeconds 100) fast $ useLink (peerNode b) { protocol = TCP }
    map (Stream.unknown . ssCongestion) [fast, moved] `shouldBe` [False, True]

  it "reports on another way at most every 50 milliseconds" $ do
    (_, b, start, _, _, _) <- established
    let now = Time.fromSeconds 101
        asked ss = ss { ssReportOn = Just (peerNode b) { protocol = TCP } }
        (_, told, _) = runSession 1 now (asked start) maintainSession
    map (reportAt now) [asked start, told, asked told] `shouldBe` [Just now, Nothing, Just $ Time.addTime now (Time.milliseconds 50)]

  it "leaves room for messages when files fill its send buffer" $ do
    (_, _, start, _, _, _) <- established
    let packets left = iterate (snd . fromJust . Reliability.addSent "x") (ssReliability start) !! (fromIntegral Reliability.bufferSize - left)
        filled left = start
          { ssReliability = (packets left) { Reliability.rsUnsent = mempty }
          , ssCongestion = (ssCongestion start) { Stream.ccBest = 1000000 }
          }
    map (freeSendSlots . filled) [16, 17] `shouldBe` [0, 1]

  it "rejects a handshake whose cookie expired" $ do
    a <- newPeer 1
    b <- newPeer 2
    let noSession = error "stateless" :: SecureSessionState
        (s0, _, _) = runSession 1 (Time.fromSeconds 0) noSession $
          fromJust <$> initSession LegacyOnly (peerReal a) (KeyPair.publicKey $ peerReal b) (peerDht a) (KeyPair.publicKey $ peerDht b) (peerNode b)
        (cookie, _, _) = runSession 2 (Time.fromSeconds 0) noSession $
          createCookie (peerCookieKey b) 0 (KeyPair.publicKey $ peerReal a) (KeyPair.publicKey $ peerDht a)
        (handshake, _, _) = runSession 3 (Time.fromSeconds 0) s0 $ fromJust <$> createHandshake (peerCookieKey a) cookie
        open now = let (opened, _, _) = runSession 4 (Time.fromSeconds now) noSession $
                         openHandshake (peerCookieKey b) (KeyPair.secretKey $ peerReal b) (unRawPayload $ packetPayload handshake)
                   in opened
    fmap ohPeerRealPk (open 15) `shouldBe` Just (KeyPair.publicKey $ peerReal a)
    open 16 `shouldBe` Nothing

  describe "with a session up" $ do
    it "keeps it when its handshake comes again" $ do
      (a, b, sa, handshakeB, _, _) <- established
      let (events, sa', sent) = runSession 20 (Time.fromSeconds 101) sa $ handlePacket (peerCookieKey a) (peerNode b) handshakeB
      (events, ssKeys sa', ssStatus sa', sent) `shouldBe` ([], ssKeys sa, Established, [])

    it "delivers lossless data once, however often it comes" $ do
      (a, b, sa, _, dataB, _) <- established
      let (events, _, _) = runSession 20 (Time.fromSeconds 101) sa $ do
            _ <- handlePacket (peerCookieKey a) (peerNode b) dataB
            handlePacket (peerCookieKey a) (peerNode b) dataB
      events `shouldBe` []

    -- This happens when a session moves from a relay to UDP.
    it "takes data from a packet that newer ones overtook" $ do
      (_, _, start, _, _, _) <- established
      let (got, _, _) = runSession 22 (Time.fromSeconds 101) start $ do
            _ <- sendLossless "\x40hi"
            mapM_ (\(has, num, bytes) -> handleDataContents has num bytes) [(1, 2, "\x40new"), (0, 1, "\x40old")]
            takeLossless maxBound
      got `shouldBe` ["\x40old", "\x40new"]

    -- A request counts from the buffer start in the same packet.
    it "ignores a request that newer packets overtook" $ do
      (_, _, start, _, _, _) <- established
      let (_, sending, _) = runSession 23 (Time.fromSeconds 101) start $ mapM_ sendLossless ["\x40\&0", "\x40\&1", "\x40\&2", "\x40\&3"]
          (_, end, sent) = runSession 24 (Time.fromSeconds 102) sending $ handleDataContents 2 1 "\x40new" >> handleDataContents 0 1 "\1\2"
      (length sent, sendQueueLength end) `shouldBe` (0, 2)

    it "ignores a cookie response it didn't ask for" $ do
      (a, b, sa, _, _, cookieResponse) <- established
      let (events, sa', sent) = runSession 20 (Time.fromSeconds 101) sa $ handlePacket (peerCookieKey a) (peerNode b) cookieResponse
      (events, sa', sent) `shouldBe` ([], sa, [])

  it "takes no handshake from anyone but the peer, even with a cookie naming it" $ do
    a <- newPeer 1
    b <- newPeer 2
    c <- newPeer 3
    let t = Time.fromSeconds 100
        noSession = error "stateless" :: SecureSessionState
        -- Peer C requests a cookie claiming to be A and signs the remaining
        -- handshake with C keys.
        (cookie, _, _) = runSession 1 t noSession $
          createCookie (peerCookieKey b) (cookieTime t) (KeyPair.publicKey $ peerReal a) (KeyPair.publicKey $ peerDht c)
        (sc, _, _) = runSession 2 t noSession $
          fromJust <$> initSession LegacyOnly (peerReal c) (KeyPair.publicKey $ peerReal b) (peerDht c) (KeyPair.publicKey $ peerDht b) (peerNode b)
        (forged, _, _) = runSession 3 t sc $ fromJust <$> createHandshake (peerCookieKey c) cookie
        (opened, _, _) = runSession 4 t noSession $
          openHandshake (peerCookieKey b) (KeyPair.secretKey $ peerReal b) (unRawPayload $ packetPayload forged)
    fmap ohPeerRealPk opened `shouldBe` Nothing

    -- The handshake C makes for itself opens, but not in the session of B with
    -- A.
    let (ownCookie, _, _) = runSession 5 t noSession $
          createCookie (peerCookieKey b) (cookieTime t) (KeyPair.publicKey $ peerReal c) (KeyPair.publicKey $ peerDht c)
        (own, _, _) = runSession 6 t sc $ fromJust <$> createHandshake (peerCookieKey c) ownCookie
        (sb, _, _) = runSession 7 t noSession $
          fromJust <$> initSession LegacyOnly (peerReal b) (KeyPair.publicKey $ peerReal a) (peerDht b) (KeyPair.publicKey $ peerDht a) (peerNode a)
        (events, sb', _) = runSession 8 t sb $ handlePacket (peerCookieKey b) (peerNode c) (fmap unRawPayload own)
    (events, ssStatus sb', ssKeys sb') `shouldBe` ([], ssStatus sb, ssKeys sb)

  it "reports a peer's new DHT key on a Noise initiation regardless of key order" $ do
    p1 <- newPeer 1
    p2 <- newPeer 2
    let check initiator peer = do
          newDht <- KeyPair.newKeyPair
          let t = Time.fromSeconds 100
              noSession = error "stateless" :: SecureSessionState
              restarted = peer
                { peerDht = newDht
                , peerNode = (peerNode peer) { publicKey = KeyPair.publicKey newDht }
                }
              (sInit0, _, _) = runSession 1 t noSession $
                fromJust <$> initSession NoiseOnly (peerReal initiator) (KeyPair.publicKey $ peerReal peer) (peerDht initiator) (KeyPair.publicKey $ peerDht peer) (peerNode peer)
              (_, sInit, _) = runSession 2 t sInit0 maintainSession
              (sPeer, _, _) = runSession 3 t noSession $
                fromJust <$> initSession NoiseOnly (peerReal restarted) (KeyPair.publicKey $ peerReal initiator) (peerDht restarted) (KeyPair.publicKey $ peerDht initiator) (peerNode initiator)
              (cookie, _, _) = runSession 4 t noSession $
                createCookie (peerCookieKey initiator) (cookieTime t) (KeyPair.publicKey $ peerReal restarted) (KeyPair.publicKey $ peerDht restarted)
              (mInit, _, _) = runSession 5 t sPeer $ createNoiseInitiation (peerCookieKey restarted) cookie
              (_, pkt) = fromJust mInit
              (events, _, _) = runSession 6 t sInit $ handlePacket (peerCookieKey initiator) (peerNode peer) (fmap unRawPayload pkt)
          events `shouldBe` [SessionDhtPkChanged (KeyPair.publicKey newDht)]
    check p1 p2
    check p2 p1
