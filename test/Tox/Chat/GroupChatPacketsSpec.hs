{-# LANGUAGE OverloadedStrings #-}
-- | Round-trip tests for signed group packets.
module Tox.Chat.GroupChatPacketsSpec (spec) where

import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.Binary                        as Binary
import           Data.Bits                          (complement)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (sort, sortOn)
import           Data.Maybe                         (fromJust, isNothing)
import           Data.Word                          (Word64, Word8)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Chat.GroupChatPackets
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Sign               as Sign
import           Tox.FromToxcore
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.PortNumber        (PortNumber (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Onion.GroupAnnounce

keysOf :: Word8 -> Sign.SignKeyPair
keysOf = fromJust . Sign.signKeyPairFromSeed . BS.replicate 32

keyOf :: Sodium.IsEncoding a => Word8 -> a
keyOf = fromJust . Sodium.decode . BS.replicate 32

bytesUpTo :: Int -> Gen BS.ByteString
bytesUpTo n = BS.pack <$> (choose (0, n) >>= vector)

stateWith :: BS.ByteString -> BS.ByteString -> SharedState
stateWith name password = SharedState 3 (extEncPk founder) (extSigPk founder) 100 name 1 password
  (BS.replicate Sign.sha256Length 7) 0 2
  where
    founder = fromJust $ extKeysFromSign (keysOf 2)

-- | The bytes with 1 byte changed.
flipped :: Int -> BS.ByteString -> BS.ByteString
flipped i bytes = case BS.splitAt i bytes of
  (front, back) | Just (b, rest) <- BS.uncons back -> front <> BS.cons (complement b) rest
  _                                                 -> bytes

spec :: Spec
spec = do
  it "makes the same packets as toxcore" $ do
    let extKeys = fromJust . extKeysFromSign . keysOf
        (founder, moderator, peer) = (extKeys 2, extKeys 3, extKeys 4)
        nonce = fromJust . Sodium.decode $ BS.replicate 24 0x42
        shared = fromJust $ CombinedKey.precompute (extEncSk founder) (extEncPk moderator)
        relay = NodeInfo TCP (SocketAddress host (PortNumber 3389)) (keyOf 0x66)
        host = IPv4 $ tupleToHostAddress (198, 51, 100, 7)
        mods = [extSigPk moderator]
        sanction = makeSanction (extSign founder) (LBS.toStrict (Binary.encode (1700000000 :: Word64))) (extEncPk peer)
        state = SharedState 3 (extEncPk founder) (extSigPk founder) 100 "Lab" 1 "secret" (modListHash mods) 7 1
        packet lossless n = wrapPacket lossless (extEncPk founder) shared nonce (if lossless then gpBroadcast else gpPing)
          (if lossless then Just 7 else Nothing) (BS.pack (take n (cycle [0 ..])))
        ours =
          [ ("moderators", packModList mods)
          , ("shared state", signSharedState (keysOf 9) state)
          , ("topic", signTopic (extSign founder) (TopicInfo 5 "Plans" (extSigPk founder)))
          , ("sanctions", packSanctionsList [sanction] (makeCreds (extSign founder) [sanction] 5))
          , ("peer info", packPeerInfo "Alice" 2)
          , ("handshake", fromJust $ wrapHandshake (extEncPk founder) (extEncSk founder) (extEncPk moderator) nonce
              (Handshake handshakeRequest (keyOf 0x55) (extSigPk founder) requestInvite joinPrivate (Just relay)))
          , ("announcement", packAnnounce (Announce (extEncPk peer) (Just (SocketAddress host (PortNumber 33445))) (Just relay)))
          , ("probe", packProbe peer (Sign.signPublicKey (keysOf 9)) (keyOf 0x55) (BS.replicate probeNonceLength 0x42))
          ] ++ [ (kind ++ " " ++ show n, packet lossless n) | (kind, lossless) <- [("lossless", True), ("lossy", False)], n <- [0, 1, 7, 490, 491, 500] ]
    ours `shouldEqual`
      [ ("moderators", "0001ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1")
      , ("shared state", "0d321a49f73e68b4af4ae0a23505ac1fc9f87ca0fb9021041c924ea04bbc8e5f")
      , ("topic", "f6976ab727e2df60dec876a314176267526a9a54f82a766ece28a2c362be2dc5")
      , ("sanctions", "b823991fec0a05d29e593c44cba0a07f9fcd20b4ff5104ec4349ba69044a4b3a")
      , ("peer info", "02266c5426b7964a5b414976cdc6b88e63c32f2849d95e8168b7e4de8b1e0665")
      , ("handshake", "543ddd4ee6a80a4fb54af90cf829a44b169fe0e59dd4d973382b3a02edccdc43")
      , ("announcement", "edd03cade80d29de6ea313a74ab369f4732ecb36649066b78b5b2dd664cb0417010102c633640782a582c63364070d3d6666666666666666666666666666666666666666666666666666666666666666")
      , ("probe", "4d58a11cd96604734f2cbf387c00ba533e446f72eb1e8fd9e96df1974c4e7db9")
      , ("lossless 0", "66c09e67233a6a13f1f9b1807ebf06506c1978fb4daada92169419767cdd6618")
      , ("lossless 1", "88e0a79b2f13a1a3eefa47624d6dfab4e6db80b7488b02bd7b1584179c4fff3c")
      , ("lossless 7", "3a5a88117f36f58395ef37c4188da69b231a954c67f5064c06c97470d869ca97")
      , ("lossless 490", "306307f00d6b19ce2df5bc80c22017176ca41ead1e543fc2471e60cf2dce0c9a")
      , ("lossless 491", "c6fdd5da2205ec7a5819c083f2d4b7ea6325d1bb4cbc334676ee9d1d1699df09")
      , ("lossless 500", "8fbb95a8d8ae00f49b2d7a46314f429f8ddb76890dfafdc1cdb4a603c65fb55c")
      , ("lossy 0", "5c60346e7c911a5f6ba154129174cafe75b294ac3bbd5549632f48cec6266f8410424242424242424242424242424242424242424242424242535180ac6cc8a3e1b4beeb0b1e05a06d0d73ee8c7edb")
      , ("lossy 1", "5c60346e7c911a5f6ba154129174cafe75b294ac3bbd5549632f48cec6266f8410424242424242424242424242424242424242424242424242d519747785f6fe437ff412ddb7b674470d73ee8c7fda")
      , ("lossy 7", "98350f447c005d377eac27f4bb25ce11fa26fd1d1149677b7d83c41939dd1848")
      , ("lossy 490", "620e7dab57b5640a23cb45152740f68053986757ec8f18c05368c9ed1042799c")
      , ("lossy 491", "bb662f47581a4b2c8bc69606e53a81c716fc89163aeeffcb14c51570487cf95e")
      , ("lossy 500", "851f7a5f51837fedf83dd5b3fc9b844af4506e335282d988378755d74a29eaf2")
      ]

  it "proves the shared state to one peer, with its version" $ do
    let hash = settingsProof (BS.replicate Sign.signatureLength 1) (keyOf 2) (keyOf 3)
    [("proof", packProof 258 hash)] `shouldEqual` [("proof", "00000102b7cbd1fa0f3bd52850652f0550b1b1640e715f2dca69821db9d4069bdd8b4369")]
    unpackProof (packProof 258 hash) `shouldBe` Just (258, hash)

  describe "a probe" $ do
    let self = fromJust (extKeysFromSign (keysOf 4))
        chatId = Sign.signPublicKey (keysOf 9)
        probe = packProbe self chatId (keyOf 2) (BS.replicate probeNonceLength 1)
    it "shows a friend in the group who asks, also if more comes after it" $
      [ openProbe chatId (keyOf 2) (probe <> more) | more <- ["", "more"] ] `shouldBe` replicate 2 (Just (extSigPk self, extEncPk self))
    it "is no use to anybody else" $
      [openProbe (Sign.signPublicKey (keysOf 8)) (keyOf 2) probe, openProbe chatId (keyOf 3) probe] `shouldBe` [Nothing, Nothing]
    it "doesn't open changed" . forAll (choose (0, probeLength - 1)) $ \i ->
      isNothing (openProbe chatId (keyOf 2) (flipped i probe)) .&&. isNothing (openProbe chatId (keyOf 2) (BS.take i probe))

  describe "the shared state" $ do
    let chat = keysOf 9
    it "opens as the chat signed it" $
      forAll ((,) . BS.cons 0x61 <$> bytesUpTo (maxGroupNameSize - 1) <*> bytesUpTo maxPasswordSize) $ \(name, password) ->
        (fst <$> openSharedState (Sign.signPublicKey chat) (signSharedState chat (stateWith name password)))
          === Just (stateWith name password)
    it "doesn't open changed" $ do
      let signed = signSharedState chat (stateWith "Lab" "pw")
      forAll (choose (0, BS.length signed - 1)) $ \i ->
        isNothing (openSharedState (Sign.signPublicKey chat) (flipped i signed))
    it "doesn't open signed by another" $
      openSharedState (Sign.signPublicKey (keysOf 8)) (signSharedState chat (stateWith "Lab" "pw"))
        `shouldSatisfy` isNothing

  describe "the topic" $ do
    let setter = keysOf 4
        topicOf text = TopicInfo 5 text (Sign.signPublicKey setter)
    it "opens as its setter signed it" $
      forAll (bytesUpTo maxTopicSize) $ \text ->
        ((\(info, _, _) -> info) <$> openTopic (signTopic setter (topicOf text))) === Just (topicOf text)
    it "doesn't open changed" $ do
      let signed = signTopic setter (topicOf "plans")
      forAll (choose (0, BS.length signed - 1)) $ \i -> isNothing (openTopic (flipped i signed))

  describe "the moderators" $
    it "come back sorted, and hash the same in any order" $
      forAll (choose (0, 10) >>= flip vectorOf (BS.pack <$> vector 32)) $ \mods ->
        (unpackModList (packModList mods), modListHash mods) === (Just (sort mods), modListHash (reverse mods))

  describe "the sanctions" $ do
    let founder = keysOf 5
        signature = BS.takeEnd Sign.signatureLength . snPacked
        sanctions = sortOn signature [makeSanction founder sanctionTimeSet (keyOf n) | n <- [11 .. 15]]
        list = packSanctionsList sanctions (makeCreds founder sanctions 2)
    it "open when their setter may set them" $
      fst <$> openSanctionsList [Sign.signPublicKey founder] list `shouldBe` Just sanctions
    it "don't when their setter may not" $
      openSanctionsList [Sign.signPublicKey (keysOf 6)] list `shouldSatisfy` isNothing
    -- toxcore before 0.2.22 hashes them in the order of the list.
    it "come in the order of their hash" $
      forAll (shuffle sanctions) $ \shuffled -> do
        let hashOf some = Sign.sha256 (BS.concat (map signature some) <> "\2\0\0\0")
            signed = makeCreds founder shuffled 2
            older = signed { crHash = hashOf shuffled }
        (crHash signed, packSanctionsList shuffled signed, packSanctionsList shuffled older)
          === (hashOf sanctions, list, "\0\5" <> BS.concat (map snPacked shuffled) <> packCreds older)
    it "don't once changed" $
      forAll (choose (2, BS.length list - 1)) $ \i ->
        isNothing (openSanctionsList [Sign.signPublicKey founder] (flipped i list))

  describe "announcements" $ do
    let udp = SocketAddress (IPv4 0x0100007f) (PortNumber 33445)
        relay = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) (PortNumber 3389)) (keyOf 3)
        announce = Announce (keyOf 2) (Just udp) (Just relay)
    it "read back as written" $ do
      unpackAnnounce (packAnnounce announce) `shouldBe` Just announce
      unpackAnnounces (packAnnounce announce <> packAnnounce announce { anRelay = Nothing })
        `shouldBe` Just [announce, announce { anRelay = Nothing }]
    it "name one relay at most, as toxcore reads them" $ do
      let packed = packAnnounce announce
          (start, rest) = BS.splitAt 33 packed
      unpackAnnounce (start <> BS.cons 2 (BS.drop 1 rest)) `shouldBe` Nothing
