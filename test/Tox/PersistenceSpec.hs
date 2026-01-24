{-# LANGUAGE StrictData  #-}
{-# LANGUAGE Trustworthy #-}
module Tox.PersistenceSpec where

import           Test.Hspec
import           Test.Hspec.QuickCheck         (modifyMaxSize)

import qualified Data.Binary                        as Binary (decode, encode, get)
import qualified Data.Binary.Get                    as Binary (Get)
import qualified Data.ByteString.Lazy               as LBS
import           Data.Proxy                         (Proxy (..))
import qualified Tox.Network.Core.EncodingSpec      as EncodingSpec (expectDecoderFail)
import           Tox.Network.Core.EncodingSpec      (binarySpec)
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Persistence                    (SaveData (..), Section (..))
import           Tox.Persistence.Bytes              (Bytes (..))
import           Tox.Persistence.DHT                (DHT (..), DhtSection (..))
import           Tox.Persistence.Groups             (AllMembers (..), Members (..),
                                                     Memories (..), Memory (..))
import           Tox.Persistence.Nodes              (Nodes (..))


spec :: Spec
spec = do
  -- Individual section specs test full sizes. Use small sections here to verify
  -- section framing.
  modifyMaxSize (const 10) $ binarySpec (Proxy :: Proxy SaveData)

  it "should handle invalid magic numbers" $ do
    expectDecoderFail [0x00, 0x00, 0x00, 0x01]
      "savedata should start with 32 zero-bits"
    expectDecoderFail [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
      "wrong magic number"

  -- Other libraries read these sections, too.
  let bin bytes = [0xc4, fromIntegral (length bytes)] ++ bytes
      header ty bytes = [fromIntegral (length bytes `mod` 256), fromIntegral (length bytes `div` 256), 0, 0, ty, 0, 0xce, 0x01] ++ bytes
      file ty bytes = [0, 0, 0, 0, 0x1f, 0x1b, 0xed, 0x15] ++ header ty bytes ++ header 0xff []
      key n = replicate 32 n
      strict = LBS.toStrict . LBS.pack
      keyed = Binary.decode . LBS.pack . key

  -- One bad node or group must not cost our user the whole profile.
  it "leaves out what it can't read, except for our keys" $ do
    let decoded bytes = [ (names, relays) | SaveData sections <- [Binary.decode (LBS.pack bytes)]
                                          , let names = [ n | SectionName n <- sections ]
                                          , let relays = concat [ ns | SectionTcpRelays (Nodes ns) <- sections ] ]
        start = [0, 0, 0, 0, 0x1f, 0x1b, 0xed, 0x15]
        name = header 0x04 [65]
        relay = [130, 127, 0, 0, 1, 1, 2] ++ key 9
        node = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 0x0102) (keyed 9)
    map (\bad -> decoded (start ++ bad ++ name ++ header 0xff []))
      [header 0x02 [1, 2, 3, 4], header 0x07 [0xc1], header 0x0a (relay ++ [77, 1, 2]), header 0x03 [1, 2, 3]]
      `shouldBe` [ [([Bytes (LBS.pack [65])], relays)] | relays <- [[], [], [node], []] ]
    -- The last section may also be missing.
    decoded (start ++ name) `shouldBe` [([Bytes (LBS.pack [65])], [])]
    expectDecoderFail (start ++ header 0x01 [1, 2, 3]) "not enough bytes"

  it "skips unknown parts of the DHT section" $ do
    let part ty bytes = [fromIntegral (length bytes), 0, 0, 0, ty, 0, 0xce, 0x11] ++ bytes
        section = header 0x02 ([0x0d, 0x00, 0x59, 0x01] ++ part 9 [1, 2, 3] ++ part 4 [])
    Binary.decode (LBS.pack ([0, 0, 0, 0, 0x1f, 0x1b, 0xed, 0x15] ++ section ++ header 0xff []))
      `shouldBe` SaveData [SectionDHT (DHT [DhtSectionNodes (Nodes [])]), SectionEOF]

  it "saves what we remember of a group as 9 binary values" $ do
    let section = file 0x64
        signatures = [replicate 64 5, replicate 64 6]
        entry = 0x99 : concatMap bin [key 9, key 4, key 1 ++ key 2, [], key 3, [], [7, 8], [112, 119], concat signatures]
        memory = Memory (strict (key 9)) (Just (keyed 4)) (map keyed [1, 2]) [] [keyed 3] [] (strict [7, 8]) (strict [112, 119]) (map strict signatures) []
        saved = SaveData [SectionGroupMemory (Memories [memory]), SectionEOF]
    LBS.unpack (Binary.encode saved) `shouldBe` section (0x91 : entry)
    -- The second entry is cut off.
    Binary.decode (LBS.pack (section (0x92 : entry ++ take 40 entry))) `shouldBe` saved

  it "saves the other members of a group as 2 binary values" $ do
    let section = file 0x65
        entry = 0x92 : bin (key 9) ++ bin (key 1 ++ key 2)
        saved = SaveData [SectionGroupMembers (AllMembers [Members (strict (key 9)) (map keyed [1, 2])]), SectionEOF]
    LBS.unpack (Binary.encode saved) `shouldBe` section (0x91 : entry)
    Binary.decode (LBS.pack (section (0x92 : entry ++ take 40 entry))) `shouldBe` saved

  where
    expectDecoderFail =
      EncodingSpec.expectDecoderFail (Binary.get :: Binary.Get SaveData)
