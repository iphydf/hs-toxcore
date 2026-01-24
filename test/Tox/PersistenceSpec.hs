{-# LANGUAGE StrictData  #-}
{-# LANGUAGE Trustworthy #-}
module Tox.PersistenceSpec where

import           Test.Hspec
import           Test.Hspec.QuickCheck         (modifyMaxSize)

import qualified Data.Binary                   as Binary (decode, encode, get)
import qualified Data.Binary.Get               as Binary (Get)
import qualified Data.ByteString.Lazy          as LBS
import           Data.Proxy                    (Proxy (..))
import qualified Tox.Network.Core.EncodingSpec as EncodingSpec (expectDecoderFail)
import           Tox.Network.Core.EncodingSpec (binarySpec)
import           Tox.Persistence               (SaveData (..), Section (..))
import           Tox.Persistence.Groups        (Memories (..), Memory (..))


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

  -- Other libraries read this section, too.
  it "saves what we remember of a group as 9 binary values" $ do
    let bin bytes = [0xc4, fromIntegral (length bytes)] ++ bytes
        header ty bytes = [fromIntegral (length bytes `mod` 256), fromIntegral (length bytes `div` 256), 0, 0, ty, 0, 0xce, 0x01] ++ bytes
        section bytes = [0, 0, 0, 0, 0x1f, 0x1b, 0xed, 0x15] ++ header 0x64 bytes ++ header 0xff []
        key n = replicate 32 n
        signatures = [replicate 64 5, replicate 64 6]
        entry = 0x99 : concatMap bin [key 9, key 4, key 1 ++ key 2, [], key 3, [], [7, 8], [112, 119], concat signatures]
        memory = Memory (strict (key 9)) (Just (keyed 4)) (map keyed [1, 2]) [] [keyed 3] [] (strict [7, 8]) (strict [112, 119]) (map strict signatures)
        strict = LBS.toStrict . LBS.pack
        keyed = Binary.decode . LBS.pack . key
        saved = SaveData [SectionGroupMemory (Memories [memory]), SectionEOF]
    LBS.unpack (Binary.encode saved) `shouldBe` section (0x91 : entry)
    -- The second entry is cut off.
    Binary.decode (LBS.pack (section (0x92 : entry ++ take 40 entry))) `shouldBe` saved

  where
    expectDecoderFail =
      EncodingSpec.expectDecoderFail (Binary.get :: Binary.Get SaveData)
