-- | Compare our packets with the ones that toxcore makes from the same keys,
-- time and random bytes.
module Tox.FromToxcore
  ( shouldEqual
  , same
  , sameKeys
  ) where

import           Crypto.Saltine.Class    (IsEncoding)
import qualified Crypto.Saltine.Class    as Sodium
import           Data.ByteString         (ByteString)
import qualified Data.ByteString         as BS
import qualified Data.ByteString.Base16  as Base16
import qualified Data.ByteString.Char8   as BC
import           Data.Foldable           (asum)
import           Data.Maybe              (fromJust)
import           Data.Word               (Word8)
import           Test.Hspec

import qualified Tox.Crypto.Core.KeyPair as KeyPair
import           Tox.Crypto.Core.KeyPair (KeyPair)
import qualified Tox.Crypto.Core.Sign    as Sign

infix 1 `shouldEqual`

-- | Check that each packet is the same as in toxcore. Long packets are hashed.
shouldEqual :: [(String, ByteString)] -> [(String, String)] -> Expectation
shouldEqual ours theirs = do
  filter (uncurry (/=)) (zip hashed theirs) `shouldBe` []
  length ours `shouldBe` length theirs
  where
    hashed = [ (name, BC.unpack . Base16.encode $ if BS.length bytes > 80 then Sign.sha256 bytes else bytes) | (name, bytes) <- ours ]

-- | A key or nonce in which all bytes are the same.
same :: IsEncoding a => Word8 -> a
same byte = fromJust . asum $ map (Sodium.decode . (`BS.replicate` byte)) [24, 32]

sameKeys :: Word8 -> KeyPair
sameKeys = KeyPair.fromSecretKey . same
