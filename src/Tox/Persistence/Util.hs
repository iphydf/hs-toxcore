{-# LANGUAGE StrictData #-}
module Tox.Persistence.Util where

import           Control.Applicative       (optional)
import           Control.Monad             (when)
import           Data.Binary               (Binary (get))
import           Data.Binary.Get           (Get)
import qualified Data.Binary.Get           as Get
import           Data.Binary.Put           (Put)
import qualified Data.Binary.Put           as Put
import           Data.Word                 (Word16, Word32)
import qualified Test.QuickCheck.Arbitrary as Arbitrary
import           Test.QuickCheck.Arbitrary (Arbitrary)
import qualified Test.QuickCheck.Gen       as Gen
import           Test.QuickCheck.Gen       (Gen)


-- | Generate a short list of elements that contain lists themselves.
shortList :: Arbitrary a => Gen [a]
shortList = Gen.choose (0, 4) >>= Arbitrary.vector

-- | Get entries until there is one that we can't read. Skip the rest, like toxcore.
getList :: Binary a => Get [a]
getList = getMany get

getMany :: Get a -> Get [a]
getMany entry = go [] <* Get.getRemainingLazyByteString
  where
    go xs = optional entry >>= maybe (return $ reverse xs) (go . (: xs))

getSectionHeader :: Word16 -> Get (Int, Word16)
getSectionHeader sectionMagic = do
    len   <- Get.getWord32le
    ty    <- Get.getWord16le
    magic <- Get.getWord16le
    when (magic /= sectionMagic) $
        fail $ "wrong magic number for section: "
            ++ show magic ++ " != " ++ show sectionMagic

    when (toInteger len > toInteger (maxBound :: Int)) $
        fail "section too large"

    return (fromIntegral len, ty)

putSectionHeader :: Word16 -> Word32 -> Word16 -> Put
putSectionHeader sectionMagic len ty = do
    Put.putWord32le len
    Put.putWord16le ty
    Put.putWord16le sectionMagic
