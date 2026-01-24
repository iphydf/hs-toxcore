{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StrictData          #-}

module Tox.Crypto.Core.MonadRandomBytes where

import           Control.Monad.Random      (RandT, getRandoms)
import           Control.Monad.Reader      (ReaderT)
import           Control.Monad.RWS         (RWST)
import           Control.Monad.State       (StateT)
import           Control.Monad.Trans.Class (lift)
import           Control.Monad.Writer      (WriterT)
import           Crypto.Saltine.Core.Utils (randomByteString)
import           Data.Binary               (get)
import           Data.Binary.Get           (Get, getWord16be, getWord32be,
                                            getWord64be, getWord8, runGet)
import           Data.Bits                 (shiftL, shiftR)
import           Data.ByteString           (ByteString, pack, unpack)
import           Data.ByteString.Lazy      (fromStrict)
import           Data.Proxy                (Proxy (..))
import           Data.Word                 (Word16, Word32, Word64, Word8)
import           System.Random             (RandomGen)


import qualified Tox.Crypto.Core.Key       as Key
import           Tox.Crypto.Core.Key       (Key)
import qualified Tox.Crypto.Core.KeyPair   as KeyPair
import           Tox.Crypto.Core.KeyPair   (KeyPair)

class (Monad m, Applicative m) => MonadRandomBytes m where
  randomBytes :: Int -> m ByteString

  newKeyPair :: m KeyPair
  newKeyPair = KeyPair.fromSecretKey <$> randomKey

instance (Monad m, Applicative m, RandomGen s) => MonadRandomBytes (RandT s m) where
  randomBytes n = pack . take n <$> getRandoms

-- | cryptographically secure random bytes from system source
instance MonadRandomBytes IO where
  randomBytes = randomByteString
  newKeyPair = KeyPair.newKeyPair

instance MonadRandomBytes m => MonadRandomBytes (ReaderT r m) where
  randomBytes = lift . randomBytes
  newKeyPair = lift newKeyPair
instance (Monoid w, MonadRandomBytes m) => MonadRandomBytes (WriterT w m) where
  randomBytes = lift . randomBytes
  newKeyPair = lift newKeyPair
instance MonadRandomBytes m => MonadRandomBytes (StateT s m) where
  randomBytes = lift . randomBytes
  newKeyPair = lift newKeyPair
instance (Monoid w, MonadRandomBytes m) => MonadRandomBytes (RWST r w s m) where
  randomBytes = lift . randomBytes
  newKeyPair = lift newKeyPair

randomBinary :: MonadRandomBytes m => Get a -> Int -> m a
randomBinary g len = runGet g . fromStrict <$> randomBytes len

randomKey :: forall m a. (MonadRandomBytes m, Key.CryptoNumber a) => m (Key a)
randomKey = randomBinary get $ Key.encodedByteSize (Proxy :: Proxy a)

randomNonce :: MonadRandomBytes m => m Key.Nonce
randomNonce = randomKey

randomWord64 :: MonadRandomBytes m => m Word64
randomWord64 = randomBinary getWord64be 8
randomWord32 :: MonadRandomBytes m => m Word32
randomWord32 = randomBinary getWord32be 4
randomWord16 :: MonadRandomBytes m => m Word16
randomWord16 = randomBinary getWord16be 2
randomWord8 :: MonadRandomBytes m => m Word8
randomWord8 = randomBinary getWord8 1

-- | Uniformly distributed integer in [0, bound), using exact arithmetic so
-- bounds near 'maxBound' neither lose precision nor overflow.
randomInteger :: MonadRandomBytes m => Integer -> m Integer
randomInteger bound | bound <= 1 = return 0
randomInteger bound = go
  where
    numBits = bitLength (bound - 1)
    numBytes = (numBits + 7) `div` 8
    modulus = (1 :: Integer) `shiftL` numBits
    go = do
      r <- (`mod` modulus) . makeInteger . unpack <$> randomBytes numBytes
      if r >= bound then go else return r
    bitLength n
      | n <= 0    = 0
      | otherwise = 1 + bitLength (n `shiftR` 1)
    makeInteger :: [Word8] -> Integer
    makeInteger = foldr (\w acc -> fromIntegral w + 256 * acc) 0

-- produces Int uniformly distributed in range [0,bound)
randomInt :: MonadRandomBytes m => Int -> m Int
randomInt = fmap fromInteger . randomInteger . toInteger

-- produces Int uniformly distributed in range [low,high]
randomIntR :: MonadRandomBytes m => (Int,Int) -> m Int
randomIntR (low, high)
  | high <= low = return low
  | otherwise = (\d -> fromInteger (toInteger low + d))
      <$> randomInteger (1 + toInteger high - toInteger low)

-- | produces uniformly random element of a list
uniform :: MonadRandomBytes m => [a] -> m a
uniform [] = error "empty list in uniform"
uniform as = (as!!) <$> randomInt (length as)

uniformSafe :: MonadRandomBytes m => [a] -> m (Maybe a)
uniformSafe [] = return Nothing
uniformSafe as = Just <$> uniform as
