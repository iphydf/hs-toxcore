{-# LANGUAGE StrictData #-}
-- | Deterministic random byte generator backed by a stream cipher. A node
-- stores the generator in state and produces repeatable output for a given key.
-- Security matches the cipher while the key remains secret; the monotonic
-- counter prevents nonce reuse.
module Tox.Crypto.Core.Generator
  ( Generator
  , newGenerator
  , takeBytes
  ) where

import qualified Crypto.Saltine.Class       as Sodium
import qualified Crypto.Saltine.Core.Stream as Stream
import           Data.Binary.Put            (putByteString, putWord64be, runPut)
import           Data.ByteString            (ByteString)
import qualified Data.ByteString            as BS
import qualified Data.ByteString.Lazy       as LBS
import           Data.Maybe                 (fromJust)
import           Data.Word                  (Word64)

data Generator = Generator
  { key     :: Stream.Key
  , counter :: Word64
  , buffer  :: ByteString
  }

-- | Make a generator from 32 secret bytes, or Nothing for any other length.
newGenerator :: ByteString -> Maybe Generator
newGenerator bytes = (\k -> Generator k 0 BS.empty) <$> Sodium.decode bytes

-- | We make random bytes a block at a time, so most calls to 'takeBytes' don't
-- call the cipher.
blockSize :: Int
blockSize = 4096

-- | Read @n@ bytes from the stream. Output is identical regardless of chunk
-- boundaries. The returned slice is copied so it does not retain the rest of
-- the 4 KiB block.
takeBytes :: Int -> Generator -> (ByteString, Generator)
takeBytes n g
  | n <= 0 = (BS.empty, g)
  | BS.length (buffer g) >= n =
      let (taken, rest) = BS.splitAt n (buffer g)
      in (BS.copy taken, g { buffer = rest })
  | otherwise = go (n - BS.length (buffer g)) (counter g) [buffer g | not (BS.null (buffer g))]
  where
    go need ctr acc =
      let blk = Stream.stream (key g) (nonceAt ctr) blockSize
          ctr' = ctr + 1
      in if need <= blockSize
           then let (taken, rest) = BS.splitAt need blk
                    out = if null acc then BS.copy taken else BS.concat (reverse (taken : acc))
                in (out, g { counter = ctr', buffer = rest })
           else go (need - blockSize) ctr' (blk : acc)
    nonceAt ctr = fromJust . Sodium.decode . LBS.toStrict . runPut $
      putWord64be ctr >> putByteString (BS.replicate 16 0)
