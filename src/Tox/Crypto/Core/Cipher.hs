-- | Encrypt and decrypt packets with libsodium. Saltine has the same functions,
-- but it lets other threads run during each call. This takes longer than the
-- encryption of a packet.
module Tox.Crypto.Core.Cipher
  ( boxBytes
  , sealBox
  , openBox
  , sealXChaCha
  , openXChaCha
  ) where

import           Data.ByteString          (ByteString)
import qualified Data.ByteString          as BS
import qualified Data.ByteString.Internal as BS (createUptoN')
import qualified Data.ByteString.Unsafe   as BS (unsafeUseAsCString,
                                                 unsafeUseAsCStringLen)
import           Data.Maybe               (fromMaybe)
import           Data.Word                (Word8)
import           Foreign.C.String         (CString)
import           Foreign.C.Types          (CInt (..), CULLong (..))
import           Foreign.Ptr              (Ptr, nullPtr)
import           System.IO.Unsafe         (unsafeDupablePerformIO)

foreign import ccall unsafe "crypto_box_easy_afternm"
  c_box_seal :: Ptr Word8 -> CString -> CULLong -> CString -> CString -> IO CInt

foreign import ccall unsafe "crypto_box_open_easy_afternm"
  c_box_open :: Ptr Word8 -> CString -> CULLong -> CString -> CString -> IO CInt

foreign import ccall unsafe "crypto_aead_xchacha20poly1305_ietf_encrypt"
  c_xchacha_seal :: Ptr Word8 -> Ptr CULLong -> CString -> CULLong -> CString -> CULLong -> CString -> CString -> CString -> IO CInt

foreign import ccall unsafe "crypto_aead_xchacha20poly1305_ietf_decrypt"
  c_xchacha_open :: Ptr Word8 -> Ptr CULLong -> CString -> CString -> CULLong -> CString -> CULLong -> CString -> CString -> IO CInt

-- | Both ciphers make the message this much longer.
boxBytes :: Int
boxBytes = 16

-- | Encrypt a message with a shared key and a nonce. We don't check the sizes: 32
-- bytes for the key and 24 for the nonce.
sealBox, sealXChaCha :: ByteString -> ByteString -> ByteString -> ByteString
sealBox = sealed c_box_seal
sealXChaCha = sealed $ \out input size nonce key ->
  c_xchacha_seal out nullPtr input size nullPtr 0 nullPtr nonce key

-- | Returns 'Nothing' if somebody changed the message or used another key.
openBox, openXChaCha :: ByteString -> ByteString -> ByteString -> Maybe ByteString
openBox = converted (negate boxBytes) c_box_open
openXChaCha = converted (negate boxBytes) $ \out input size nonce key ->
  c_xchacha_open out nullPtr nullPtr input size nullPtr 0 nonce key

type Cipher = Ptr Word8 -> CString -> CULLong -> CString -> CString -> IO CInt

sealed :: Cipher -> ByteString -> ByteString -> ByteString -> ByteString
sealed cipher key nonce = fromMaybe (error "encryption never fails") . converted boxBytes cipher key nonce

converted :: Int -> Cipher -> ByteString -> ByteString -> ByteString -> Maybe ByteString
converted longer cipher key nonce input
  | size < 0 = Nothing
  | otherwise = unsafeDupablePerformIO $
      BS.unsafeUseAsCString key $ \k -> BS.unsafeUseAsCString nonce $ \n ->
        BS.unsafeUseAsCStringLen input $ \(bytes, len) -> do
          (output, failed) <- BS.createUptoN' size $ \out -> (,) size <$> cipher out bytes (fromIntegral len) n k
          return $ if failed == 0 then Just output else Nothing
  where
    size = BS.length input + longer
