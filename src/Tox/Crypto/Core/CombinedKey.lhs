\subsection{Combined Key}

\begin{code}
{-# LANGUAGE StrictData #-}
module Tox.Crypto.Core.CombinedKey where

import qualified Crypto.Saltine.Class        as Sodium (decode, encode)
import qualified Crypto.Saltine.Internal.Box as Sodium (box_beforenmbytes)
import qualified Data.ByteString             as BS
import           Foreign.C.String            (CString)
import           Foreign.C.Types             (CInt (..))
import           Foreign.Marshal.Alloc       (allocaBytes)
import           System.IO.Unsafe            (unsafeDupablePerformIO)

import           Tox.Crypto.Core.Key         (CombinedKey, PublicKey, SecretKey)


{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}

\end{code}

A Combined Key is computed from a Secret Key and a Public Key using the NaCl
function \texttt{crypto\_box\_beforenm}.  Given two Key Pairs KP1 (SK1, PK1) and
KP2 (SK2, PK2), the Combined Key computed from (SK1, PK2) equals the one
computed from (SK2, PK1).  This allows for symmetric encryption, as peers can
derive the same shared key from their own secret key and their peer's public
key.

\begin{code}

-- | libsodium fails on low-order points and leaves the output buffer unwritten.
-- The saltine wrapper ignores that return code, so call it directly and return
-- 'Nothing' on failure.
precompute :: SecretKey -> PublicKey -> Maybe CombinedKey
precompute sk pk = unsafeDupablePerformIO $
  BS.useAsCString (Sodium.encode pk) $ \ppk ->
    BS.useAsCString (Sodium.encode sk) $ \psk ->
      allocaBytes Sodium.box_beforenmbytes $ \out -> do
        failed <- c_box_beforenm out ppk psk
        if failed /= 0
          then return Nothing
          else Sodium.decode <$> BS.packCStringLen (out, Sodium.box_beforenmbytes)

-- | Saltine makes a safe call. If two threads need the same key at once, GHC can lose
-- the result of that: https://gitlab.haskell.org/ghc/ghc/-/issues/28077.
foreign import ccall unsafe "crypto_box_beforenm"
  c_box_beforenm :: CString -> CString -> CString -> IO CInt

\end{code}

In the Tox protocol, packets are encrypted using the public key of the receiver
and the secret key of the sender.  The receiver decrypts the packets using the
receiver's secret key and the sender's public key.

The fact that the same key is used to encrypt and decrypt packets on both sides
means that packets being sent could be replayed back to the sender if there is
nothing to prevent it.

The shared key generation is the most resource intensive part of the
encryption/decryption which means that resource usage can be reduced
considerably by saving the shared keys and reusing them later as much as
possible.
