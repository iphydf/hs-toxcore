{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Application.SocketsSpec (spec) where

import           Control.Concurrent             (threadDelay)
import           Control.Concurrent.Async       (withAsync)
import           Control.Exception              (bracket)
import           Control.Monad                  (filterM, forever)
import           Data.Word                      (Word16, Word32, Word8)
import           Foreign.C.Types                (CInt (..))
import           Foreign.Marshal.Alloc          (allocaBytes)
import           Foreign.Marshal.Utils          (with)
import           Foreign.Ptr                    (Ptr)
import           Foreign.Storable               (peekByteOff)
import qualified Network.Socket                 as Socket
import           System.Timeout                 (timeout)
import           Test.Hspec

import qualified Tox.Application.Sockets        as Sockets
import           Tox.Application.Transport      (Datagrams (..))
import           Tox.Network.Core.HostAddress   (HostAddress (..),
                                                 tupleToHostAddress)
import           Tox.Network.Core.SocketAddress (SocketAddress (..))

foreign import ccall unsafe "getsockname" c_getsockname :: CInt -> Ptr Word8 -> Ptr Word32 -> IO CInt
foreign import ccall unsafe "dup2" c_dup2 :: CInt -> CInt -> IO CInt

-- | Get the file descriptors of our sockets on this port.
descriptorsOn :: Word16 -> IO [CInt]
descriptorsOn port = filterM isOn [3 .. 1023]
  where
    isOn fd = allocaBytes 128 $ \address -> with 128 $ \size -> c_getsockname fd address size >>= \case
      0 -> (== port) <$> ((\high low -> 256 * fromIntegral high + fromIntegral low) <$> byte address 2 <*> byte address 3)
      _ -> return False
    byte :: Ptr Word8 -> Int -> IO Word8
    byte = peekByteOff

spec :: Spec
spec =
  it "opens a new socket on the same port when the system disconnects ours" $
    datagrams $ \ours -> datagrams $ \theirs -> do
      let port = datagramsPort ours
      [fd] <- descriptorsOn port
      -- Reading from an unconnected TCP socket fails in the same way.
      unconnected <- Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol
      _ <- Socket.withFdSocket unconnected (`c_dup2` fd)
      let ourAddress = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) (fromIntegral port)
      withAsync (forever (datagramsSend theirs ourAddress "hello" >> threadDelay 10000)) $ \_ ->
        fmap snd <$> timeout 5000000 (datagramsReceive ours) `shouldReturn` Just "hello"
  where
    datagrams use = bracket (Sockets.openDatagrams False [0]) (mapM_ (datagramsClose . fst)) $ \case
      Just (d, _) -> use d
      Nothing     -> expectationFailure "no free port"
