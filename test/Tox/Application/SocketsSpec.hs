{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Application.SocketsSpec (spec) where

import           Control.Concurrent             (threadDelay)
import           Control.Concurrent.Async       (withAsync)
import           Control.Exception              (bracket)
import           Control.Monad                  (filterM, forM, forM_, forever,
                                                 replicateM)
import qualified Data.ByteString.Char8          as BS8
import           Data.Maybe                     (catMaybes)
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
import           Tox.Application.Transport      (Datagrams (..), Sleeper (..))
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
spec = do
  it "opens a new socket on the same port when the system disconnects ours" $
    datagrams Sockets.Polling $ \ours -> datagrams Sockets.Polling $ \theirs -> do
      [fd] <- descriptorsOn (datagramsPort ours)
      -- Reading from an unconnected TCP socket fails in the same way.
      unconnected <- Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol
      _ <- Socket.withFdSocket unconnected (`c_dup2` fd)
      receiving ours $ \receive ->
        withAsync (forever (datagramsSend theirs (addressOf ours) "hello" >> threadDelay 10000)) $ \_ ->
          timeout 5000000 receive `shouldReturn` Just "hello"

  forM_ [Sockets.Polling, Sockets.Threaded] $ \reading ->
    it ("receives all datagrams, in order (" ++ show reading ++ ")") $
      datagrams reading $ \ours -> datagrams reading $ \theirs -> receiving ours $ \receive -> do
        let sent = map (BS8.pack . show) [1 .. 500 :: Int]
        withAsync (forM_ sent $ \bytes -> datagramsSend theirs (addressOf ours) bytes >> threadDelay 100) $ \_ ->
          timeout 5000000 (replicateM 500 receive) `shouldReturn` Just sent

  it "keeps a burst that is too big for the system" $
    datagrams Sockets.Polling $ \ours -> datagrams Sockets.Polling $ \theirs -> do
      let sent = [ BS8.pack (show i) <> BS8.replicate 1390 ' ' | i <- [1 .. 600 :: Int] ]
          receiveAll = datagramsTake ours >>= maybe (return []) (\d -> (d :) <$> receiveAll)
          -- Ten arrive while we handle one.
          attempt = do
            first <- forM (groups 10 sent) $ \some -> mapM_ (datagramsSend theirs (addressOf ours)) some >> datagramsTake ours
            rest <- receiveAll
            return $ map snd (catMaybes first ++ rest) == sent
          -- On a busy machine, this can take longer than a burst.
          try n = attempt >>= \ok -> if ok || n == 1 then return ok else try (n - 1 :: Int)
      try 20 `shouldReturn` True
  where
    groups _ [] = []
    groups n xs = let (some, rest) = splitAt n xs in some : groups n rest
    datagrams reading use = bracket (Sockets.openDatagramsBy reading False [0]) (mapM_ (datagramsClose . fst)) $ \case
      Just (d, _) -> use d
      Nothing     -> expectationFailure "no free port"
    receiving d use = bracket (Sockets.newSleeper (Just d)) sleeperClose $ \sleeper ->
      let receive = datagramsTake d >>= maybe (sleepFor sleeper Nothing >> receive) (return . snd) in use receive
    addressOf d = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) (fromIntegral (datagramsPort d))
