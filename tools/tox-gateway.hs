{-# LANGUAGE LambdaCase          #-}
{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | WebSocket-to-TCP gateway for browser access to Tox TCP relays. Connect to
-- @/address/port@ to proxy bytes to and from a relay. To prevent open proxying,
-- the initial browser bytes must form a valid relay handshake and the relay
-- must reply with a handshake first. Only public addresses are allowed unless
-- @--local@ enables loopback and LAN targets for tests. The server listens on
-- @$PORT@ or 8080.
module Main (main) where

import           Control.Concurrent.Async       (race_)
import           Control.Exception              (Handler (..), IOException,
                                                 bracket, catches)
import qualified Data.ByteString                as BS
import qualified Data.ByteString.Char8          as Char8
import           Data.IORef                     (atomicModifyIORef', newIORef)
import           Data.Maybe                     (fromMaybe)
import qualified Network.Socket                 as Socket
import qualified Network.Socket.ByteString      as SocketBS
import qualified Network.WebSockets             as WS
import           System.Environment             (getArgs, lookupEnv)
import           System.IO                      (hPutStrLn, stderr)
import           System.Timeout                 (timeout)
import           Text.Read                      (readMaybe)

import qualified Tox.Application.Sockets        as Sockets
import           Tox.Network.Core.HostAddress   (HostAddress (..), isLan,
                                                 isPublic, readAddress)
import           Tox.Network.Core.PortNumber    (PortNumber (..))
import           Tox.Network.Core.SocketAddress (SocketAddress (..))
import qualified Tox.Network.TCP.Client         as Client
import qualified Tox.Network.TCP.Server         as Server

-- | The most connections at once. Each one uses a socket and two threads.
maxConnections :: Int
maxConnections = 1024

-- | Maximum WebSocket message size in bytes. Relay packets stay under 2 KiB.
maxMessage :: Int
maxMessage = 65536

-- | The client waits this many microseconds for the relay to take the
-- connection and answer the handshake.
handshakeTime :: Int
handshakeTime = 10000000

readSize :: Int
readSize = 4096

main :: IO ()
main = do
  local <- elem "--local" <$> getArgs
  port <- fromMaybe 8080 . (>>= readMaybe) <$> lookupEnv "PORT"
  open <- newIORef (0 :: Int)
  let options = WS.defaultConnectionOptions
        { WS.connectionMessageDataSizeLimit = WS.SizeLimit (fromIntegral maxMessage)
        , WS.connectionFramePayloadSizeLimit = WS.SizeLimit (fromIntegral maxMessage)
        }
      taking = bracket (atomicModifyIORef' open (\n -> (n + 1, n))) (const $ atomicModifyIORef' open (\n -> (n - 1, ())))
  hPutStrLn stderr $ "Listening on " <> show port
  WS.runServerWithOptions WS.defaultServerOptions { WS.serverHost = "0.0.0.0", WS.serverPort = port, WS.serverConnectionOptions = options } $ \pending ->
    case relayOf (WS.requestPath (WS.pendingRequest pending)) of
      Just relay@(SocketAddress host _) | isPublic host || (local && isLan host) -> taking $ \n ->
        if n >= maxConnections
          then WS.rejectRequest pending "Too many connections"
          else WS.acceptRequest pending >>= quietly . passing relay
      _ -> WS.rejectRequest pending "No relay there"

-- | The relay a path names.
relayOf :: BS.ByteString -> Maybe SocketAddress
relayOf path = case Char8.split '/' path of
  ["", address, port] -> SocketAddress
    <$> readAddress (Char8.unpack address)
    <*> parsePort (Char8.unpack port)
  _ -> Nothing

parsePort :: String -> Maybe PortNumber
parsePort s = case s of
  c : _ | c /= '0', length s <= 5, all (\d -> d >= '0' && d <= '9') s
        , Just (p :: Int) <- readMaybe s, p >= 1, p <= 65535 ->
          Just (PortNumber (fromIntegral p))
  _ -> Nothing

-- | A connection ends when either side closes.
quietly :: IO () -> IO ()
quietly action = action `catches`
  [ Handler $ \(_ :: IOException) -> return ()
  , Handler $ \(_ :: WS.ConnectionException) -> return ()
  ]

-- | Verify both handshakes and forward traffic bidirectionally until
-- disconnect.
passing :: SocketAddress -> WS.Connection -> IO ()
passing relay@(SocketAddress host _) conn = do
  mHello <- timeout handshakeTime $ receiveAtLeast Server.clientHandshakeLength BS.empty
  case mHello of
    Just hello | BS.length hello == Server.clientHandshakeLength ->
      bracket (Socket.socket family Socket.Stream Socket.defaultProtocol) Socket.close $ \sock -> do
        answer <- timeout handshakeTime $ do
          Socket.connect sock (Sockets.toSockAddr relay)
          SocketBS.sendAll sock hello
          relayAtLeast sock Client.serverHandshakeLength BS.empty
        case answer of
          Just bytes | BS.length bytes >= Client.serverHandshakeLength -> do
            WS.sendBinaryData conn bytes
            race_ (toRelay sock) (fromRelay sock)
          _ -> return ()
    _ -> return ()
  WS.sendClose conn BS.empty
  where
    family = case host of
      IPv4 _ -> Socket.AF_INET
      IPv6 _ -> Socket.AF_INET6
    receiveAtLeast n got
      | BS.length got >= n = return got
      | otherwise = WS.receiveData conn >>= receiveAtLeast n . (got <>)
    relayAtLeast sock n got
      | BS.length got >= n = return got
      | otherwise = SocketBS.recv sock readSize >>= \case
          chunk | BS.null chunk -> return got
                | otherwise -> relayAtLeast sock n (got <> chunk)
    toRelay sock = WS.receiveData conn >>= SocketBS.sendAll sock >> toRelay sock
    fromRelay sock = SocketBS.recv sock readSize >>= \case
      chunk | BS.null chunk -> return ()
            | otherwise -> WS.sendBinaryData conn chunk >> fromRelay sock
