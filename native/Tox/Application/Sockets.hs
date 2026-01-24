{-# LANGUAGE CPP                 #-}
{-# LANGUAGE LambdaCase          #-}
{-# LANGUAGE MultiWayIf          #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TupleSections       #-}
-- | Native OS socket transport for the shell.
module Tox.Application.Sockets
  ( datagramsAvailable
  , openDatagrams
  , openDatagramsBy
  , Reading (..)
  , newSleeper
  , connect
  , listen
  , resolve
  , toSockAddr
  , fromSockAddr
  ) where

import           Control.Concurrent             (forkIO, killThread,
                                                 rtsSupportsBoundThreads)
import           Control.Concurrent.MVar        (modifyMVar_, newEmptyMVar,
                                                 newMVar, putMVar, readMVar,
                                                 tryTakeMVar)
import           Control.Exception              (bracketOnError, onException,
                                                 throwIO, try)
import           Control.Monad                  (forever, void, when)
import qualified Data.ByteString                as BS
import           Data.Int                       (Int16, Int32)
import           Data.IORef                     (atomicModifyIORef', newIORef)
import           Data.Maybe                     (mapMaybe)
import           Data.Word                      (Word16, Word32, Word8)
import           Foreign.C.Error                (Errno (..), eAGAIN, eINTR,
                                                 eNOTCONN, eWOULDBLOCK,
                                                 getErrno, throwErrno)
import           Foreign.C.Types                (CInt (..), CSize (..),
                                                 CULong (..))
import           Foreign.ForeignPtr             (mallocForeignPtrBytes,
                                                 withForeignPtr)
import           Foreign.Marshal.Utils          (with)
import           Foreign.Ptr                    (Ptr, castPtr)
import           Foreign.Storable               (peekByteOff, pokeByteOff)
import           GHC.IO.Exception               (IOException (..))
import qualified Network.Socket                 as Socket
import qualified Network.Socket.Address         as Address
import qualified Network.Socket.ByteString      as SocketBS
import           System.Posix.Types             (CSsize (..))

import           Tox.Application.Proxy          (Proxy (..), ProxyType (..),
                                                 handshake)
import           Tox.Application.Transport      (Arrival (..), Datagrams (..),
                                                 Listener (..), Sleeper (..),
                                                 Stream (..), readAhead,
                                                 simpleSleeper)
import           Tox.Core.Time                  (getTime)
import           Tox.Network.Core.HostAddress   (HostAddress (..),
                                                 hostAddressToTuple,
                                                 tupleToHostAddress)
import           Tox.Network.Core.PortNumber    (PortNumber (..))
import           Tox.Network.Core.SocketAddress (SocketAddress (..))
import qualified Tox.Network.TCP.Server         as Server

-- | Two ways to read from a UDP socket.
data Reading
  = Polling
    -- ^ Ask the system to wait for a datagram and everything else at once.
  | Threaded
    -- ^ Start another thread for reading.
  deriving (Eq, Show)

bestReading :: Reading
#if defined(mingw32_HOST_OS)
bestReading = Threaded

c_poll, c_poll_now :: Ptr Int32 -> CULong -> CInt -> IO CInt
c_poll _ _ _ = return (-1)
c_poll_now = c_poll
#else
-- Without the threaded runtime, a system call blocks all threads.
bestReading = if rtsSupportsBoundThreads then Polling else Threaded

foreign import ccall safe "poll"
  c_poll :: Ptr Int32 -> CULong -> CInt -> IO CInt

-- | The same, but only for calls that don't wait. A safe call would hand over to
-- another thread of the system.
foreign import ccall unsafe "poll"
  c_poll_now :: Ptr Int32 -> CULong -> CInt -> IO CInt
#endif

foreign import ccall unsafe "recvfrom"
  c_recvfrom :: CInt -> Ptr Word8 -> CSize -> CInt -> Ptr Socket.SockAddr -> Ptr Word32 -> IO CSsize

datagramsAvailable :: Bool
datagramsAvailable = True

readSize :: Int
readSize = 4096

-- | Bytes for received datagrams. toxcore also asks for this.
receiveBuffer :: Int
receiveBuffer = 2 * 1024 * 1024

relaySendBuffer :: Int
relaySendBuffer = 65536

-- | Return the socket and a 'Bool' indicating active IPv6 dual-stack mode. iOS
-- disconnects the sockets of suspended apps. We then open a new socket on the
-- same port.
openDatagrams :: Bool -> [Word16] -> IO (Maybe (Datagrams, Bool))
openDatagrams = openDatagramsBy bestReading

openDatagramsBy :: Reading -> Bool -> [Word16] -> IO (Maybe (Datagrams, Bool))
openDatagramsBy reading wantIpv6 ports = boundSocket wantIpv6 ports >>= \case
  Nothing -> return Nothing
  Just opened@(first, firstIpv6) -> flip onException (Socket.close first) $ do
    port <- fromIntegral <$> Socket.socketPort first
    current <- newMVar opened
    let receive from = do
          (sock, _) <- readMVar current
          try (from sock) >>= \case
            Right (Just (bs, sender)) -> maybe (receive from) (return . Just . (, bs)) (fromSockAddr sender)
            Right Nothing             -> return Nothing
            Left e
              | disconnected e -> reopen e >> receive from
              | otherwise      -> throwIO e
        reopen e = modifyMVar_ current $ \(sock, _) -> do
          Socket.close sock
          boundSocket wantIpv6 (port : ports) >>= maybe (throwIO e) return
        send to bs = do
          (sock, ipv6) <- readMVar current
          () <$ SocketBS.sendTo sock bs ((if ipv6 then toSockAddr6 else toSockAddr) to)
        close = Socket.close . fst =<< readMVar current
    datagrams <- case reading of
      Polling -> do
        buffer <- mallocForeignPtrBytes readSize
        next <- readAhead getTime . receive $ withForeignPtr buffer . receiveNow
        return $ Datagrams port send next
          (Descriptor $ Socket.unsafeFdSocket . fst =<< readMVar current) close
      Threaded -> do
        next <- newEmptyMVar
        reader <- forkIO . forever $
          try (receive $ \sock -> Just <$> SocketBS.recvFrom sock readSize) >>= putMVar next
        return $ Datagrams port send (tryTakeMVar next >>= maybe (return Nothing) (either failed return))
          (Blocking . void $ readMVar next) (killThread reader >> close)
    return $ Just (datagrams, firstIpv6)
  where
    disconnected e = (Errno <$> ioe_errno e) == Just eNOTCONN
    failed e = throwIO (e :: IOException)

-- | Take a datagram that has already arrived. The functions of "Network.Socket"
-- would wait for one.
receiveNow :: Socket.Socket -> Ptr Word8 -> IO (Maybe (BS.ByteString, Socket.SockAddr))
receiveNow sock buffer = do
  address <- mallocForeignPtrBytes addressSize
  Socket.withFdSocket sock $ \fd -> withForeignPtr address $ \from -> with (fromIntegral addressSize) $ \size ->
    let go = c_recvfrom fd buffer (fromIntegral readSize) 0 from size >>= \n -> if n < 0
          then getErrno >>= \e -> if
            | e == eAGAIN || e == eWOULDBLOCK -> return Nothing
            | e == eINTR                      -> go
            | otherwise                       -> throwErrno "Tox.Application.Sockets.receiveNow"
          else do
            bytes <- BS.packCStringLen (castPtr buffer, fromIntegral n)
            Just . (,) bytes <$> Address.peekSocketAddress from
    in go
  where
    -- This is the size of @sockaddr_storage@.
    addressSize = 128

-- | Create a sleeper that also wakes up for datagrams. We wait for everything
-- with one system call. With the I/O manager of the runtime, each datagram wakes
-- two more threads.
newSleeper :: Maybe Datagrams -> IO Sleeper
newSleeper udp = case (bestReading, datagramsArrival <$> udp) of
  (_, Just (Blocking arrival))         -> simpleSleeper (Just arrival)
  (Threaded, _)                        -> simpleSleeper Nothing
  (Polling, Just (Descriptor current)) -> pollSleeper current
  -- @poll@ ignores negative descriptors.
  (Polling, Nothing)                   -> pollSleeper (return (-1))

pollSleeper :: IO CInt -> IO Sleeper
pollSleeper socket = do
  (bell, button) <- Socket.socketPair Socket.AF_UNIX Socket.Stream Socket.defaultProtocol
  state <- newIORef Awake
  bellFd <- Socket.unsafeFdSocket bell
  polled <- mallocForeignPtrBytes 16
  let ring = atomicModifyIORef' state (\s -> (Rung, s == Asleep)) >>= \asleep ->
        when asleep . void $ SocketBS.send button (BS.singleton 0)
      sleep time = do
        rung <- atomicModifyIORef' state (\s -> if s == Rung then (Awake, True) else (Asleep, False))
        fd <- socket
        (arrived, isRinging) <- withForeignPtr polled $ \fds -> do
          watch fds 0 fd
          watch fds 1 bellFd
          _ <- case maybe (-1) milliseconds time of
            wait | rung || wait == 0 -> c_poll_now fds 2 0
                 | otherwise         -> c_poll fds 2 wait
          (,) <$> happened fds 0 <*> happened fds 1
        atomicModifyIORef' state $ const (Awake, ())
        when isRinging . void $ SocketBS.recv bell 16
        return arrived
  return $ Sleeper sleep ring (Socket.close bell >> Socket.close button)
  where
    -- Round up to avoid waking early.
    milliseconds us = fromIntegral (min 1000000 ((us + 999) `div` 1000))
    -- Each entry of @struct pollfd@ has 8 bytes. @POLLIN@ is 1 on all systems.
    watch fds i (CInt fd) = do
      pokeByteOff fds (8 * i) fd
      pokeByteOff fds (8 * i + 4) (1 :: Int16)
      pokeByteOff fds (8 * i + 6) (0 :: Int16)
    happened :: Ptr Int32 -> Int -> IO Bool
    happened fds i = (/= (0 :: Int16)) <$> peekByteOff fds (8 * i + 6)

-- | State of a sleeper. Somebody can also ring before the thread sleeps.
data Alarm = Awake | Asleep | Rung
  deriving (Eq)

-- | Open a UDP socket on the first free port. The 'Bool' is as in
-- 'openDatagrams'.
boundSocket :: Bool -> [Word16] -> IO (Maybe (Socket.Socket, Bool))
boundSocket wantIpv6 ports = do
  (sock, ipv6) <- if wantIpv6
    then try (dualStackSocket Socket.Datagram) >>= \case
      Right sock              -> return (sock, True)
      Left (_ :: IOException) -> ipv4Socket
    else ipv4Socket
  let bindFirst [] = return False
      bindFirst (port : rest) = try (Socket.bind sock (anyAddress ipv6 port)) >>= \case
        Left (_ :: IOException) -> bindFirst rest
        Right ()                -> return True
  bindFirst ports >>= \case
    False -> Nothing <$ Socket.close sock
    True -> flip onException (Socket.close sock) $ do
      Socket.setSocketOption sock Socket.Broadcast 1
      -- Some systems refuse this size.
      _ <- try (Socket.setSocketOption sock Socket.RecvBuffer receiveBuffer) :: IO (Either IOException ())
      return $ Just (sock, ipv6)
  where
    ipv4Socket = (, False) <$> Socket.socket Socket.AF_INET Socket.Datagram Socket.defaultProtocol

anyAddress :: Bool -> Word16 -> Socket.SockAddr
anyAddress True port  = Socket.SockAddrInet6 (fromIntegral port) 0 (0, 0, 0, 0) 0
anyAddress False port = Socket.SockAddrInet (fromIntegral port) 0

dualStackSocket :: Socket.SocketType -> IO Socket.Socket
dualStackSocket ty = bracketOnError (Socket.socket Socket.AF_INET6 ty Socket.defaultProtocol) Socket.close $ \sock ->
  sock <$ Socket.setSocketOption sock Socket.IPv6Only 0

streamOf :: Socket.Socket -> Stream
streamOf sock = Stream (SocketBS.recv sock readSize) (SocketBS.sendAll sock) (Socket.close sock)

connect :: Maybe Proxy -> SocketAddress -> IO Stream
connect proxy to = do
  (sock, through) <- case proxy of
    Nothing -> (\sock -> (sock, return)) <$> connected (toSockAddr to)
    Just (Proxy GatewayProxy _ _) -> throwIO (userError "Only browsers reach relays through a gateway")
    Just (Proxy kind host port) -> do
      info : _ <- Socket.getAddrInfo
        (Just Socket.defaultHints { Socket.addrSocketType = Socket.Stream })
        (Just host) (Just (show port))
      (\sock -> (sock, \stream -> handshake kind stream to)) <$> connected (Socket.addrAddress info)
  flip onException (Socket.close sock) $ do
    -- Use a small OS send buffer to answer relay pings promptly on slow links.
    Socket.setSocketOption sock Socket.SendBuffer relaySendBuffer
    -- Sound shouldn't wait until the relay has confirmed the previous packet.
    Socket.setSocketOption sock Socket.NoDelay 1
    through (streamOf sock)

connected :: Socket.SockAddr -> IO Socket.Socket
connected to = bracketOnError (Socket.socket family Socket.Stream Socket.defaultProtocol) Socket.close $ \sock ->
  sock <$ Socket.connect sock to
  where
    family = case to of
      Socket.SockAddrInet6 {} -> Socket.AF_INET6
      _                       -> Socket.AF_INET

-- | Dual-stack if the UDP socket is.
listen :: Bool -> Word16 -> IO Listener
listen wantIpv6 port = do
  (listener, ipv6) <- if wantIpv6
    then try (dualStackSocket Socket.Stream) >>= \case
      Right sock              -> return (sock, True)
      Left (_ :: IOException) -> ipv4Socket
    else ipv4Socket
  flip onException (Socket.close listener) $ do
    Socket.setSocketOption listener Socket.ReuseAddr 1
    -- The connections that we accept take this over.
    Socket.setSocketOption listener Socket.NoDelay 1
    Socket.bind listener (anyAddress ipv6 port)
    Socket.listen listener Server.maxIncoming
  return $ Listener (streamOf . fst <$> Socket.accept listener) (Socket.close listener)
  where
    ipv4Socket = (, False) <$> Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol

resolve :: String -> Word16 -> IO [SocketAddress]
resolve host port = do
  let hints = Socket.defaultHints { Socket.addrSocketType = Socket.Datagram }
  result <- try $ Socket.getAddrInfo (Just hints) (Just host) (Just $ show port)
  return $ case result of
    Left (_ :: IOException) -> []
    Right infos             -> mapMaybe (fromSockAddr . Socket.addrAddress) infos

toSockAddr :: SocketAddress -> Socket.SockAddr
toSockAddr (SocketAddress (IPv4 addr) (PortNumber port)) =
    Socket.SockAddrInet (fromIntegral port) (Socket.tupleToHostAddress (hostAddressToTuple addr))
toSockAddr (SocketAddress (IPv6 addr) (PortNumber port)) =
    Socket.SockAddrInet6 (fromIntegral port) 0 addr 0

-- | IPv4 addresses become mapped IPv6 ones, for a dual-stack socket.
toSockAddr6 :: SocketAddress -> Socket.SockAddr
toSockAddr6 (SocketAddress (IPv4 addr) (PortNumber port)) =
    Socket.SockAddrInet6 (fromIntegral port) 0 (0, 0, 0xffff, v4) 0
  where
    (a, b, c, d) = hostAddressToTuple addr
    v4 = foldl (\acc o -> acc * 256 + fromIntegral o) 0 [a, b, c, d]
toSockAddr6 sa = toSockAddr sa

-- | Mapped IPv4 addresses come back as plain IPv4.
fromSockAddr :: Socket.SockAddr -> Maybe SocketAddress
fromSockAddr (Socket.SockAddrInet port addr) =
    Just $ SocketAddress (IPv4 (tupleToHostAddress (Socket.hostAddressToTuple addr))) (fromIntegral port)
fromSockAddr (Socket.SockAddrInet6 port _ (0, 0, 0xffff, v4) _) =
    Just $ SocketAddress (IPv4 $ tupleToHostAddress (byte 24, byte 16, byte 8, byte 0)) (fromIntegral port)
  where
    byte n = fromIntegral (v4 `div` (2 ^ (n :: Int)))
fromSockAddr (Socket.SockAddrInet6 port _ addr _) =
    Just $ SocketAddress (IPv6 addr) (fromIntegral port)
fromSockAddr _ = Nothing
