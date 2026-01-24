{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE StrictData #-}
-- | Network transport interfaces for the shell: datagrams, TCP relay byte
-- streams and local relay connections. "Tox.Application.Sockets" constructs
-- these using OS sockets or browser WebSockets.
module Tox.Application.Transport
  ( Datagrams (..)
  , Arrival (..)
  , Stream (..)
  , closeQuietly
  , withReader
  , streamSendTime
  , Listener (..)
  , Sleeper (..)
  , simpleSleeper
  , readAhead
  , burstTime
  , maxAhead
  ) where

import           Control.Concurrent             (ThreadId, forkIO, killThread)
import           Control.Concurrent.MVar        (newEmptyMVar, takeMVar,
                                                 tryPutMVar)
import           Control.Exception              (IOException, bracket, finally,
                                                 try, uninterruptibleMask_)
import           Control.Monad                  (void, when)
import qualified Data.ByteString                as BS
import           Data.IORef                     (modifyIORef', newIORef,
                                                 readIORef, writeIORef)
import           Data.Maybe                     (isJust)
import           Data.Sequence                  (ViewL (..), viewl, (|>))
import qualified Data.Sequence                  as Seq
import           Data.Word                      (Word16)
import           Foreign.C.Types                (CInt)
import           System.Timeout                 (timeout)

import qualified Tox.Core.Time                  as Time
import           Tox.Core.Time                  (TimeDiff, Timestamp)
import           Tox.Network.Core.SocketAddress (SocketAddress)

data Datagrams = Datagrams
  { datagramsPort    :: Word16
  , datagramsSend    :: SocketAddress -> BS.ByteString -> IO ()
  , datagramsTake    :: IO (Maybe (SocketAddress, BS.ByteString))
    -- ^ Take one that has already arrived. This doesn't wait.
  , datagramsArrival :: Arrival
  , datagramsClose   :: IO ()
  }

-- | Something to wait for the next datagram.
data Arrival
  = Descriptor (IO CInt)
    -- ^ The file descriptor of the socket. It can change.
  | Blocking (IO ())

data Stream = Stream
  { streamReceive :: IO BS.ByteString -- ^ Empty once the other side closed it.
  , streamSend    :: BS.ByteString -> IO ()
  , streamClose   :: IO ()
  }

closeQuietly :: Stream -> IO ()
closeQuietly stream = void (try (streamClose stream) :: IO (Either IOException ()))

-- | Microseconds that the peer may take for our bytes. A peer that doesn't read can't keep
-- a writer for ever.
streamSendTime :: Int
streamSendTime = 30000000

-- | Run an action while another thread reads from the stream, and then close the
-- stream. The reader has to stop first. GHC can lose a lock if a thread begins to
-- wait for a socket that we close. After that, some of the later sockets hang. So we
-- wait for the reader even if somebody kills us meanwhile.
withReader :: (IO () -> IO ThreadId) -> Stream -> IO () -> IO a -> IO a
withReader fork stream reading act =
  bracket (fork reading) (uninterruptibleMask_ . killThread) (const act) `finally` closeQuietly stream

-- | Connections to our own TCP relay.
data Listener = Listener
  { listenerAccept :: IO Stream
  , listenerClose  :: IO ()
  }

-- | Lets one thread sleep until there's something to do.
data Sleeper = Sleeper
  { sleepFor     :: Maybe Int -> IO Bool
    -- ^ Sleep for this many microseconds, or for ever. Datagrams and 'wakeUp'
    -- end this. Returns 'False' if there are no datagrams.
  , wakeUp       :: IO ()
    -- ^ Any thread can call this. If nobody sleeps, it ends the next sleep.
  , sleeperClose :: IO ()
  }

-- | A sleeper for systems where one thread can't wait for everything at once.
-- It gets an action that waits for a datagram.
simpleSleeper :: Maybe (IO ()) -> IO Sleeper
simpleSleeper arrival = do
  bell <- newEmptyMVar
  let ring = void (tryPutMVar bell ())
      sleep time = isJust arrival <$ maybe (fmap Just) timeout time (takeMVar bell)
      watched act = maybe act (\wait -> bracket (forkIO (wait >> ring)) killThread (const act)) arrival
  return $ Sleeper (watched . sleep) ring (return ())

-- | toxcore sends all its packets for this time at once.
burstTime :: TimeDiff
burstTime = Time.milliseconds 50

-- | Maximum number of packets that we read ahead.
maxAhead :: Int
maxAhead = 2048

-- | Get a function that takes the next packet and first reads all others that have
-- arrived. The system often doesn't have enough space for a burst. If our oldest
-- packet has waited for longer than a burst, we're too slow for the senders. We
-- leave the others to the system then, so that it drops some.
readAhead :: IO Timestamp -> IO (Maybe a) -> IO (IO (Maybe a))
readAhead getTime next = do
  waiting <- newIORef Seq.empty
  return $ do
    now <- getTime
    let isEarly packets = case viewl packets of
          (since, _) :< _ -> now < Time.addTime since burstTime
          EmptyL          -> True
        fill = readIORef waiting >>= \packets ->
          when (isEarly packets && Seq.length packets < maxAhead) $
            next >>= mapM_ (\packet -> modifyIORef' waiting (|> (now, packet)) >> fill)
    fill
    viewl <$> readIORef waiting >>= \case
      EmptyL              -> return Nothing
      (_, packet) :< rest -> Just packet <$ writeIORef waiting rest
