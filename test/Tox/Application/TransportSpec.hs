module Tox.Application.TransportSpec (spec) where

import           Control.Concurrent        (forkIO, myThreadId, newEmptyMVar,
                                            putMVar, readMVar, takeMVar, yield)
import           Control.Monad             (unless, void)
import qualified Data.ByteString           as BS
import           Data.IORef                (IORef, modifyIORef', newIORef,
                                            readIORef, writeIORef)
import           Data.Maybe                (catMaybes)
import           GHC.Conc                  (BlockReason (..), ThreadStatus (..),
                                            threadStatus)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.Transport (Stream (..), maxAhead, readAhead,
                                            withReader)
import           Tox.Core.Time             (Timestamp, fromMillis)

data Step
  = Arrive Int -- ^ Number of packets.
  | Take
  | Wait Integer -- ^ In milliseconds.
  deriving (Show)

instance Arbitrary Step where
  arbitrary = frequency
    [ (2, Arrive <$> choose (1, 20))
    , (4, pure Take)
    , (1, Wait <$> choose (1, 60)) ]

-- | A socket that never drops anything.
data Socket = Socket
  { socketPackets :: IORef [Int]
  , socketClock   :: IORef Timestamp
  , socketTake    :: IO (Maybe Int)
  }

newSocket :: IO Socket
newSocket = do
  packets <- newIORef []
  clock <- newIORef (fromMillis 0)
  let next = readIORef packets >>= \ps -> case ps of
        []       -> return Nothing
        p : rest -> Just p <$ writeIORef packets rest
  Socket packets clock <$> readAhead (readIORef clock) next

arrive :: Socket -> [Int] -> IO ()
arrive socket packets = modifyIORef' (socketPackets socket) (++ packets)

-- | Set the time in milliseconds.
at :: Socket -> Integer -> IO ()
at socket = writeIORef (socketClock socket) . fromMillis

takeAll :: Socket -> IO [Int]
takeAll socket = socketTake socket >>= maybe (return []) (\p -> (p :) <$> takeAll socket)

spec :: Spec
spec = do
  describe "withReader" withReaderSpec
  describe "readAhead" readAheadSpec

withReaderSpec :: Spec
withReaderSpec = it "stops the reader before it closes the stream" $ do
  reader <- newEmptyMVar
  silence <- newEmptyMVar
  atClose <- newEmptyMVar
  let waiting = ThreadBlocked BlockedOnMVar
      status = readMVar reader >>= threadStatus
      untilItWaits = status >>= \s -> unless (s == waiting) (yield >> untilItWaits)
      stream = Stream
        { streamReceive = myThreadId >>= putMVar reader >> takeMVar silence
        , streamSend = const (return ())
        , streamClose = status >>= putMVar atClose }
  withReader forkIO stream (void (streamReceive stream)) untilItWaits
  takeMVar atClose `shouldNotReturn` waiting
  putMVar silence BS.empty

readAheadSpec :: Spec
readAheadSpec = do
  it "keeps the order and all packets" . property $ \steps -> ioProperty $ do
    socket <- newSocket
    let run _ _ [] = (: []) . Right <$> takeAll socket
        run now n (step : rest) = case step of
          Arrive k -> arrive socket [n + 1 .. n + k] >> run now (n + k) rest
          Take     -> (:) . Left <$> socketTake socket <*> run now n rest
          Wait ms  -> at socket (now + ms) >> run (now + ms) n rest
        arrived = sum [ k | Arrive k <- steps ]
    taken <- run 0 0 steps
    return $ catMaybes [ p | Left p <- taken ] ++ concat [ ps | Right ps <- taken ] === [1 .. arrived]

  it "reads all packets before it returns the first one" $ do
    socket <- newSocket
    arrive socket [1 .. 100]
    socketTake socket `shouldReturn` Just 1
    readIORef (socketPackets socket) `shouldReturn` []

  it "leaves packets to the system if we need longer than a burst" $ do
    socket <- newSocket
    arrive socket [1, 2, 3]
    socketTake socket `shouldReturn` Just 1
    at socket 49 >> arrive socket [4]
    socketTake socket `shouldReturn` Just 2
    readIORef (socketPackets socket) `shouldReturn` []
    at socket 50 >> arrive socket [5]
    socketTake socket `shouldReturn` Just 3
    readIORef (socketPackets socket) `shouldReturn` [5]
    socketTake socket `shouldReturn` Just 4
    readIORef (socketPackets socket) `shouldReturn` []

  it "limits the number of packets" $ do
    socket <- newSocket
    arrive socket [1 .. maxAhead + 10]
    socketTake socket `shouldReturn` Just 1
    length <$> readIORef (socketPackets socket) `shouldReturn` 10
