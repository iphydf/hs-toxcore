{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Application.WorkerSpec (spec) where

import           Control.Concurrent             (forkIO, getNumCapabilities,
                                                 killThread, myThreadId,
                                                 setNumCapabilities,
                                                 threadDelay)
import           Control.Concurrent.Async       (concurrently_,
                                                 forConcurrently_, withAsync)
import           Control.Concurrent.MVar        (MVar, newEmptyMVar, putMVar,
                                                 readMVar, takeMVar, tryPutMVar,
                                                 tryTakeMVar)
import           Control.Exception              (bracket, bracket_, throwIO)
import           Control.Monad                  (forM_, void, when)
import qualified Data.ByteString.Char8          as BS8
import           Data.IORef                     (IORef, atomicModifyIORef',
                                                 newIORef, readIORef,
                                                 writeIORef)
import           System.Timeout                 (timeout)
import           Test.Hspec

import qualified Tox.Application.Sockets        as Sockets
import           Tox.Application.Transport      (Datagrams (..), Sleeper (..),
                                                 simpleSleeper)
import           Tox.Application.Worker
import qualified Tox.Core.Time                  as Time
import           Tox.Core.Time                  (Timestamp)
import           Tox.Network.Core.HostAddress   (HostAddress (..),
                                                 tupleToHostAddress)
import           Tox.Network.Core.SocketAddress (SocketAddress (..))

-- | A worker that runs actions. We can set the time when something is due.
data Bench = Bench
  { benchWorker :: Worker (IO ())
  , benchDue    :: IORef (Maybe Timestamp)
  , benchTicks  :: MVar Timestamp
    -- ^ The time of the last tick.
  , benchFailed :: IORef [String]
  , benchSizes  :: IORef [Int]
    -- ^ Size of each batch. The newest one comes first.
  }

-- | Run a test with each kind of sleeper.
with :: String -> (Bench -> IO ()) -> Spec
with name act = forM_ [("poll", Sockets.newSleeper Nothing), ("a simple sleeper", simpleSleeper Nothing)] $ \(kind, new) ->
  it (name ++ ", with " ++ kind) $ bracket new sleeperClose $ \sleeper -> using sleeper (return Nothing) act

using :: Sleeper -> IO (Maybe (IO ())) -> (Bench -> IO ()) -> IO ()
using sleeper takes act = do
  bench <- Bench <$> newWorker sleeper <*> newIORef Nothing <*> newEmptyMVar <*> newIORef [] <*> newIORef []
  let begin = start (benchWorker bench) Duties
        { dutyRun    = \jobs -> readIORef (benchSizes bench) >>= writeIORef (benchSizes bench) . (length jobs :) >> sequence_ jobs
        , dutyTake   = takes
        , dutyTick   = writeIORef (benchDue bench) Nothing >> Time.getTime >>= void . tryPutMVar (benchTicks bench)
        , dutyDue    = readIORef (benchDue bench)
        , dutyEnd    = return ()
        , dutyFailed = \e -> atomicModifyIORef' (benchFailed bench) (\es -> (show e : es, ()))
        }
  -- Wait until the other thread sleeps. It also looks for jobs at the start.
  bracket begin (void . stop (benchWorker bench)) (const (threadDelay 50000 >> act bench))

-- | Submit a job and wait for the result.
ran :: Bench -> IO a -> IO (Maybe a)
ran bench act = do
  result <- newEmptyMVar
  ok <- submit (benchWorker bench) (act >>= putMVar result)
  if ok then timeout 5000000 (takeMVar result) else return Nothing

dueIn :: Bench -> Integer -> IO ()
dueIn bench ms = (`Time.addTime` Time.milliseconds ms) <$> Time.getTime >>= writeIORef (benchDue bench) . Just

spec :: Spec
spec = do
  with "runs a job at once, on the thread that brings it" $ \bench -> do
    here <- myThreadId
    done <- newIORef Nothing
    submit (benchWorker bench) (myThreadId >>= writeIORef done . Just) `shouldReturn` True
    readIORef done `shouldReturn` Just here

  with "never runs two jobs at the same time, and keeps the order of each thread" $ \bench -> onCores 4 $ do
    busy <- newIORef False
    overlaps <- newIORef (0 :: Int)
    seen <- newIORef []
    forConcurrently_ [1 .. 8 :: Int] $ \thread -> forM_ [1 .. 500 :: Int] $ \n ->
      submit (benchWorker bench) $ do
        was <- readIORef busy
        when was $ atomicModifyIORef' overlaps (\k -> (k + 1, ()))
        writeIORef busy True
        readIORef seen >>= writeIORef seen . ((thread, n) :)
        writeIORef busy False
    -- The last jobs may run on another thread.
    order <- ran bench (reverse <$> readIORef seen)
    overlapped <- readIORef overlaps
    (overlapped, fmap (\all' -> [ [ n | (t, n) <- all', t == thread ] | thread <- [1 .. 8] ]) order)
      `shouldBe` (0, Just (replicate 8 [1 .. 500]))

  with "doesn't wait while somebody else is working, and keeps the order" $ \bench -> do
    working <- newEmptyMVar
    release <- newEmptyMVar
    order <- newIORef []
    let note n = readIORef order >>= writeIORef order . ((n :: Int) :)
    void . forkIO . void $ submit (benchWorker bench) (putMVar working () >> takeMVar release >> note 1)
    takeMVar working
    -- This would wait for ever if it had to run the job.
    timeout 1000000 (submit (benchWorker bench) (note 2)) `shouldReturn` Just True
    putMVar release ()
    ran bench (note 3 >> readIORef order) `shouldReturn` Just [3, 2, 1]

  with "runs waiting jobs together, but not too many at once" $ \bench -> do
    working <- newEmptyMVar
    release <- newEmptyMVar
    order <- newIORef []
    void . forkIO . void $ submit (benchWorker bench) (putMVar working () >> takeMVar release)
    takeMVar working
    forM_ [1 .. 100 :: Int] $ \n -> submit (benchWorker bench) (readIORef order >>= writeIORef order . (n :))
    putMVar release ()
    ran bench (reverse <$> readIORef order) `shouldReturn` Just [1 .. 100]
    sizes <- readIORef (benchSizes bench)
    (maximum sizes, sum sizes) `shouldBe` (16, 102)

  with "wakes up when something is due, and not before" $ \bench -> do
    begins <- Time.getTime
    void $ submit (benchWorker bench) (dueIn bench 100)
    ticked <- timeout 5000000 (takeMVar (benchTicks bench))
    let waited = (`Time.diffTime` begins) <$> ticked
    waited `shouldSatisfy` maybe False (\t -> t >= Time.milliseconds 100 && t < Time.seconds 2)

  with "notices when a job brings the deadline forward" $ \bench -> do
    void $ submit (benchWorker bench) (dueIn bench 60000)
    threadDelay 20000
    void $ submit (benchWorker bench) (dueIn bench 50)
    timeout 5000000 (void $ takeMVar (benchTicks bench)) `shouldReturn` Just ()

  with "never misses a job or a deadline that comes as the thread falls asleep" $ \bench -> onCores 4 $ do
    missed <- newIORef (0 :: Int)
    forM_ [1 .. 1000 :: Int] $ \n -> do
      when (n `mod` 3 == 0) $ threadDelay (n `mod` 50)
      void $ submit (benchWorker bench) (dueIn bench 0)
      timeout 2000000 (takeMVar (benchTicks bench)) >>= maybe (atomicModifyIORef' missed (\k -> (k + 1, ()))) (const (return ()))
    readIORef missed `shouldReturn` 0

  with "stops when a job fails" $ \bench -> do
    submit (benchWorker bench) (throwIO (userError "broken")) `shouldReturn` False
    failures <- readIORef (benchFailed bench)
    again <- submit (benchWorker bench) (return ())
    (length failures, again) `shouldBe` (1, False)

  with "finishes a job when somebody kills the thread" $ \bench -> do
    working <- newEmptyMVar
    finished <- newIORef False
    victim <- forkIO . void $ submit (benchWorker bench) (putMVar working () >> threadDelay 100000 >> writeIORef finished True)
    takeMVar working
    killThread victim
    readIORef finished `shouldReturn` True
    ran bench (return 'a') `shouldReturn` Just 'a'

  with "returns the jobs that nobody ran" $ \bench -> do
    working <- newEmptyMVar
    release <- newEmptyMVar
    late <- newIORef False
    void . forkIO . void $ submit (benchWorker bench) (putMVar working () >> readMVar release)
    takeMVar working
    void $ submit (benchWorker bench) (writeIORef late True)
    thread <- forkIO (return ())
    -- This has to wait for the current job.
    concurrently_ (threadDelay 50000 >> putMVar release ()) $ do
      rest <- stop (benchWorker bench) thread
      length rest `shouldSatisfy` (<= 1)
    unlessStopped bench

  with "waits until its job has run, also if the other thread runs it" $ \bench -> do
    working <- newEmptyMVar
    release <- newEmptyMVar
    done <- newIORef False
    void . forkIO . void $ submit (benchWorker bench) (putMVar working () >> takeMVar release)
    takeMVar working
    waited <- newEmptyMVar
    void . forkIO $ submitWaiting (benchWorker bench) (writeIORef done True) >>= putMVar waited
    threadDelay 50000
    early <- tryTakeMVar waited
    putMVar release ()
    later <- timeout 5000000 (takeMVar waited)
    ranIt <- readIORef done
    (early, later, ranIt) `shouldBe` (Nothing, Just True, True)

  with "stops waiting when the worker stops" $ \bench -> do
    working <- newEmptyMVar
    release <- newEmptyMVar
    void . forkIO . void $ submit (benchWorker bench) (putMVar working () >> readMVar release)
    takeMVar working
    waited <- newEmptyMVar
    void . forkIO $ submitWaiting (benchWorker bench) (return ()) >>= putMVar waited
    thread <- forkIO (return ())
    concurrently_ (threadDelay 50000 >> putMVar release ()) (void $ stop (benchWorker bench) thread)
    timeout 5000000 (takeMVar waited) `shouldReturn` Just False

  it "takes all datagrams, in order" $ receiving 2000 $ \_ send ->
    withAsync (forM_ [1 .. 2000] $ \n -> send n >> when (n `mod` 50 == 0) (threadDelay 1000)) . const

  it "takes a burst that is longer than a turn, even if nothing else arrives" $ receiving 200 $ \bench send enough -> do
    -- Nobody can take one until this job ends.
    void . submit (benchWorker bench) $ mapM_ send [1 .. 200]
    enough
  where
    unlessStopped bench = submit (benchWorker bench) (return ()) `shouldReturn` False
    -- Run a test that sends numbers. In the end, we must have received all of them in order.
    receiving :: Int -> (Bench -> (Int -> IO ()) -> IO () -> IO ()) -> IO ()
    receiving count act = datagrams $ \ours -> datagrams $ \theirs -> bracket (Sockets.newSleeper (Just ours)) sleeperClose $ \sleeper -> do
      got <- newIORef []
      enough <- newEmptyMVar
      let to = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) (fromIntegral (datagramsPort ours))
          receive = fmap (\(_, bytes) -> do
            seen <- (read (BS8.unpack bytes) :) <$> readIORef got
            writeIORef got seen
            when (length seen == count) $ putMVar enough ()) <$> datagramsTake ours
      using sleeper receive $ \bench -> do
        act bench (datagramsSend theirs to . BS8.pack . show) (timeout 5000000 (takeMVar enough) `shouldReturn` Just ())
        (reverse <$> readIORef got) `shouldReturn` [1 .. count]
    datagrams use = bracket (Sockets.openDatagrams False [0]) (mapM_ (datagramsClose . fst)) $ \case
      Just (d, _) -> use d
      Nothing     -> expectationFailure "no free port"

-- | Some mistakes only show on more than one core.
onCores :: Int -> IO a -> IO a
onCores n act = getNumCapabilities >>= \cores -> bracket_ (setNumCapabilities n) (setNumCapabilities cores) act
