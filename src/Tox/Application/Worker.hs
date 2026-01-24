{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE StrictData #-}
-- | Run jobs one after the other. Each thread runs its own jobs, because it takes
-- longer to wake another one. New jobs wait in a queue while somebody else is
-- working. An extra thread runs those. It sleeps until a datagram arrives or
-- something is due.
module Tox.Application.Worker
  ( Worker
  , Duties (..)
  , newWorker
  , start
  , submit
  , submitWaiting
  , ended
  , stop
  , maxWaitingJobs
  ) where

import           Control.Concurrent        (ThreadId, forkIO, killThread, yield)
import           Control.Concurrent.MVar   (MVar, newEmptyMVar, putMVar,
                                            takeMVar, tryTakeMVar)
import           Control.Concurrent.STM    (STM, TBQueue, TMVar, TVar,
                                            atomically, check, flushTBQueue,
                                            isEmptyTBQueue, modifyTVar',
                                            newEmptyTMVarIO, newTBQueueIO,
                                            newTVarIO, orElse, readTMVar,
                                            readTVar, tryPutTMVar,
                                            tryReadTBQueue, tryReadTMVar,
                                            writeTBQueue)
import           Control.Exception         (SomeException, catch, finally,
                                            uninterruptibleMask_)
import           Control.Monad             (guard, void, when)
import           Data.IORef                (IORef, newIORef, readIORef,
                                            writeIORef)
import           Data.Maybe                (isJust)
import           Data.Word                 (Word64)

import           Tox.Application.Transport (Sleeper (..))
import qualified Tox.Core.Time             as Time
import           Tox.Core.Time             (Timestamp)

-- | Callbacks of a worker. We never run two of them at the same time.
data Duties job = Duties
  { dutyRun    :: [job] -> IO ()
    -- ^ Run some jobs in order. Nobody can kill the thread meanwhile. New threads
    -- must unmask exceptions.
  , dutyTake   :: IO (Maybe job)
    -- ^ Get the next datagram without waiting.
  , dutyTick   :: IO ()
    -- ^ Do what is due.
  , dutyDue    :: IO (Maybe Timestamp)
    -- ^ Get the time when 'dutyTick' has something to do.
  , dutyEnd    :: IO ()
    -- ^ This runs before somebody else can work.
  , dutyFailed :: SomeException -> IO ()
    -- ^ One of the others failed. The worker stops then.
  }

data Worker job = Worker
  { workerJobs    :: TBQueue job
  , workerTurn    :: MVar (Duties job)
    -- ^ This is empty before the start and while somebody works.
  , workerRest    :: IORef Rest
    -- ^ Don't use this without the turn.
  , workerSleeper :: Sleeper
  , workerEnded   :: TMVar ()
  , workerTickets :: TVar Word64
    -- ^ Number of jobs that somebody brought.
  , workerDone    :: TVar Word64
    -- ^ Of them, how many have run. They run in the order in which they came.
  }

-- | State of the extra thread. It can also sleep without an end.
data Rest
  = Awake
  | AsleepUntil (Maybe Timestamp)

-- | While this many jobs are waiting, everybody with another one waits as well.
maxWaitingJobs :: Int
maxWaitingJobs = 4096

-- | Number of jobs that we run before others get a turn.
maxTurn :: Int
maxTurn = 64

-- | Number of jobs that we run at once if they are already waiting.
maxBatch :: Int
maxBatch = 16

-- | Create a worker. Jobs wait until 'start'.
newWorker :: Sleeper -> IO (Worker job)
newWorker sleeper = Worker
  <$> newTBQueueIO (fromIntegral maxWaitingJobs)
  <*> newEmptyMVar
  <*> newIORef Awake
  <*> pure sleeper
  <*> newEmptyTMVarIO
  <*> newTVarIO 0
  <*> newTVarIO 0

start :: Worker job -> Duties job -> IO ThreadId
start worker duties = putMVar (workerTurn worker) duties >> forkIO (watch worker False)

-- | Run a job, or leave it to the extra thread if somebody else is working.
-- Returns 'False' if the worker has stopped.
submit :: Worker job -> job -> IO Bool
submit worker = fmap isJust . bring worker

-- | Run a job and wait until it is done, wherever it runs. Somebody can kill the thread
-- meanwhile. Returns 'False' if the worker has stopped.
submitWaiting :: Worker job -> job -> IO Bool
submitWaiting worker job = bring worker job >>= maybe (return False) (\ticket -> atomically $
  (True <$ (readTVar (workerDone worker) >>= check . (>= ticket))) `orElse` (False <$ ended worker))

-- | Run a job like 'submit' and return its number. Once the worker has stopped, there is
-- none.
bring :: Worker job -> job -> IO (Maybe Word64)
bring worker job = uninterruptibleMask_ $ tryTakeMVar (workerTurn worker) >>= \case
  Nothing     -> leave
  Just duties -> do
    -- Older jobs come first.
    first <- atomically $ isEmptyTBQueue (workerJobs worker) >>= \isFirst ->
      if isFirst then Just <$> ticket else return Nothing
    case first of
      Nothing -> putMVar (workerTurn worker) duties >> leave
      Just number -> do
        (ran, isEarlier) <- working worker duties (False, False) $
          dutyRun duties [job] >> finished worker 1 >> dutyEnd duties >> (,) True <$> wakesEarlier worker duties
        when isEarlier $ wakeUp (workerSleeper worker)
        return (number <$ guard ran)
  where
    ticket = modifyTVar' (workerTickets worker) (+ 1) >> readTVar (workerTickets worker)
    leave = do
      queued <- atomically $ (Nothing <$ ended worker)
        `orElse` (writeTBQueue (workerJobs worker) job >> Just <$> ticket)
      queued <$ when (isJust queued) (wakeUp (workerSleeper worker))

-- | Count jobs that somebody brought and that have run.
finished :: Worker job -> Int -> IO ()
finished worker n = atomically $ modifyTVar' (workerDone worker) (+ fromIntegral n)

-- | Block until the worker stops.
ended :: Worker job -> STM ()
ended = readTMVar . workerEnded

-- | Stop after the current job. Returns the jobs that nobody will run.
stop :: Worker job -> ThreadId -> IO [job]
stop worker thread = do
  void . atomically $ tryPutTMVar (workerEnded worker) ()
  uninterruptibleMask_ $ takeMVar (workerTurn worker) >>= putMVar (workerTurn worker)
  -- The system call doesn't end for 'killThread'.
  wakeUp (workerSleeper worker)
  killThread thread
  atomically $ flushTBQueue (workerJobs worker)

-- | Main function of the extra thread.
watch :: Worker job -> Bool -> IO ()
watch worker arrived = do
  next <- uninterruptibleMask_ $ takeMVar (workerTurn worker) >>= \duties ->
    working worker duties Over $ do
      writeIORef (workerRest worker) Awake
      left <- runAll duties (atomically $ tryReadTBQueue (workerJobs worker)) (finished worker) maxTurn
      -- We ask for datagrams until there are none, or we have enough.
      more <- if arrived then runAll duties (dutyTake duties) (const (return ())) maxTurn else return maxTurn
      now <- Time.getTime
      due <- dutyDue duties
      let isDue = maybe False (<= now) due
          isIdle = left == maxTurn && more == maxTurn && not isDue
      when isDue $ dutyTick duties
      if isIdle
        then Sleep (untilThen now <$> due) <$ writeIORef (workerRest worker) (AsleepUntil due)
        else Again (if arrived then Just (more == 0) else Nothing) <$ dutyEnd duties
  case next of
    Over         -> return ()
    Sleep time   -> sleepFor (workerSleeper worker) time >>= watch worker
    Again isFull -> do
      -- Let others use our results first. If we sleep now, the system has to wake
      -- another thread for them.
      yield
      maybe (sleepFor (workerSleeper worker) (Just 0)) return isFull >>= watch worker
  where
    untilThen now due = fromIntegral (Time.timestampToMicroseconds due - Time.timestampToMicroseconds now) + 1

-- | Next step of the extra thread.
data Next
  = Over
  | Sleep (Maybe Int)
  | Again (Maybe Bool)
    -- ^ Look for more work. If we took datagrams, this is 'True' if there may be
    -- more. We can't ask the system then, because 'dutyTake' may have some already.

-- | Run up to this many jobs. Returns how many more we could have done. We count the jobs
-- that have run in each batch.
runAll :: Duties job -> IO (Maybe job) -> (Int -> IO ()) -> Int -> IO Int
runAll duties next count = go
  where
    go 0 = return 0
    go n = collect (min maxBatch n) >>= \case
      []   -> return n
      jobs -> dutyRun duties jobs >> count (length jobs) >> go (n - length jobs)
    collect 0 = return []
    collect n = next >>= maybe (return []) (\job -> (job :) <$> collect (n - 1))

-- | Check if the extra thread sleeps for too long. We don't wake it twice.
wakesEarlier :: Worker job -> Duties job -> IO Bool
wakesEarlier worker duties = readIORef (workerRest worker) >>= \case
  Awake            -> return False
  AsleepUntil time -> do
    due <- dutyDue duties
    let isEarlier = maybe False (\t -> maybe True (t <) time) due
    isEarlier <$ when isEarlier (writeIORef (workerRest worker) Awake)

-- | Do something and then let others work. Once the worker has stopped, this only
-- returns the given value.
working :: Worker job -> Duties job -> a -> IO a -> IO a
working worker duties nothing act = do
  over <- isJust <$> atomically (tryReadTMVar (workerEnded worker))
  (if over then return nothing else act `catch` failed) `finally` putMVar (workerTurn worker) duties
  where
    failed e = do
      void . atomically $ tryPutTMVar (workerEnded worker) ()
      nothing <$ dutyFailed duties e
