{-# LANGUAGE StrictData #-}
-- | Track when scheduled jobs are next due. A job has a due window: earliest
-- allowed run time and latest deadline. Waking for a deadline also runs other
-- eligible jobs so flexible tasks share wake-ups.
module Tox.Core.Schedule
  ( Schedule
  , empty
  , at
  , within
  , soonest
  , cancel
  , dueBy
  , next
  , takeDue
  , size
  ) where

import           Data.Map      (Map)
import qualified Data.Map      as Map
import           Data.Set      (Set)
import qualified Data.Set      as Set

import           Tox.Core.Time (Timestamp)

data Schedule k = Schedule
  { windows :: Map k (Timestamp, Timestamp)
  , byFrom  :: Set (Timestamp, k)
  , byLast  :: Set (Timestamp, k)
  } deriving (Eq, Read, Show)

empty :: Schedule k
empty = Schedule Map.empty Set.empty Set.empty

-- | Schedule a job for an exact timestamp and replace any prior window.
at :: Ord k => Timestamp -> k -> Schedule k -> Schedule k
at time = within time time

-- | Schedule a job within a @[from, by]@ window and replace any prior window.
within :: Ord k => Timestamp -> Timestamp -> k -> Schedule k -> Schedule k
within from by key s = Schedule
  { windows = Map.insert key (from, by') (windows s')
  , byFrom  = Set.insert (from, key) (byFrom s')
  , byLast  = Set.insert (by', key) (byLast s')
  }
  where
    s' = cancel key s
    by' = max from by

-- | Schedule a job for this time unless an earlier deadline exists.
soonest :: Ord k => Timestamp -> k -> Schedule k -> Schedule k
soonest time key s = case Map.lookup key (windows s) of
  Just (_, by) | by <= time -> s
  _                         -> at time key s

cancel :: Ord k => k -> Schedule k -> Schedule k
cancel key s = case Map.lookup key (windows s) of
  Nothing         -> s
  Just (from, by) -> Schedule
    { windows = Map.delete key (windows s)
    , byFrom  = Set.delete (from, key) (byFrom s)
    , byLast  = Set.delete (by, key) (byLast s)
    }

-- | When the job must run by, if it's due at all.
dueBy :: Ord k => k -> Schedule k -> Maybe Timestamp
dueBy key = fmap snd . Map.lookup key . windows

-- | When the next job must run by.
next :: Schedule k -> Maybe Timestamp
next = fmap fst . Set.lookupMin . byLast

-- | Pop all jobs eligible at this timestamp in earliest-start order.
takeDue :: Ord k => Timestamp -> Schedule k -> ([k], Schedule k)
takeDue now s = (keys, foldr cancel s keys)
  where
    keys = map snd . Set.toAscList . fst $ Set.spanAntitone ((<= now) . fst) (byFrom s)

size :: Schedule k -> Int
size = Map.size . windows
