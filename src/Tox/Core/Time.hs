{-# LANGUAGE CPP                        #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE StrictData                 #-}
module Tox.Core.Time where

import           Data.Int                  (Int64)
import           Data.Word                 (Word64)
import qualified System.Clock              as Clock
import           Test.QuickCheck.Arbitrary (Arbitrary, arbitrary)

{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}

-- | Nanoseconds of a clock.
newtype Timestamp = Timestamp Int64
  deriving (Eq, Ord, Show, Read)

timestampToMicroseconds :: Timestamp -> Word64
timestampToMicroseconds (Timestamp t) = fromIntegral (t `div` 1000)

fromSeconds :: Integer -> Timestamp
fromSeconds s = Timestamp $ fromInteger s * 1000000000

fromMillis :: Integer -> Timestamp
fromMillis ms = Timestamp $ fromInteger ms * 1000000

-- | This can be the largest number if something is never due.
fromMicroseconds :: Word64 -> Timestamp
fromMicroseconds us = Timestamp $ fromIntegral (min (fromIntegral (maxBound :: Int64) `div` 1000) us) * 1000

-- | Nanoseconds between two times.
newtype TimeDiff = TimeDiff Int64
  deriving (Eq, Ord, Show, Read, Num)

seconds :: Integer -> TimeDiff
seconds s = TimeDiff $ fromInteger s * 1000000000

milliseconds :: Integer -> TimeDiff
milliseconds ms = TimeDiff $ fromInteger ms * 1000000

toMilliseconds :: TimeDiff -> Integer
toMilliseconds (TimeDiff t) = toInteger (t `div` 1000000)

toSeconds :: TimeDiff -> Double
toSeconds (TimeDiff t) = fromIntegral t / 1000000000

ofSeconds :: Double -> TimeDiff
ofSeconds = TimeDiff . round . (* 1000000000)

-- | Get the current time. Our peers don't wait for us while the computer
-- sleeps, so this clock must count that time. 'Clock.Monotonic' does this on
-- macOS and Windows, but not on Linux.
getTime :: IO Timestamp
#if defined(linux_HOST_OS)
getTime = timestampOf <$> Clock.getTime Clock.Boottime
#else
getTime = timestampOf <$> Clock.getTime Clock.Monotonic
#endif

timestampOf :: Clock.TimeSpec -> Timestamp
timestampOf (Clock.TimeSpec s ns) = Timestamp $ s * 1000000000 + ns

diffTime :: Timestamp -> Timestamp -> TimeDiff
diffTime (Timestamp t) (Timestamp t') = TimeDiff $ t - t'

addTime :: Timestamp -> TimeDiff -> Timestamp
addTime (Timestamp t) (TimeDiff t') = Timestamp $ t + t'

-- | Whether the interval has passed since the time, or there was none.
due :: Timestamp -> TimeDiff -> Maybe Timestamp -> Bool
due now interval = maybe True (\t -> addTime t interval <= now)

{-------------------------------------------------------------------------------
 -
 - :: Tests.
 -
 ------------------------------------------------------------------------------}

instance Arbitrary Timestamp
  where arbitrary = Timestamp <$> arbitrary

instance Arbitrary TimeDiff
  where arbitrary = TimeDiff <$> arbitrary
