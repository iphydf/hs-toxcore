{-# LANGUAGE LambdaCase          #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.Core.TimeSpec (spec) where

import           Control.Exception (IOException, try)
import           Prelude
import           Test.Hspec
import           Test.QuickCheck

import qualified Tox.Core.Time     as Time

spec :: Spec
spec = do
  describe "TimeDiff" $ do
    it "can be added and subtracted" $ property $
      \(s1 :: Integer) (s2 :: Integer) ->
        let t1 = Time.seconds s1
            t2 = Time.seconds s2
            t_sum = t1 + t2
            t_diff = t_sum - t2
        in t_diff == t1

    it "honors fromInteger as nanoseconds" $
      let d = 5 :: Time.TimeDiff
      in d `shouldBe` Time.milliseconds 0 Prelude.+ 5

  describe "Timestamp" $ do
    it "can add a TimeDiff" $ property $
      \(s1 :: Integer) (s2 :: Integer) ->
        let ts = Time.Timestamp (fromInteger s1)
            td = Time.seconds s2
            ts_plus = ts `Time.addTime` td
            td_recovered = ts_plus `Time.diffTime` ts
        in td_recovered == td

    it "stays in the future if it never comes" $
      Time.fromMicroseconds maxBound `shouldSatisfy` (> Time.fromSeconds 1000000000)

  describe "getTime" $
    it "counts the time that the computer slept" $
      -- Only Linux has this file. The first number is the time since the start.
      try (readFile "/proc/uptime") >>= \case
        Left (_ :: IOException) -> pure ()
        Right text -> do
          now <- Time.getTime
          now `shouldSatisfy` (>= Time.fromSeconds (read (takeWhile (/= '.') text)))
