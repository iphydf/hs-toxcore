module Tox.Transport.StreamSpec (spec) where

import           Control.Exception    (evaluate)
import           Control.Monad        (forM_)
import           Data.List            (foldl')
import           Data.Maybe           (isJust)
import           Test.Hspec

import qualified Tox.Core.Time        as Time
import           Tox.Core.Time        (Timestamp)
import           Tox.Evaluated        (fullyEvaluated)
import           Tox.Transport.Stream

at :: Double -> Timestamp
at = Time.addTime (Time.fromSeconds 1000) . Time.ofSeconds

-- | Way with this many packets and nothing missing.
onTheWay :: Int -> Way
onTheWay n = Way n 0 False

-- | The same, but one more is about to leave.
leaving :: Int -> Way
leaving n = (onTheWay n) { wyWaiting = 1 }

-- | Simulate a line with 400 packets per second and a round trip of 0.1 seconds. The
-- friend reports every 0.05 seconds. This many of the 20 packets get lost each time.
line :: Int -> Int -> Congestion -> Congestion
line lost reports start = foldl' (\cc _ -> report cc) start [1 .. reports]
  where
    report cc = refill now Normal (onTheWay 40) $ hear now (News (20 - lost) (Just left) (Just left) lost) cc
      where
        now = Time.addTime (ccHeard cc) (Time.ofSeconds 0.05)
        before = Time.addTime now (Time.ofSeconds (-0.1))
        left = Departure before (ccArrived cc - (20 - lost)) before (Time.addTime before (Time.ofSeconds (-0.1))) False

-- | Continue with a report every 0.05 seconds. For each of them, this says how many
-- packets arrive and how many seconds they needed. This many of 100 get lost.
reports :: Int -> Bool -> [(Int, Double)] -> Congestion -> Congestion
reports lost idle = flip (foldl' report)
  where
    report cc (arrives, trip) = refill now Normal (onTheWay 40) $ hear now (News arrives (Just left) (Just left) (arrives * lost `div` 100)) cc
      where
        now = Time.addTime (ccHeard cc) (Time.ofSeconds 0.05)
        before = Time.addTime now (Time.ofSeconds (-trip))
        left = Departure before (ccArrived cc + arrives - round (20 * fromIntegral arrives * trip)) before (Time.addTime before (Time.ofSeconds (-trip))) idle

-- | After two seconds. We never use the credit.
known :: Congestion
known = line 0 40 (initState (at 0))

steady :: Congestion
steady = known { ccMode = Steady 3 }

-- | All states from 'steady' until this time. A report arrives every 0.05 seconds. At
-- first, the queue takes this many seconds, and the function says by how much it grows
-- in a second if we send at this part of the best speed.
queueing :: Load -> (Double -> Double) -> Double -> Double -> [(Timestamp, Congestion)]
queueing load grows = go steady
  where
    go cc queue end
      | now > at end = []
      | otherwise = (now, next) : go next (max 0 $ queue + 0.05 * grows (pace next / speed next)) end
      where
        now = Time.addTime (ccHeard cc) (Time.ofSeconds 0.05)
        next = refill now load (onTheWay 40) $ hear now (News 20 (Just left) (Just left) 0) cc
        left = Departure before (ccArrived cc + 20 - round (400 * trip)) before (Time.addTime before (Time.ofSeconds (-trip))) False
        before = Time.addTime now (Time.ofSeconds (-trip))
        trip = 0.1 + queue

foreigner, ours, slowLine :: Double -> Double
-- | They fill the gap.
foreigner _ = 0
ours part = part - 1
-- | The line gets slower while we check.
slowLine part = if part > 0.5 then 0 else 0.6

-- | Time in seconds between the first and the last state.
lasting :: [(Timestamp, a)] -> Double
lasting states = case map fst states of
  []     -> 0
  t : ts -> Time.toSeconds $ Time.diffTime (last (t : ts)) t

slow, ignoring :: (a, Congestion) -> Bool
slow = isJust . quSlow . ccQueue . snd
ignoring = quForeign . ccQueue . snd

infix 1 `shouldBeAbout`
shouldBeAbout :: Double -> Double -> Expectation
shouldBeAbout x y = x `shouldSatisfy` (\v -> abs (v - y) < 0.01 * y)

spec :: Spec
spec = describe "congestion control" $ do
  it "measures the speed as in the example" $ do
    let left = Departure { dpTime = at 1, dpArrived = 200, dpHeard = at 0.98, dpNewest = at 0.92, dpIdle = False }
        cc = hear (at 1.1) (News 5 (Just left) (Just left) 0) (initState (at 0)) { ccArrived = 255 }
    ccBest cc `shouldBeAbout` 500

  it "doesn't believe a burst after a gap, except during the start" $ do
    -- Nothing arrives for 0.15 seconds, and then everything at once.
    let burst = hear (at 2.15) (News 60 (Just left) (Just left) 0)
        left = Departure (at 2.1) (ccArrived steady) (at 2.1) (at 2.09) False
    speed (burst steady { ccMode = Start }) `shouldBeAbout` 1200
    speed (burst steady) `shouldSatisfy` (< 460)

  it "finds out how fast the line is, and how long a round takes" $ do
    speed known `shouldBeAbout` 400
    roundTime known `shouldBeAbout` 0.15
    queueTime known `shouldSatisfy` (<= 0)
    ccMode known `shouldSatisfy` (/= Start)

  it "sends faster at the start and during a try" $
    zipWithM' shouldBeAbout [ pace known { ccMode = mode } | mode <- [Start, Steady 3, Try 2] ] [800, 400, 500]

  it "ends the start after three rounds that aren't faster, or one if the queue grows" $ do
    let begun = known { ccMode = Start, ccCompare = speed known, ccCount = 0 }
        lasts trips = length . takeWhile ((== Start) . ccMode) $ [ reports 0 False (take n trips) begun | n <- [0 ..] ]
    -- A round takes two reports, or three if the packets need 0.03 seconds more.
    lasts (repeat (20, 0.1)) `shouldBe` 6
    lasts (repeat (20, 0.13)) `shouldBe` 3
    -- We go on while it helps.
    let growing = [ (n, 0.1 + 0.001 * fromIntegral n) | n <- [20, 30, 45, 67, 100, 150, 225] ]
    ccMode (reports 0 False growing begun) `shouldBe` Start

  it "lets a missing packet pass the limit, but no new one" $ do
    let cc = refill (at 3) Normal way steady
        way = Way 1000 0 True
    room way cc `shouldBe` 0
    credit cc `shouldSatisfy` (> 0)

  it "keeps room for the packets that wait for a busy relay" $
    [ room (Way 0 waiting False) steady | waiting <- [0, 5, 100] ] `shouldBe` [40, 35, 0]

  it "waits longer before it sends a packet a third time" $ do
    let slower = steady { ccAverage = Just (Time.milliseconds 300) }
    map (`resendAfter` slower) [False, True] `shouldBe` [Time.milliseconds 100, Time.milliseconds 300]

  it "allows for the packets that a missing one hides" $
    limit (Way 0 0 True) steady - limit (Way 0 0 False) steady `shouldBeAbout` 400 * 0.15

  it "keeps credit for 0.1 seconds at most" $
    credit (refill (at 9) Normal (onTheWay 0) steady) `shouldBe` 40

  it "has credit again soon after many messages" $ do
    let sent = iterate (snd . depart (at 2) (leaving 40)) steady !! 1000
    credit sent `shouldBe` 0
    credit (refill (at 2.051) Normal (onTheWay 40) sent) `shouldBe` 20

  it "wakes up when it has credit for some packets, and sleeps once it has" $ do
    let Just due = nextRoom (onTheWay 0) steady { ccCredit = 0 }
        cc = refill due Normal (onTheWay 0) steady { ccCredit = 0 }
    Time.toSeconds (Time.diffTime due (ccRefilled steady)) `shouldBeAbout` 0.01
    credit cc `shouldBe` 4
    nextRoom (onTheWay 0) cc `shouldBe` Nothing

  it "doesn't wait for long bursts, and doesn't wake up all the time" $ do
    let wait fast = (`Time.diffTime` ccRefilled steady) <$> nextRoom (onTheWay 0) steady { ccBest = fast, ccCredit = 0 }
    map wait [4000, 100000] `shouldBe` [Just (Time.milliseconds 4), Just (Time.milliseconds 1)]

  it "breaks the silence after two round trips and 0.1 seconds, and waits twice as long each time, but at most 2 seconds" $ do
    let waits cc = Time.toSeconds . (`Time.diffTime` ccHeard steady) <$> silentAt (onTheWay 1) cc
        once = silent (at 2.3) (onTheWay 1) steady
    traverse (`shouldBeAbout` 0.3) (waits steady) `shouldReturn` Just ()
    traverse (`shouldBeAbout` 0.9) (waits once) `shouldReturn` Just ()
    traverse (`shouldBeAbout` 2.1) (waits (silent (at 2.9) (onTheWay 1) once)) `shouldReturn` Just ()
    traverse (`shouldBeAbout` 4.1) (waits (silent (at 4.1) (onTheWay 1) (silent (at 2.9) (onTheWay 1) once))) `shouldReturn` Just ()
    let later = take 200 . drop 3 $ iterate (silent (at 4) (onTheWay 1)) steady
    mapM_ (traverse (`shouldBeAbout` 4) . waits) later
    silentAt (onTheWay 0) steady `shouldBe` Nothing
    ccSilences (line 0 1 once) `shouldBe` 0

  it "breaks the silence at the same time if the client keeps sending, also after a break" $ do
    let sends before cc n = snd $ depart (at (2 + 0.05 * fromIntegral n)) (leaving (before + n - 1)) cc
    forM_ [1, 0] $ \before ->
      silentAt (onTheWay 5) (foldl' (sends before) steady [1 .. 5]) `shouldBe` silentAt (onTheWay 1) (sends before steady 1)

  it "lets two new packets go when the friend is silent, whatever the limit is" $ do
    let full = refill (at 3) Normal (onTheWay 1000) steady
        roomAfter n = room (onTheWay n) (silent (at 3) (onTheWay 1000) full)
    room (onTheWay 1000) full `shouldBe` 0
    map roomAfter [1000, 1001, 1002] `shouldBe` [2, 1, 0]

  it "leaves room for a call" $ do
    let calling = refill (ccRefilled steady) Call (onTheWay 0) steady
    pace calling `shouldBeAbout` 320
    limit (onTheWay 0) steady - limit (onTheWay 0) calling `shouldBeAbout` 400 * 0.05

  it "follows a line that gets slower, before the round ends" $ do
    -- From now on, 20 packets arrive every 0.2 seconds, and they need longer and longer.
    let slower cc i = hear now (News 20 (Just left) (Just left) 0) cc
          where
            now = at (2 + 0.2 * fromIntegral i)
            left = Departure (at (2 + 0.01 * fromIntegral i)) (ccArrived steady) (at 2) (at 1.99) False
    speed (foldl' slower steady [1 .. 10 :: Int]) `shouldBeAbout` 100

  describe "a queue of a second" $ do
    it "doesn't slow us down if somebody else fills it" $ do
      let states = queueing Normal foreigner 1 6
          (_, cc) = last states
      states `shouldSatisfy` any slow
      cc `shouldSatisfy` ignoring . (,) ()
      speed cc `shouldBeAbout` 400
      pace cc `shouldSatisfy` (>= 0.99 * 400)
      limit (onTheWay 0) cc `shouldBeAbout` 1.5 * 400 * (roundTime cc + 0.05)

    it "is ours if it gets shorter when we slow down" $ do
      -- It takes some time until it's gone.
      let states = queueing Normal ours 1.9 20
      states `shouldSatisfy` any slow
      states `shouldSatisfy` not . any ignoring

    it "comes from a slower line if it gets longer when we slow down" $ do
      let states = queueing Normal slowLine 1 6
      states `shouldSatisfy` any slow
      states `shouldSatisfy` not . any ignoring

    it "slows us down by half for a second" $ do
      let (before, rest) = break slow $ queueing Normal foreigner 1 6
          states = takeWhile slow rest
      -- A short burst of packets doesn't count.
      lasting before `shouldSatisfy` (> 1)
      map (\(_, cc) -> pace cc / speed cc) states `shouldSatisfy` all (== 0.5)
      lasting states `shouldBeAbout` 0.95

    it "doesn't lower our speed if somebody else fills it" $ do
      let foreign' = last $ queueing Normal foreigner 1 6
          -- Now only half as much arrives.
          half cc _ = hear now (News 10 (Just left) (Just left) 0) cc
            where
              now = Time.addTime (ccHeard cc) (Time.ofSeconds 0.05)
              left = Departure before (ccArrived cc - 210) before (Time.addTime before (Time.ofSeconds (-1.1))) False
              before = Time.addTime now (Time.ofSeconds (-1.1))
      speed (foldl' half (snd foreign') [1 .. 20 :: Int]) `shouldSatisfy` (> 0.9 * 400)

    it "can be ours later" $ do
      let later = dropWhile (not . ignoring) $ queueing Normal foreigner 1 25
      -- We check again every 10 seconds.
      lasting (takeWhile (not . slow) later) `shouldBeAbout` 9.95
      let left cc = foldl' (\c _ -> line 0 1 c) cc [1 .. 60 :: Int]
      -- It has been gone for three seconds.
      ((), left . snd $ last later) `shouldSatisfy` not . ignoring

    it "can't be checked during a call, or if we send files to others" $
      concatMap (\load -> queueing load foreigner 1 6) [Call, SeveralFiles] `shouldSatisfy` not . any slow

  it "finds out whose queue it is if it's shorter" $ do
    let ends owner = map ignoring . take 1 . reverse $ queueing Normal owner 0.2 6
    ends foreigner `shouldBe` [True]
    ends ours `shouldBe` [False]
    -- This one takes longer to go away.
    let states = queueing Normal ours 0.45 20
    states `shouldSatisfy` any slow
    states `shouldSatisfy` not . any ignoring

  it "doesn't check whose queue it is if it's very short, or longer than 2 seconds" $
    concatMap (\queue -> queueing Normal foreigner queue 20) [0.09, 2.1] `shouldSatisfy` not . any slow

  it "learns nothing about the line from packets that left before a silence" $ do
    -- The phone falls asleep while the queue is a second long.
    let asleep = reports 0 False (replicate 10 (20, 1.1)) steady
        left = Departure (ccHeard asleep) (ccArrived asleep) (ccHeard asleep) (ccNewest asleep) False
        woken = Time.addTime (ccHeard asleep) (Time.seconds 12)
        awake = hear woken (News 20 (Just left) (Just left) 0) asleep
        values cc = (ccShortest cc, ccLowest cc, ccLate cc)
    queueTime asleep `shouldSatisfy` (> 0.9)
    (queueTime awake, values awake) `shouldBe` (0, values asleep)
    patience awake `shouldSatisfy` (< 2 * patience asleep)
    -- The packets that leave now count again.
    (knownSince woken asleep, knownSince woken awake) `shouldBe` (woken, woken)
    knownSince (ccHeard asleep) asleep `shouldBe` ccSince asleep

  it "learns nothing about a new way from packets that left before" $ do
    let changed = Time.addTime (ccHeard steady) (Time.milliseconds 10)
        left = Departure (ccHeard steady) (ccArrived steady) (ccHeard steady) (ccNewest steady) False
        moved = hear (Time.addTime changed (Time.milliseconds 10)) (News 20 (Just left) (Just left) 0) (changeWay changed steady)
    ccShortest moved `shouldBe` Nothing

  it "slows down when more gets lost than usual" $ do
    let weak = line 2 100 known
        slowest cc = minimum [ speed (line 3 n cc) | n <- [1 .. 20] ]
    -- Of 20 packets, 18 arrive.
    speed weak `shouldBeAbout` 360
    -- Losing 3 of 20 is too much unless the line always loses 2.
    slowest steady `shouldSatisfy` (< 0.75 * 400)
    slowest weak `shouldSatisfy` (> 0.9 * 360)

  it "doesn't count a packet as lost if we only hear about it later" $ do
    let now = ccHeard steady
    Time.toSeconds (Time.diffTime now (lostSince now steady)) `shouldBeAbout` 0.3

  it "doesn't take it for usual if too much always gets lost" $ do
    let full = line 8 100 known
    minimum [ speed (line 8 n full) | n <- [1 .. 20] ] `shouldSatisfy` (< 0.75 * 240)

  it "notices that too much gets lost if our own computer is too slow for more" $ do
    let losing = reports 50 True (replicate 20 (20, 0.1))
    ccMode (losing known { ccMode = Start }) `shouldSatisfy` (/= Start)
    -- Without losses, packets that leave late don't change anything.
    ccMode (reports 0 True (replicate 20 (20, 0.1)) known { ccMode = Start }) `shouldBe` Start

  it "doesn't take a client with little to send for a slow line" $ do
    -- Leave the room unused.
    let quiet = refill (at 2.2) Normal (onTheWay 1) $ refill (at 2.05) Normal (onTheWay 1) steady
        (left, cc) = depart (at 2.2) (leaving 1) quiet
        cc' = hear (at 2.4) (News 2 (Just left) (Just left) 0) cc
    dpIdle left `shouldBe` True
    (ccMode cc', speed cc') `shouldBe` (Steady 3, speed steady)

  it "knows that the client is busy if it uses the room at once" $ do
    -- The limit holds us back. With each report, there's room for one packet again.
    let full = floor (limit (onTheWay 0) steady)
        turn (_, cc) i = depart now (leaving (full - 1)) (refill now Normal (onTheWay (full - 1)) cc)
          where now = at (2 + 0.07 * fromIntegral i)
        (left, _) = foldl' turn (undefined, steady { ccIdleUntil = -1, ccRoomSince = Nothing }) [1 .. 10 :: Int]
    dpIdle left `shouldBe` False

  it "only marks as many packets as the usual limit allows when the client is idle" $ do
    let waits time = refill (at time) Normal (onTheWay 10000)
        quiet = waits 2.4 . waits 2.2 $ silent (at 2.2) (onTheWay 10000) steady
    fromIntegral (ccIdleUntil quiet - ccArrived quiet) `shouldBeAbout` limit (onTheWay 0) steady

  it "forgets the speed after 10 seconds, and when the way changes" $ do
    let later = refill (at 13) Normal (onTheWay 0) steady { ccIdleUntil = 100000, ccRoomSince = Nothing }
    (ccMode later, ccIdleUntil later) `shouldBe` (Start, -1)
    limit (onTheWay 0) later `shouldBe` 16
    limit (onTheWay 0) (changeWay (at 2) steady) `shouldBe` 16
    patience (changeWay (at 2) steady) `shouldBe` patience steady

  it "keeps nothing old" $
    (fullyEvaluated =<< evaluate (line 3 1000 known)) `shouldReturn` True
  where
    zipWithM' f xs ys = sequence_ (zipWith f xs ys)
