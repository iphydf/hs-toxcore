{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.Transport.ReliabilitySpec where

import qualified Data.ByteString           as BS
import           Data.List                 (foldl', sortOn)
import qualified Data.Map                  as Map
import           Data.Maybe                (fromJust, isNothing)
import qualified Data.Set                  as Set
import           Data.Word                 (Word8)
import           Test.Hspec
import           Test.QuickCheck

import qualified Tox.Core.Time             as Time
import           Tox.Transport.Reliability
import           Tox.Transport.Stream      (Departure (..), News (..))

-- | Departure at time 0 with nothing on the way.
departure :: Departure
departure = Departure start 0 start start False
  where start = Time.fromSeconds 0

-- | Sent @n@ packets at time 0.
sender :: Int -> ReliabilityState
sender n = foldl' send initState [1 .. n]
  where
    send rs i =
      let (num, rs') = fromJust $ addSent (BS.singleton $ fromIntegral i) rs
      in markSent departure num rs'

spec :: Spec
spec = do
  describe "receiving" $ do
    it "delivers packets in order once the gap is filled" $ do
      let s1 = fromJust $ addReceived 1 "b" initState
          (d1, s1') = takeReceived maxBound s1
          s2 = fromJust $ addReceived 0 "a" s1'
          (d2, _) = takeReceived maxBound s2
      d1 `shouldBe` []
      d2 `shouldBe` ["a", "b"]

    it "gives at most as many as asked, and the rest later in order" $ do
      let s1 = fromJust $ addReceived 2 "c" initState >>= addReceived 1 "b" >>= addReceived 0 "a"
          (d1, s2) = takeReceived 2 s1
          (d2, s3) = takeReceived 2 s2
      d1 `shouldBe` ["a", "b"]
      receivedReady s2 `shouldBe` True
      d2 `shouldBe` ["c"]
      receivedReady s3 `shouldBe` False

    it "rejects duplicates" $ do
      let s1 = fromJust $ addReceived 3 "x" initState
      addReceived 3 "x" s1 `shouldBe` Nothing

  describe "request packets" $
    it "make the sender resend exactly the missing packets" $
      property $ \(Positive n') (received :: [Int]) ->
        let n = n' `mod` 1000 + 1
            got = Set.fromList $ map (`mod` n) received
            recv = fromJust $ setReceivedEnd (fromIntegral n) $
              foldl' (\rs i -> fromJust $ addReceived (fromIntegral i) "x" rs) initState (Set.toList got)
            request = requestPacket maxCryptoDataSize recv
            (sent', news) = fromJust $ handleRequest (Time.fromSeconds 10) (const (Time.seconds 1)) 0 request (sender n)
            missing = [fromIntegral i | i <- [0 .. n - 1], Set.notMember i got]
            -- We don't know what has arrived after the last missing packet.
            known = if null missing then 0 else length (Set.filter (< fromIntegral (last missing)) got)
        in (map fst (unsentPackets sent'), nwLost news, nwArrived news) `shouldBe` (missing, length missing, known)

  it "sends the oldest and the newest packet again if the peer is silent" $
    [ map fst . unsentPackets . sendEndsAgain $ sender n | n <- [0, 1, 5] ] `shouldBe` [[], [0], [0, 4]]

  describe "the packets still to send" $
    it "are kept in step with the buffer, in order, as numbers wrap round" $
      property $ \(Small below :: Small Int) (steps :: [(Int, Int, [Word8])]) ->
        let start = maxBound - fromIntegral (below `mod` 8)
            begun = initState { rsSend = PacketsArray start start Map.empty }
            rs = foldl' step begun steps
            send = rsSend rs
            waiting = [ k | (k, p) <- Map.toList (paPackets send), isNothing (spDeparture p) || Set.member k (rsUnsent rs) ]
        in (rsUnsent rs, map fst (unsentPackets rs))
           `shouldBe` (Set.fromList waiting, sortOn (subtract (paStart send)) waiting)

  describe "data packet contents" $
    it "round-trip with padding" $
      property $ \start num (NonEmpty bytes) ->
        let payload = BS.pack $ 16 : bytes
        in decodeData (encodeData start num payload) `shouldBe` Just (start, num, payload)

-- | Add or send a packet, acknowledge some, or send some again, at a buffer position.
-- Requests target nearby packets to ensure hits.
step :: ReliabilityState -> (Int, Int, [Word8]) -> ReliabilityState
step rs (kind, at, bytes) = case kind `mod` 5 of
  0 -> maybe rs snd (addSent "x" rs)
  1 -> markSent departure (position len) rs
  2 -> maybe rs fst (clearSentUntil (position (len + 1)) rs)
  3 -> sendEndsAgain rs
  _ -> maybe rs fst (handleRequest (Time.fromSeconds 10) (const (Time.seconds 1)) (paStart $ rsSend rs) (BS.pack (packetIdRequest : map ((+ 1) . (`mod` 3)) bytes)) rs)
  where
    len = arrayLength (rsSend rs)
    position n = paStart (rsSend rs) + fromIntegral at `mod` max 1 n
