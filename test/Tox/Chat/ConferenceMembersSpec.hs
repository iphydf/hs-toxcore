{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.ConferenceMembersSpec (spec) where

import           Control.Monad                  (forM_)
import           Data.ByteString                (ByteString)
import qualified Data.ByteString                as BS
import           Data.List                      (foldl', sort)
import qualified Data.Map                       as Map
import           Test.Hspec

import           Tox.Application.Friends
import           Tox.Application.Node           (Event (..))
import qualified Tox.Chat.Conference            as Conference
import           Tox.Chat.Conferences
import           Tox.Core.MessageType           (MessageType (..))
import qualified Tox.Core.Time                  as Time
import           Tox.Network.Core.SocketAddress (SocketAddress)
import           Tox.Simulator

-- | Create a conference in which everyone invited the next one. Only these are
-- friends. The others find each other in the DHT.
chain :: Link -> [SocketAddress] -> Sim
chain link everyone = conference (at 1) (zip everyone (drop 1 everyone)) . findable crowd $ known link (zip crowd (drop 1 crowd))

-- | Get all messages since an earlier state and who sent them.
heard :: Sim -> Sim -> SocketAddress -> [(ByteString, ByteString)]
heard since sim a = [ (maybe "?" Conference.peerName (Map.lookup n peers), text) | ConferenceMessage _ n _ text <- said a since sim ]
  where peers = maybe Map.empty Conference.cfPeers (conferenceOf sim a)

say :: ByteString -> Sim -> SocketAddress -> Sim
say text sim a = command a (inConference (\g -> Conference.sendText g MessageNormal text)) sim

spec :: Spec
spec = describe "Conference members" $ do
  let (early, late) = splitAt 5 crowd
      begun = chain clear early
      start = runFor (Time.seconds 20) (invite begun (last early, head late))
      names = map nameOf crowd

  it "all know each other" $
    map (members start) crowd `shouldBe` map (const names) crowd

  it "get each other's messages once and in order" $ do
    let texts = ["one", "two", "three"]
        sim = runFor (Time.seconds 5) (foldl' (\s text -> foldl' (say text) s crowd) start texts)
    forM_ crowd $ \a -> do
      let got = heard start sim a
      Map.fromListWith (flip (++)) [ (name, [text]) | (name, text) <- got ]
        `shouldBe` Map.fromList [ (name, texts) | name <- names, name /= nameOf a ]

  -- Numbers only count upwards.
  it "get each message once, whatever its number is" $ do
    let evil = last crowd
        numbers = [0, maxBound `div` 9 .. maxBound - 9]
        send sim n = runFor (Time.milliseconds 5) $ command evil (inConference $ \g -> Conference.getConference g >>= mapM_ (\c ->
          Conference.relay c Nothing (Conference.word16 (Conference.cfSelf c) <> Conference.word32 n <> BS.singleton Conference.messageChat <> "hi"))) sim
        sim = runFor (Time.seconds 2) (setSilent evil True (foldl' send start numbers))
    (length numbers, [ length (heard start sim a) | a <- early ]) `shouldBe` (Conference.maxMessageInfos + 1, replicate 5 (Conference.maxMessageInfos + 1))

  it "get the title and everybody's name, also when they join later" $ do
    let titled = runFor (Time.seconds 5) $ command (at 3) (inConference (`Conference.changeTitle` "Plans")) (runFor (Time.seconds 20) begun)
        renamed = runFor (Time.seconds 5) (command (at 2) (setName "Renamed") titled)
        joined = runFor (Time.seconds 20) (invite renamed (last early, head late))
    map (titleOf titled) early `shouldBe` map (const (Just "Plans")) early
    map (titleOf joined) crowd `shouldBe` map (const (Just "Plans")) crowd
    map (members joined) crowd `shouldBe` map (const (sort ("Renamed" : filter (/= nameOf (at 2)) names))) crowd

  forM_ [[at 1, at 6], [at 1, at 3, at 6]] $ \setters ->
    it ("agree on one of " ++ show (length setters) ++ " titles that were set at the same moment") $ do
      let set s a = command a (inConference (`Conference.changeTitle` nameOf a)) s
          sim = runFor (Time.seconds 25) (foldl' set start setters)
      map (titleOf sim) crowd `shouldSatisfy` (`elem` [ map (const (Just (nameOf a))) crowd | a <- setters ])

  it "forget one who leaves, and still hear each other" $ do
    let left = runFor (Time.seconds 20) (command (at 4) (inConference (`Conference.leave` True)) start)
        rest = filter (/= at 4) crowd
        sim = runFor (Time.seconds 5) (foldl' (say "still here") left rest)
    map (members left) rest `shouldBe` map (const (filter (/= nameOf (at 4)) names)) rest
    forM_ rest $ \a -> sort (heard left sim a) `shouldBe` [ (nameOf b, "still here") | b <- rest, b /= a ]

  -- Members freeze after 60 s without news.
  it "come together again after the network was cut in half" $ do
    let (some, others) = splitAt 3 crowd
        halves = runFor (Time.seconds 70) (cut True some others start)
        whole = runFor (Time.seconds 60) (cut False some others halves)
    map (members halves) crowd `shouldBe` map (const (map nameOf some)) some ++ map (const (map nameOf others)) others
    map (members whole) crowd `shouldBe` map (const names) crowd
