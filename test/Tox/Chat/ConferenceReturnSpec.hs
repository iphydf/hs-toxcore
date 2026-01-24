{-# LANGUAGE OverloadedStrings #-}
-- | If we lose all connections, we freeze all others at once. They only freeze
-- us after a minute. If we come back before that, nobody knows what we missed.
module Tox.Chat.ConferenceReturnSpec (spec) where

import           Data.List                      (foldl', nub, sort)
import qualified Data.Map                       as Map
import           Data.Maybe                     (mapMaybe)
import           Test.Hspec

import           Tox.Application.Friends
import           Tox.Application.Node           (Event (..), Setup (..))
import qualified Tox.Application.Save           as Save
import           Tox.Application.State          (App, GlobalState (..), gets)
import qualified Tox.Chat.Conference            as Conference
import           Tox.Chat.Conferences
import           Tox.Core.MessageType           (MessageType (..))
import qualified Tox.Core.Time                  as Time
import           Tox.Network.Core.SocketAddress (SocketAddress)
import qualified Tox.Session.Connection         as Connection
import           Tox.Simulator
import           Tox.Transport.SecureSession    (HandshakeMode (..))

run :: Integer -> Sim -> Sim
run = runFor . Time.seconds

-- | Run the others while nobody can reach this node.
without :: SocketAddress -> (Sim -> Sim) -> Sim -> Sim
without a meanwhile = setDown a False . meanwhile . setDown a True

-- | Restart a node, and restore its conferences this many seconds later, the
-- newest number first. It knows the addresses of these friends.
restart :: Integer -> [SocketAddress] -> SocketAddress -> Sim -> Sim
restart later friendsOfIt a sim = restartFrom sim later friendsOfIt a sim

-- | Like 'restart', but restore the conferences from an earlier state.
restartFrom :: Sim -> Integer -> [SocketAddress] -> SocketAddress -> Sim -> Sim
restartFrom old later friendsOfIt a sim = restored . run later $ foldl' introduce (command a (setName (nameOf a)) again) [ (a, friend) | friend <- friendsOfIt ]
  where
    saved = reverse . mapMaybe (Save.savedConference unixAt) . Map.elems $ conferencesOf old a
    unixAt = fromIntegral . (`div` 1000000) . Time.timestampToMicroseconds
    restored = command a (mapM_ Conference.restoreConference saved)
    keys = peekAt a (gets (Connection.ourRealKeys . connManager)) sim
    again = addNodeWith (Setup True False False NoiseAndLegacy) keys a sim

leave, rename :: App ()
leave = inConference (`Conference.leave` True)
rename = setName "Renamed"

entitle :: SocketAddress -> Sim -> Sim
entitle a = command a (inConference (`Conference.changeTitle` nameOf a))

spec :: Spec
spec = describe "Conference members who come back" $ do
  let allSee sim nodes = map (members sim) nodes `shouldBe` map (const (map nameOf nodes)) nodes
      titles sim = nub . map (titleOf sim)

  describe "after less than a minute" $ do
    let four = [alice, bob, carol, dave]
        pairs = zip four (drop 1 four)
        -- Everybody has been active since the first title. Otherwise, somebody might repeat it.
        start = run 30 (conference alice pairs (known clear pairs))
        -- After this time, everybody has sent a ping.
        halves news = run 25 . cut False [alice, bob] [carol, dave] . run 40 . news $ cut True [alice, bob] [carol, dave] start

    it "hear of a new name and a new title" $ do
      let sim = halves (entitle alice . command alice rename)
      map (members sim) four `shouldBe` map (const (map nameOf (drop 1 four) ++ ["Renamed"])) four
      titles sim four `shouldBe` [Just (nameOf alice)]

    it "agree on one of two new titles" $
      titles (halves (entitle alice . entitle dave)) four `shouldSatisfy` (`elem` [[Just (nameOf alice)], [Just (nameOf dave)]])

  describe "when only two are left" $ do
    let two = [alice, bob]
        start = conference alice [(alice, bob)] (known clear [(alice, bob)])

    it "get the title that one of them set alone" $ do
      let sim = run 25 (without bob (run 5 . entitle alice . run 35) start)
      titles sim two `shouldBe` [Just (nameOf alice)]

    it "agree on a title if none of them knows which one is newer" $ do
      let sim = run 35 (without bob (restart 0 [bob] alice . run 5 . entitle alice . run 35) start)
      length (titles sim two) `shouldBe` 1

  describe "after a restart" $ do
    let three = [alice, bob, carol]
        pairs = zip three (drop 1 three)

    -- Bob was gone long before Alice stopped. She only looks for Carol.
    it "ask friends who were online before the client restored the conference" $
      allSee (run 25 . restart 5 [bob] alice . without alice (run 65) . without bob (run 85) . conference alice pairs . findable three $ known clear pairs) three

  describe "during an invite" $ do
    let three = [alice, bob, carol]
        start = conference alice [(alice, bob)] (known clear [(alice, bob), (alice, carol), (bob, carol)])
        invited = run 1 (command alice (inConference (Conference.invite (realKey carol start))) start)
        -- Alice is gone when Carol answers.
        lost = foldl' (\sim (_, e) -> command carol (accept carol e) sim) (setDown alice True invited)
          [ e | e@(_, ConferenceInvite {}) <- eventsOf carol invited ]

    it "get the answer again" $
      allSee (run 15 (setDown alice False (run 40 lost))) three

    it "get one number, even if they are invited twice" $ do
      let twice = answering accept (Time.seconds 2) (command alice (inConference ask >> inConference ask) start)
          ask = Conference.invite (realKey carol start)
          numbers = [ n | (n, p) <- maybe [] (Map.toList . Conference.cfPeers) (conferenceOf twice alice), Conference.peerName p == nameOf carol ]
      numbers `shouldBe` maybe [] (pure . Conference.cfSelf) (conferenceOf twice carol)

    it "can be replaced by another friend" $
      members (invite (run 1 lost) (bob, carol)) carol `shouldContain` [nameOf bob]

    -- Bob uses the number in the invite for all packets, even if he answers after
    -- the restart.
    it "are heard in the right conference after a restart" $ do
      let second = Conference.newConference >>= mapM_ (\g -> Conference.changeTitle g "second" >> Conference.invite (realKey bob start) g)
          asked = run 1 (command alice second start)
          joined = run 5 (command bob (sequence_ [ accept bob e | e <- said bob start asked ]) (run 5 (restart 0 [bob] alice asked)))
          talk = sequence_ [ Conference.sendText g MessageNormal "hello" >> Conference.changeTitle g "new"
                           | (g, c) <- Map.toList (conferencesOf joined bob), Conference.cfTitle c == "second" ]
          talked = run 1 (command bob talk joined)
          titled g = Conference.cfTitle <$> Map.lookup g (conferencesOf talked alice)
      sort (map Conference.cfTitle (Map.elems (conferencesOf talked alice))) `shouldBe` ["new", "old"]
      [ (titled g, text) | ConferenceMessage g _ _ text <- said alice joined talked ] `shouldBe` [(Just "new", "hello")]

  describe "to somebody who left and entered again" $ do
    let three = [alice, bob, carol]
        pairs = zip three (drop 1 three)
        start = conference alice pairs (known clear pairs)
        left = run 1 . command bob leave . run 65

    it "are let in without asking" $
      allSee (run 25 (without alice (flip invite (carol, bob) . left) start)) three

    it "are let in once the other one is back" $
      allSee (run 25 (invite (run 5 (without alice left start)) (carol, bob))) three

    -- The save is from before he left. Dave only hears of him from the others.
    it "are let in by everybody if they come back with an old save" $ do
      let four = [alice, bob, carol, dave]
          links = [(alice, bob), (alice, carol), (bob, carol), (carol, dave)]
          before = conference alice [(alice, bob), (alice, carol), (carol, dave)] (findable four (known clear links))
          gone = run 5 (command bob leave before)
      map (members gone) [alice, carol, dave] `shouldBe` replicate 3 (map nameOf [alice, carol, dave])
      allSee (run 60 (restartFrom before 0 [alice, carol] bob gone)) four

  describe "after a long time without a network" $ do
    let three = [alice, bob, carol]
        start = run 30 . conference alice [(alice, bob), (alice, carol)] $ known clear [(alice, bob), (alice, carol), (bob, carol)]

    it "don't bring an old title back" $ do
      let slept = back bob . run 60 . back carol . setDown bob True . run 60 . entitle bob . run 60 . back alice
            . run 3600 . setDown carol True . run 100 . entitle carol . run 100 $ setDown alice True start
          -- The DHT would tell them that the others are back.
          back a sim = foldl' (\s (b, c) -> command b (Connection.news "it's back" (realKey c s)) s) (setDown a False sim)
            [ pair | b <- filter (/= a) three, pair <- [(a, b), (b, a)] ]
      titles (run 60 slept) three `shouldBe` [Just (nameOf bob)]

    -- Alice lost her network right after that. She doesn't know who got her title.
    it "don't bring back a title that they set just before" $ do
      let alone ms = setDown alice True . runFor (Time.milliseconds 1) . entitle alice $ runFor (Time.milliseconds ms) start
          back seconds = run seconds . setDown alice False . run 5 . entitle bob . run 100
      titles (alone 0) [bob, carol] `shouldBe` [Just "old"]
      titles (run 5 (alone 0)) [bob, carol] `shouldBe` [Just (nameOf alice)]
      -- Somebody would soon send the title again. She has to believe the others before that.
      concat [ titles (back seconds (alone ms)) three | seconds <- [3, 60], ms <- [0, 5000, 10000, 15000] ] `shouldBe` replicate 8 (Just (nameOf bob))

  -- Bob was their only friend.
  describe "to a conference without friends" $ do
    let three = [alice, carol, dave]
        everyone = bob : three
        pairs = map ((,) bob) three
        start = run 5 . setDown bob True . run 1 . command bob (inConference (`Conference.leave` False)) . run 5 . conference bob pairs . findable everyone $
          known clear pairs

    it "find the others within a minute" $ do
      allSee start three
      allSee (run 25 (without alice (run 40) start)) three

    -- We use an old save here. Clients don't save again if nothing has changed.
    it "find the others after a restart" $
      allSee (run 25 (findable [alice] (restartFrom start 0 [] alice (run 100 start)))) three

    -- The only other member is alone as well when Alice restarts.
    it "find the last other one right away" $
      allSee (run 5 (findable [alice] (restart 0 [] alice (run 1 (command dave leave start))))) [alice, carol]
