{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.GroupMembersSpec (spec) where

import           Control.Monad                  (forM_, void)
import           Data.ByteString                (ByteString)
import qualified Data.ByteString                as BS
import           Data.Function                  ((&))
import           Data.List                      (foldl', sort)
import qualified Data.Map                       as Map
import           Data.Maybe                     (fromJust)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.Friends
import           Tox.Application.Node           (Event (..))
import qualified Tox.Chat.GroupChat             as Group
import           Tox.Chat.GroupChat             (ModError (..), Role (..),
                                                 Voice (..))
import           Tox.Chat.GroupChatPackets
import           Tox.Core.MessageType           (MessageType (..))
import qualified Tox.Core.Time                  as Time
import qualified Tox.Messenger                  as Messenger
import           Tox.Network.Core.SocketAddress (SocketAddress (..))
import qualified Tox.Persistence.Groups         as PG
import           Tox.Simulator

clear :: Link
clear = Link (Time.milliseconds 20) (Time.milliseconds 30) 0

everyone :: [SocketAddress]
everyone = [alice, bob, carol]

-- | Get the names and roles of all members known to a node.
members :: Sim -> SocketAddress -> [(ByteString, Role)]
members sim a = maybe [] seen (groupOf a sim)
  where seen gr = sort $ (Group.grNick gr, Group.selfRole gr) : [ (Group.peerNick p, Group.peerRole gr p) | p <- Group.confirmedPeers gr ]

-- | Let the first node change the role of the second.
data Change = Change SocketAddress SocketAddress Role
  deriving (Eq, Show)

instance Arbitrary Change where
  arbitrary = do
    a <- elements everyone
    Change a <$> elements (filter (/= a) everyone) <*> elements [Moderator, User, Observer]

change :: Change -> Sim -> (Either ModError (), Sim)
change (Change a b role) sim = doing a (Group.setRole 0 (numberOf b a sim) role) sim

-- | Make some role changes and let each of them arrive before the next one.
changed :: [Change] -> Sim -> Sim
changed changes sim = foldl' (\s c -> runFor (Time.seconds 2) (snd (change c s))) sim changes

spec :: Spec
spec = describe "Group members" $ do
  let crew = [alice, bob, carol, dave, erin]
      names = zip crew ["Alice", "Bob", "Carol", "Dave", "Erin"]
      name a = fromJust (lookup a names)
      start = room 1 clear [bob, carol]

  it "all meet" $
    map (members start) everyone `shouldBe` replicate 3 [("Alice", Founder), ("Bob", User), ("Carol", User)]

  -- They can't wait for pings, which only come every 12 seconds.
  it "all see new members right away, whoever invited them" $ do
    let befriended = runFor (Time.seconds 10) $ foldl' introduce start (concat [ [(bob, a), (a, bob)] | a <- [dave, erin] ])
        invited invites = answering join (Time.seconds 2) $
          foldl' (\sim (a, b) -> command a (void (Group.inviteFriend 0 (realKey b sim))) sim) befriended invites
        sees sim a = map fst (members sim a)
        lastAsked sim = [ Group.grLastSync =<< groupOf a sim | a <- everyone ]
    forM_ [[(bob, dave)], [(alice, dave), (alice, erin)], [(alice, dave), (bob, erin)]] $ \invites -> do
      let sim = invited invites
          there = everyone ++ map snd invites
      map (sees sim) there `shouldBe` map (const (sort (map name there))) there
      -- Nobody needs the whole list for this.
      lastAsked (runFor (Time.seconds 60) sim) `shouldBe` lastAsked befriended

  -- In a public group, these also find each other in the DHT. They have no
  -- group state for each other yet.
  it "all see each other right away after joining a public group together" $ do
    let public = runFor (Time.seconds 2) (command alice (void (Group.setPrivacy 0 False)) start)
        joiners = [dave, erin]
        joining = foldl' (\sim a -> command a (void (Group.joinPublicGroup (Group.grChatId (fromJust (groupOf alice public))) (name a) "")) sim) public joiners
        found a b sim = command a (void (Group.addPeer 0 (Group.selfEncPk (fromJust (groupOf b sim))) (Just b) Nothing)) sim
        started = runFor (Time.milliseconds 1) joining
        sim = runFor (Time.seconds 2) $ foldl' (&) started [ found a b | a <- joiners, b <- alice : filter (/= a) joiners ]
    map (map fst . members sim) crew `shouldBe` map (const (sort (map name crew))) crew

  it "have the roles that founder and moderators give them" . withMaxSuccess 6 $ \changes ->
    let step ((sim, roles), wrong) c@(Change a b role) =
          let (result, sim') = runFor (Time.seconds 1) <$> change c sim
              (by, now) = (roles Map.! name a, roles Map.! name b)
              expected
                | role == now = Left ModNoChange
                | now == Founder || by > Moderator || by /= Founder && Moderator `elem` [now, role] = Left ModNotAllowed
                | otherwise = Right ()
              roles' = if expected == Right () then Map.insert (name b) role roles else roles
              seen = map (members sim') everyone
          in ((sim', roles'), wrong ++ [ (c, result, seen) | (result, seen) /= (expected, replicate 3 (Map.toList roles')) ])
    in snd (foldl' step ((start, Map.fromList [("Alice", Founder), ("Bob", User), ("Carol", User)]), []) (take 6 changes)) === []

  it "get a list of observers they can verify after the moderator who signed it lost that role" $ do
    let demoted = changed [Change alice carol Moderator, Change carol bob Observer, Change carol bob User, Change alice carol User] start
        later = answering join (Time.seconds 40) (command alice (void (Group.inviteFriend 0 (realKey dave demoted))) demoted)
        list a = fmap crVersion . snd . Group.grSanctions =<< groupOf a later
    map list (dave : everyone) `shouldBe` replicate 4 (Just 4)

  -- Carol can make several changes before she hears that she lost the role.
  it "agree on the roles after a moderator made changes while losing that role" $
    forM_ [1 .. 3] $ \seed -> do
      let moderator = changed [Change alice carol Moderator] (room seed clear [bob, carol])
          demoted = snd $ change (Change alice carol Observer) moderator
          crossed = foldl' (\sim role -> runFor 0 . snd $ change (Change carol bob role) sim) demoted
      forM_ [[Observer], [Observer, User, Observer]] $ \changes ->
        map (members (runFor (Time.seconds 40) (crossed changes))) everyone
          `shouldBe` replicate 3 [("Alice", Founder), ("Bob", User), ("Carol", Observer)]

  -- Bob signs a list with an invalid entry from Carol.
  it "agree on the roles after a moderator signed a change by one who had lost that role" $ do
    let guests = [bob, carol, dave, erin]
        moderators = changed [Change alice bob Moderator, Change alice carol Moderator] (room 1 clear guests)
        away gone sim = foldl' (\s a -> setUdpCut alice a gone s) sim guests
        unheard = changed [Change alice carol User, Change carol dave Observer, Change bob erin Observer] (away True moderators)
        seen = map (members (runFor (Time.seconds 60) (away False unheard))) (alice : guests)
    seen `shouldBe` replicate 5 [("Alice", Founder), ("Bob", Moderator), ("Carol", User), ("Dave", User), ("Erin", User)]

  -- Both lists have a valid signature. The one of an empty list doesn't cover
  -- the version.
  it "don't take old lists of observers from other members" $ do
    let observed = changed [Change alice bob Observer] start
        pardoned = changed [Change alice bob User] observed
        listIn sim = fromJust <$> Group.grSanctions (fromJust (groupOf carol sim))
        keyOf a = Group.selfEncPk (fromJust (groupOf a start))
        sends (sanctions, creds) = runFor (Time.seconds 30)
          . command carol (mapM_ (\a -> Group.sendLossless 0 (keyOf a) gpSanctionsList (packSanctionsList sanctions creds)) [alice, bob])
        empty = (\creds -> creds { crVersion = 99 }) <$> listIn start
    map (members (sends empty observed)) everyone `shouldBe` replicate 3 [("Alice", Founder), ("Bob", Observer), ("Carol", User)]
    map (members (sends (listIn observed) pardoned)) everyone `shouldBe` replicate 3 [("Alice", Founder), ("Bob", User), ("Carol", User)]

  -- Carol invites Dave. She answers him with an empty list that has a huge version. The
  -- founder signed one like that when he pardoned Bob.
  it "don't take such a list when they join" $ do
    let pardoned = changed [Change alice bob Observer, Change alice bob User] start
        forged (_, creds) = ([], (\c -> c { crVersion = maxBound - 1 }) <$> creds)
        friendly = runFor (Time.seconds 5) . command carol (Group.modifyGroup 0 (\gr -> gr { Group.grSanctions = forged (Group.grSanctions gr) })) $
          foldl' introduce pardoned [(carol, dave), (dave, carol)]
        joined = answering join (Time.seconds 20) (command carol (void (Group.inviteFriend 0 (realKey dave friendly))) friendly)
        muted = changed [Change alice bob Observer] joined
    members joined dave `shouldBe` [("Alice", Founder), ("Bob", User), ("Carol", User), ("Dave", User)]
    members muted dave `shouldBe` [("Alice", Founder), ("Bob", Observer), ("Carol", User), ("Dave", User)]

  it "don't have the founder on the list of observers after he changes the topic or the moderators" $ do
    let ranked = changed [Change alice bob Moderator, Change bob carol Observer] start
        groupAt a = fromJust (groupOf a ranked)
        keyOf = Group.selfEncPk . groupAt
        bobs = extSign (Group.grSelf (groupAt bob))
        (sanctions, creds) = fromJust <$> Group.grSanctions (groupAt bob)
        list = sanctions ++ [makeSanction bobs sanctionTimeSet (keyOf alice)]
        signed = packSanctionsList list (makeCreds bobs list (crVersion creds + 1))
        tells who = runFor (Time.seconds 2) . command bob (forM_ who (\a -> Group.sendLossless 0 (keyOf a) gpSanctionsList signed))
        listed = tells [alice, carol] ranked
        after act = [ snTarget <$> fst (Group.grSanctions (fromJust (groupOf a (runFor (Time.seconds 2) (act listed))))) | a <- [alice, carol] ]
    after id `shouldBe` replicate 2 [keyOf carol, keyOf alice]
    after (command alice (void (Group.setTopic 0 "Cats"))) `shouldBe` replicate 2 [keyOf carol]
    after (command alice (void (Group.setTopicLock 0 False))) `shouldBe` replicate 2 [keyOf carol]
    after (changed [Change alice bob User]) `shouldBe` replicate 2 [keyOf carol]
    -- Alice doesn't know that she is on the list.
    let unlocked = runFor (Time.seconds 2) (command alice (void (Group.setTopicLock 0 False)) ranked)
        unheard = runFor (Time.seconds 2) (command alice (void (Group.setTopic 0 "Cats")) (tells [carol] unlocked))
    [ tiTopic . fst <$> (Group.grTopic =<< groupOf a unheard) | a <- everyone ] `shouldBe` replicate 3 (Just "Cats")

  -- Bob missed the new topic and sends the one that he still has. Carol set the new one. The
  -- founder signs it again when she loses the right to do that.
  it "don't go back to an old topic, also after the founder signed the new one again" $ do
    let four = [alice, bob, carol, dave]
        unlocked = runFor (Time.seconds 2) (command alice (void (Group.setTopicLock 0 False)) (room 1 clear (drop 1 four)))
        set a topic = runFor (Time.seconds 2) . command a (void (Group.setTopic 0 topic))
        topicOf sim a = fromJust (Group.grTopic =<< groupOf a sim)
        keyOf a = Group.selfEncPk (fromJust (groupOf a unlocked))
        old = set bob "Cats" unlocked
        new = set carol "Dogs" old
        again = changed [Change alice carol Observer] new
        late = runFor (Time.seconds 2) . command bob (forM_ [alice, carol, dave] (\a -> Group.sendLossless 0 (keyOf a) gpTopic (snd (topicOf old bob))))
    snd (topicOf again alice) `shouldNotBe` snd (topicOf new alice)
    [ map (tiTopic . fst . topicOf (late sim)) four | sim <- [new, again] ] `shouldBe` replicate 2 (replicate 4 "Dogs")

  -- Send these packets directly, because our own API refuses to.
  it "only take what the role of the sender allows" $ do
    let ranked = changed [Change alice bob Moderator, Change alice dave Observer] (room 1 clear (drop 1 crew))
        groupAt a = fromJust (groupOf a ranked)
        self = Group.grSelf . groupAt
        text = BS.pack [0, 0, 0, 1] <> "Hi"
        (sanctions, creds) = fromJust <$> Group.grSanctions (groupAt alice)
        observer a =
          let sanction = makeSanction (extSign (self a)) sanctionTimeSet (extEncPk (self erin))
          in BS.pack [bcSetObserver, 1] <> keyBytes (extEncPk (self erin)) <> extSigPk (self erin) <> snPacked sanction
               <> packCreds (makeCreds (extSign (self a)) (sanctions ++ [sanction]) (crVersion creds + 1))
        message _ = (gpBroadcast, BS.cons bcPlainMessage text)
        others a = filter (/= a) crew
        takes sim packet = [ name a | a <- crew, any (\b -> not (null (said b sim (sent a)))) (others a) ]
          where
            sent a = let (ty, bytes) = packet a in
              runFor (Time.seconds 2) (command a (forM_ (others a) (\b -> Group.sendLossless 0 (extEncPk (self b)) ty bytes)) sim)
        voiced v = runFor (Time.seconds 2) (command alice (void (Group.setVoice 0 v)) ranked)
    takes ranked message `shouldBe` ["Alice", "Bob", "Carol", "Erin"]
    takes ranked (const (gpBroadcast, BS.pack [bcPrivateMessage, 0] <> text)) `shouldBe` ["Alice", "Bob", "Carol", "Erin"]
    map ((`takes` message) . voiced) [VoiceModerators, VoiceFounder] `shouldBe` [["Alice", "Bob"], ["Alice"]]
    takes ranked (\a -> (gpTopic, signTopic (extSign (self a)) (TopicInfo 9 "Mine" (extSigPk (self a))))) `shouldBe` ["Alice", "Bob"]
    takes ranked (const (gpBroadcast, BS.cons bcKickPeer (keyBytes (extEncPk (self erin))))) `shouldBe` ["Alice", "Bob"]
    takes ranked (\a -> (gpBroadcast, observer a)) `shouldBe` ["Alice", "Bob"]
    takes ranked (const (gpBroadcast, BS.pack [bcSetMod, 1] <> extSigPk (self erin))) `shouldBe` ["Alice"]

  -- Cut off Dave right after joining.
  it "find the group again after losing their only contact while joining" $ do
    let invited = snd . doing alice (Group.inviteFriend 0 (realKey dave empty)) $ empty
        empty = room 1 clear []
        joined sim = not (null [ () | GroupSelfJoin _ <- said dave empty sim ])
        cut = setUdpCut alice dave
        alone = runFor (Time.seconds 15) . cut True $ until joined (answering join (Time.milliseconds 5)) invited
        back = runFor (Time.seconds 40) (cut False alone)
    members alone dave `shouldBe` [("Dave", User)]
    map (members back) [alice, dave] `shouldBe` replicate 2 [("Alice", Founder), ("Dave", User)]

  -- toxcore doesn't answer if we ask our friends about the group. Without our friend,
  -- we also get no answer here.
  it "try again if the connection breaks before they are in" $ do
    let invited = snd . doing alice (Group.inviteFriend 0 (realKey dave empty)) $ empty
        empty = room 1 clear []
        shook sim = or [ Group.peerHandshaked p | Just gr <- [groupOf dave sim], p <- Map.elems (Group.grPeers gr) ]
        early = until shook (answering join (Time.milliseconds 5)) invited
        alone = runFor (Time.seconds 20) . command dave (void (Messenger.deleteFriend (realKey alice empty))) . runFor (Time.milliseconds 1) $
          setUdpCut alice dave True early
        back = runFor (Time.seconds 60) (setUdpCut alice dave False alone)
    maybe True Group.isSynced (groupOf dave early) `shouldBe` False
    map (members back) [alice, dave] `shouldBe` replicate 2 [("Alice", Founder), ("Dave", User)]

  -- Nobody is alone during the outage.
  it "find each other again after an outage between two places" $ do
    let together = runFor (Time.seconds 1) (command alice (changePassword "secret") (room 1 clear [bob, carol, dave]))
        cut c sim = foldl' (\s (a, b) -> setUdpCut a b c s) sim [ (a, b) | a <- [alice, bob], b <- [carol, dave] ]
        apart = runFor (Time.seconds 120) (cut True together)
        count sim = map (length . members sim) [alice, bob, carol, dave]
    map count [together, apart, runFor (Time.seconds 40) (cut False apart)] `shouldBe` [[4, 4, 4, 4], [2, 2, 2, 2], [4, 4, 4, 4]]
    -- Later, they only look for each other now and then. They can also ask their
    -- friends, because all addresses can have changed.
    let keys = [ Group.selfEncPk gr | a <- [alice, bob, carol, dave], Just gr <- [groupOf a together] ]
        later addr sim (a, gone) = command a (do
          mapM_ (\pk -> Group.deletePeer 0 pk Group.ExitTimeout "") gone
          Group.modifyGroup 0 $ \gr -> gr
            { Group.grLost = []
            , Group.grSavedPeers = [ PG.SavedPeer (addr old) Nothing pk | PG.SavedPeer old _ pk <- Group.grSavedPeers gr ]
            , Group.grPeersLoaded = Just (Time.fromSeconds 0) }) sim
        split addr = foldl' (later addr) together [ (a, gone) | (as, gone) <- [([alice, bob], drop 2 keys), ([carol, dave], take 2 keys)], a <- as ]
        lonely = foldl' (\sim a -> command alice (void (Messenger.deleteFriend (realKey a sim))) sim) (split id) [bob, carol, dave]
        moved = split (const (Just (at 99)))
    [ map count [runFor (Time.seconds 1) sim, runFor (Time.seconds 40) sim] | sim <- [lonely, moved] ]
      `shouldBe` replicate 2 [[2, 2, 2, 2], [4, 4, 4, 4]]

  -- Carol used the group ID to join. She doesn't know about the change.
  it "come back to a group that became private while they were away" $ do
    let public = runFor (Time.seconds 2) (command alice (void (Group.setPrivacy 0 False)) (command carol byId start))
        byId = Group.modifyGroup 0 $ \gr -> gr { Group.grJoinType = joinPublic }
        gone = runFor (Time.seconds 70) (setDown carol True public)
        closed = runFor (Time.seconds 1) (command alice (void (Group.setPrivacy 0 True)) gone)
        -- Carol has to find the others. They aren't her friends.
        alone = runFor (Time.seconds 13) (command bob forgets (command alice (forgets >> void (Messenger.deleteFriend (realKey carol start))) closed))
        forgets = Group.modifyGroup 0 $ \gr -> gr { Group.grLost = [] }
    map (length . members (runFor (Time.seconds 30) (setDown carol False alone))) everyone `shouldBe` replicate 3 3

  -- We only ping every 12 seconds, so we try two different times. Bob can also get
  -- a new address.
  it "all stay during an outage of 40 seconds" $ do
    let SocketAddress host _ = at 99
        moved = setNat bob (Nat host SamePort FromAddressesSentTo (Time.seconds 60))
        outage change' second = runFor (Time.seconds 30) . setDown bob False . change' . runFor (Time.seconds 40) . setDown bob True
          $ runFor (Time.seconds second) start
        exits sim = [ name a | a <- everyone, GroupPeerExit {} <- said a start sim ]
    map exits [outage id 0, outage moved 0, outage moved 6] `shouldBe` replicate 3 []

  -- The next regular attempt would be 65 seconds after the first one.
  it "get their messages right after an outage of 40 seconds" $ do
    let says a = command a . void $ Group.sendMessage 0 MessageNormal "hello"
        outage = runFor (Time.seconds 5) . setSilent bob False . runFor (Time.seconds 40) . says alice . says bob $ setSilent bob True start
    map (\a -> length [ () | GroupMessage {} <- said a start outage ]) everyone `shouldBe` [1, 1, 2]
