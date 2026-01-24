{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.GroupFeaturesSpec (spec) where

import           Control.Monad                    (forM_, replicateM,
                                                   replicateM_, void)
import           Control.Monad.Random             (evalRand)
import qualified Crypto.Saltine.Class             as Sodium
import qualified Data.Binary                      as Binary
import           Data.ByteString                  (ByteString)
import qualified Data.ByteString                  as BS
import           Data.Either                      (isRight)
import           Data.List                        (foldl', nub, sort)
import qualified Data.Map                         as Map
import           Data.Maybe                       (fromJust, isJust, mapMaybe)
import           System.Random                    (mkStdGen)
import           Test.Hspec

import           Tox.Application.Friends
import           Tox.Application.Node             (Event (..), Setup (..))
import qualified Tox.Application.Save             as Save
import           Tox.Application.State            (App, GlobalState (..), gets)
import qualified Tox.Chat.GroupChat               as Group
import           Tox.Chat.GroupChat               (GroupSendError (..),
                                                   ModError (..),
                                                   Moderation (..), Role (..),
                                                   Voice (..))
import           Tox.Chat.GroupChatPackets        (Handshake (..), extEncPk,
                                                   extSigPk, friendInviteMarker,
                                                   gpPeerInfoResponse,
                                                   handshakeRequest,
                                                   handshakeResponse,
                                                   inviteAccepted, inviteProbe,
                                                   joinPrivate, packPeerInfo,
                                                   packProbe,
                                                   packetIdGroupInvite,
                                                   probeNonceLength,
                                                   requestPeerInfoExchange,
                                                   syncPeers, tiTopic)
import           Tox.Core.MessageType             (MessageType (..))
import qualified Tox.Core.Time                    as Time
import           Tox.Crypto.Core.Key              (PublicKey)
import qualified Tox.Crypto.Core.KeyPair          as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes (newKeyPair)
import qualified Tox.Messenger                    as Messenger
import           Tox.Network.Core.SocketAddress   (SocketAddress)
import qualified Tox.Persistence                  as P
import qualified Tox.Persistence.Groups           as PG
import qualified Tox.Session.Connection           as Connection
import           Tox.Simulator
import           Tox.Transport.SecureSession      (HandshakeMode (..))

clear, lossy :: Link
clear = Link (Time.milliseconds 20) 0 0
lossy = Link (Time.milliseconds 20) (Time.milliseconds 30) 0.1

-- | Get the names of all members known to a node.
members :: SocketAddress -> Sim -> [ByteString]
members a = maybe [] (\gr -> sort (Group.grNick gr : map Group.peerNick (Group.confirmedPeers gr))) . groupOf a

-- | Make API calls and let each of them arrive before the next one.
calls :: SocketAddress -> [App ()] -> Sim -> Sim
calls a acts sim = foldl' (\s act -> runFor (Time.seconds 2) (command a act s)) sim acts

-- | Restart a node. It gets the group back and only knows this friend.
restarted :: (PG.Group -> PG.Group) -> SocketAddress -> SocketAddress -> Sim -> Sim
restarted load a friend sim = restored load sim a friend sim

-- | Restart a node with the group from an earlier state.
restored :: (PG.Group -> PG.Group) -> Sim -> SocketAddress -> SocketAddress -> Sim -> Sim
restored load old a friend sim = command a (mapM_ (Group.restore . Save.profileGroups) saved) (introduce again (a, friend))
  where
    file = Binary.encode (peekAt a (gets (Save.toSaveData . Save.profileOf (const 0))) old)
    saved = Save.fromSaveData . changed $ Binary.decode file
    changed (P.SaveData sections) = P.SaveData
      [ case s of { P.SectionGroups (PG.Groups gs) -> P.SectionGroups (PG.Groups (map load gs)); _ -> s } | s <- sections ]
    keys = peekAt a (gets (Connection.ourRealKeys . connManager)) sim
    again = addNodeWith (Setup True False False NoiseAndLegacy) keys a sim

-- | Events of a group. These name the members instead of using peer numbers.
data News
  = Says ByteString MessageType ByteString
  | Whispers ByteString MessageType ByteString
  | Sends ByteString ByteString
  | SendsMe ByteString ByteString
  | Renames ByteString ByteString
  | Status ByteString Int
  | Topic (Maybe ByteString) ByteString
  | Exit ByteString Group.ExitType ByteString
  | Moderates (Maybe ByteString) (Maybe ByteString) Moderation
  | Setting String
  deriving (Eq, Show)

news :: SocketAddress -> Sim -> Sim -> [News]
news a before = mapMaybe (\case
  GroupMessage 0 n ty text _        -> Just (Says (name n) ty text)
  GroupPrivateMessage 0 n ty text _ -> Just (Whispers (name n) ty text)
  GroupCustomPacket 0 n bytes       -> Just (Sends (name n) bytes)
  GroupCustomPrivatePacket 0 n bytes -> Just (SendsMe (name n) bytes)
  GroupPeerName 0 n new             -> Just (Renames (name n) new)
  GroupPeerStatus 0 n status        -> Just (Status (name n) (fromIntegral status))
  GroupTopic 0 n text               -> Just (Topic (name <$> n) text)
  GroupPeerExit 0 n how _ part      -> Just (Exit (name n) how part)
  GroupModeration 0 by who what     -> Just (Moderates (name <$> by) (name <$> who) what)
  GroupPassword 0 text              -> Just (Setting ("password " ++ show text))
  GroupPeerLimit 0 n                -> Just (Setting ("limit " ++ show n))
  GroupVoiceState 0 v               -> Just (Setting ("voice " ++ show v))
  GroupTopicLock 0 locked           -> Just (Setting ("topic lock " ++ show locked))
  GroupPrivacy 0 private            -> Just (Setting ("private " ++ show private))
  _                                 -> Nothing) . said a before
  where
    name n = Map.findWithDefault "?" n names
    names = Map.fromList [ (Group.peerId p, Group.peerNick p) | p <- maybe [] Group.confirmedPeers (groupOf a before) ]

spec :: Spec
spec = describe "Groups" $ do
  let start = room 1 clear [bob, carol]
      ask a act sim = fst (doing a act sim)

  it "carry messages, packets, names, statuses and topics" $ do
    let long = BS.pack (take 1372 (cycle [0 ..]))
        toBob = numberOf bob alice start
        sim = calls alice
          [ void $ Group.sendMessage 0 MessageNormal "Hello", void $ Group.sendMessage 0 MessageAction "waves", void $ Group.sendMessage 0 MessageNormal long
          , void $ Group.sendPrivateMessage 0 toBob MessageNormal long, void $ Group.sendPrivateMessage 0 toBob MessageAction "winks"
          , void $ Group.sendCustomPacket 0 Nothing True "all", void $ Group.sendCustomPacket 0 Nothing False "lossy"
          , void $ Group.sendCustomPacket 0 (Just toBob) True "one", void $ Group.sendCustomPacket 0 (Just toBob) False "lossy one"
          , void $ Group.setNick 0 "Alicia", void $ Group.setStatus 0 2, void $ Group.setTopic 0 "Plans" ] start
        toAll = [Says "Alice" MessageNormal "Hello", Says "Alice" MessageAction "waves", Says "Alice" MessageNormal long]
        toOne = [Whispers "Alice" MessageNormal long, Whispers "Alice" MessageAction "winks"]
        after' = [Renames "Alice" "Alicia", Status "Alice" 2, Topic (Just "Alice") "Plans"]
    news bob start sim `shouldBe` toAll ++ toOne ++ [Sends "Alice" "all", Sends "Alice" "lossy", SendsMe "Alice" "one", SendsMe "Alice" "lossy one"] ++ after'
    news carol start sim `shouldBe` toAll ++ [Sends "Alice" "all", Sends "Alice" "lossy"] ++ after'

  -- Dave doesn't have the peer info of the others yet.
  it "carry a status that a member sets as soon as it joined" $ do
    let away a = \case
          GroupSelfJoin g | a == dave -> void (Group.setStatus g 1)
          event                       -> join a event
        joined = answering away (Time.seconds 5) (command alice (void (Group.inviteFriend 0 (realKey dave start))) start)
        status a = [ Group.peerStatus p | Just gr <- [groupOf a joined], p <- Group.confirmedPeers gr, Group.peerNick p == "Dave" ]
    map status [alice, bob, carol] `shouldBe` replicate 3 [1]

  -- Many packets get lost here. Alice says hello when she hears of Bob.
  it "hear what somebody says as soon as they join" $ do
    let empty = room 1 (Link (Time.milliseconds 10) (Time.milliseconds 80) 0.25) []
        greet a = \case
          GroupPeerJoin g _ _ -> void (Group.sendMessage g MessageNormal "hello")
          event               -> join a event
        joined = answering greet (Time.seconds 23) (command alice (void (Group.inviteFriend 0 (realKey bob empty))) empty)
    [ text | (_, GroupMessage _ _ _ text _) <- eventsOf bob joined ] `shouldBe` ["hello"]

  -- Bob changes the topic at the same moment. The packets arrive in a different
  -- order at each member.
  it "agree on the topic after the founder demotes a moderator or unlocks the topic" $ do
    let four = room 1 (Link (Time.milliseconds 20) (Time.milliseconds 80) 0) [bob, carol, dave]
        ready = calls alice [void $ Group.setRole 0 (numberOf bob alice four) Moderator, void $ Group.setTopic 0 "Plans"] four
        crossed act = runFor (Time.seconds 40) (command alice act (command bob (void (Group.setTopic 0 "Mine")) ready))
        topics sim = [ fst <$> (Group.grTopic =<< groupOf a sim) | a <- [alice, bob, carol, dave] ]
    [ length (nub (topics (crossed act))) | act <- [void $ Group.setRole 0 (numberOf bob alice ready) User, void $ Group.setTopicLock 0 False] ]
      `shouldBe` [1, 1]

  it "carry messages once and in order when packets get lost" $ do
    let from = room 2 lossy [bob, carol]
        texts = [ BS.pack [n] | n <- [1 .. 40] ]
        sim = runFor (Time.seconds 20) (foldl' (\s t -> runFor (Time.milliseconds 50) (command bob (void (Group.sendMessage 0 MessageNormal t)) s)) from texts)
    forM_ [alice, carol] $ \a -> [ text | Says "Bob" _ text <- news a from sim ] `shouldBe` texts

  it "only take what a member has room for" $ do
    let toBob = numberOf bob alice start
        ways = [ void <$> Group.sendMessage 0 MessageNormal "hello", void <$> Group.sendPrivateMessage 0 toBob MessageNormal "hello"
               , Group.sendCustomPacket 0 Nothing True "hello", Group.sendCustomPacket 0 (Just toBob) True "hello" ]
        trySends send = span isRight (ask alice (replicateM 3000 send) start)
    [ (length taken, nub refused) | (taken, refused) <- map trySends ways ] `shouldBe` replicate 4 (2047, [Left GroupSendQueueFull])
    -- Lossy packets don't wait.
    nub (snd (trySends (Group.sendCustomPacket 0 Nothing False "hello"))) `shouldBe` []

  it "carry many messages soon when packets get lost, also long ones" $ do
    let from = room 2 (Link (Time.milliseconds 20) 0 0.05) [bob, carol]
        short = [ BS.pack [1, n] | n <- [1 .. 150] ]
        long = [ BS.pack (2 : n : replicate 1200 0) | n <- [1 .. 30] ]
        said seconds texts = runFor (Time.seconds seconds) (command bob (mapM_ (void . Group.sendMessage 0 MessageNormal) texts) from)
        heard seconds texts = [ [ text | Says "Bob" _ text <- news a from (said seconds texts) ] == texts | a <- [alice, carol] ]
    (heard 3 short, heard 3 long) `shouldBe` ([True, True], [True, True])

  it "give each member the rights of its role" $ do
    let withObserver = calls alice [void $ Group.setRole 0 (numberOf carol alice start) Observer] start
        speak = either Just (const Nothing) <$> Group.sendMessage 0 MessageNormal "Hi"
        voices v = calls alice [void $ Group.setVoice 0 v, void $ Group.setRole 0 (numberOf bob alice start) Moderator] start
        locked on = calls alice [void $ Group.setTopicLock 0 on] start
        kicks a b sim = ask a (Group.kickPeer 0 (numberOf b a sim)) sim
    map (\a -> ask a speak withObserver) [alice, bob, carol] `shouldBe` [Nothing, Nothing, Just GroupSendNoVoice]
    [ map (\a -> ask a speak (voices v)) [alice, bob, carol] | v <- [VoiceAll, VoiceModerators, VoiceFounder] ]
      `shouldBe` [ [Nothing, Nothing, Nothing], [Nothing, Nothing, Just GroupSendNoVoice], [Nothing, Just GroupSendNoVoice, Just GroupSendNoVoice] ]
    [ map (\a -> ask a (Group.setTopic 0 "Mine") (locked on)) [alice, bob] | on <- [True, False] ] `shouldBe` [[True, False], [True, True]]
    ask carol (Group.setTopic 0 "Mine") (calls alice [void $ Group.setTopicLock 0 False] withObserver) `shouldBe` False
    [ kicks a b start | (a, b) <- [(bob, carol), (bob, alice)] ] `shouldBe` replicate 2 (Left ModNotAllowed)
    [ kicks a b (voices VoiceAll) | (a, b) <- [(bob, carol), (bob, alice)] ] `shouldBe` [Right (), Left ModNotAllowed]
    map (\a -> ask a (Group.setPassword 0 "secret") (voices VoiceAll)) [alice, bob, carol]
      `shouldBe` [Right (), Left Group.PasswordNotAllowed, Left Group.PasswordNotAllowed]

  it "tell everyone about the settings of the founder" $ do
    let sim = calls alice
          [ changePassword "secret", void $ Group.setPeerLimit 0 5, void $ Group.setVoice 0 VoiceFounder
          , void $ Group.setTopicLock 0 False, void $ Group.setPrivacy 0 False, void $ Group.setPrivacy 0 True ] start
        settings = map Setting ["password \"secret\"", "limit 5", "voice VoiceFounder", "topic lock False", "private False", "private True"]
    map (\a -> filter isSetting (news a start sim)) [bob, carol] `shouldBe` [settings, settings]

  it "let in only those who know the password while there's room" $ do
    let knock password sim = answering (\a e -> case e of
          GroupInvite pk invite _ | a == dave -> void (Group.acceptInvite pk invite "Dave" password)
          _                                   -> pure ()) (Time.seconds 40) (command alice (void (Group.inviteFriend 0 (realKey dave sim))) sim)
        secret = calls alice [changePassword "secret"] start
        full = calls alice [void $ Group.setPeerLimit 0 3] start
        fails sim = [ r | GroupJoinFail 0 r <- said dave start sim ]
    map (`members` knock "secret" secret) [alice, bob, carol, dave] `shouldBe` replicate 4 ["Alice", "Bob", "Carol", "Dave"]
    [ (members alice sim, take 1 (fails sim)) | sim <- [knock "wrong" secret, knock "" secret, knock "" full] ]
      `shouldBe` [ (["Alice", "Bob", "Carol"], [r]) | r <- [Group.JoinFailBadPassword, Group.JoinFailBadPassword, Group.JoinFailFull] ]

  -- Dave answers an invite after some time. Erin answers one that Dave got.
  it "remember their invites until somebody answers them" $ do
    let locked = calls alice [changePassword "secret"] (room 1 clear [])
        invite who = void . Group.inviteFriend 0 $ realKey who locked
        invited = calls alice [invite dave >> replicateM_ 12 (invite carol)] locked
        bytes = mconcat [ invite' | GroupInvite _ invite' _ <- said dave locked invited ]
        answer who password sim = runFor (Time.seconds 20) $
          command who (void (Group.acceptInvite (realKey alice sim) bytes "Guest" password)) sim
        again = restarted id alice dave
        left = calls dave [void $ Group.leave 0 ""]
        once = answer dave "secret" (again invited)
        -- Alice restarts after Dave accepted the invite. He isn't in the group yet.
        cut = runFor (Time.seconds 70) . setDown dave True . runFor (Time.milliseconds 30) $
          command dave (void (Group.acceptInvite (realKey alice invited) bytes "Guest" "secret")) invited
        late = runFor (Time.seconds 30) (restarted id dave alice (again cut))
        twice = answer dave "secret" (left once)
        deleted = again (calls alice [forgets (realKey dave locked)] invited)
        forgets friend = void (Messenger.deleteFriend friend) >> Group.forgetInvites friend
    map (members alice) [answer dave "secret" invited, once, late] `shouldBe` replicate 3 ["Alice", "Guest"]
    map (members alice) [answer dave "wrong" (again invited), answer erin "secret" (introduce (again invited) (alice, erin)), twice, answer dave "secret" deleted]
      `shouldBe` replicate 4 ["Alice"]

  -- Erin is a friend of Alice and knows the Chat ID. Bob made a probe for her and one for
  -- Alice, and she sends both.
  it "only tell members and invited friends who they are" $ do
    let chatId = Group.grChatId (fromJust (groupOf alice start))
        knows = calls erin [void $ Group.joinPublicGroup chatId "Erin" ""] start
        keysOf a = Group.grSelf (fromJust (groupOf a knows))
        probe self for from = packets from alice
          [BS.pack [packetIdGroupInvite, friendInviteMarker, inviteProbe] <> packProbe self chatId (realKey for start) (BS.replicate probeNonceLength 7)]
        told self for = maybe False (any (isJust . Group.peerFriend) . Group.grPeers) . groupOf erin . runFor (Time.seconds 1) . probe self for erin
        public = calls alice [void $ Group.setPrivacy 0 False] knows
        kicked = calls alice [void $ Group.kickPeer 0 (numberOf bob alice knows)] knows
        gone = calls alice [void $ Group.disconnect 0] knows
        invited = runFor (Time.seconds 1) . probe (keysOf erin) alice dave $ calls alice [void $ Group.inviteFriend 0 (realKey dave start)] start
    [ told (keysOf a) for sim | (a, for) <- [(bob, alice), (bob, erin), (erin, alice)], sim <- [knows, public, kicked, gone] ]
      `shouldBe` [True, True, False, False] ++ replicate 8 False
    fmap (\gr -> (Group.grInvites gr, Group.grAccepted gr)) (groupOf alice invited) `shouldBe` Just ([], [extEncPk (keysOf erin)])

  -- The members can't know her yet.
  it "don't hear from friends who just join them by their ID" $ do
    let chatId = Group.grChatId (fromJust (groupOf alice start))
        joining = runFor (Time.seconds 60) (calls erin [void $ Group.joinPublicGroup chatId "Erin" ""] start)
    (Group.grLastProbe <$> groupOf erin joining) `shouldBe` Just Nothing

  -- Alice loses her network. Bob is also a friend of Dave, but doesn't know the
  -- invite.
  it "let a friend in if the one who invited them was away for a moment" $ do
    let met = runFor (Time.seconds 14) (foldl' introduce (room 1 clear [bob]) [(bob, dave), (dave, bob)])
        invited = calls alice [void $ Group.inviteFriend 0 (realKey dave met)] met
        accept = sequence_ [ void $ Group.acceptInvite pk bytes "Dave" "" | GroupInvite pk bytes _ <- said dave met invited ]
        gone = runFor (Time.seconds 20) (command dave accept (setDown alice True invited))
        back = runFor (Time.seconds 20) (setDown alice False gone)
    ([ r | GroupJoinFail 0 r <- said dave invited back ], map (`members` back) [alice, bob, dave])
      `shouldBe` ([], replicate 3 ["Alice", "Bob", "Dave"])

  -- Anyone who knows the Chat ID can connect to members of a public group.
  it "don't tell the password to someone who doesn't know it" $ do
    let accept password _ = \case
          GroupInvite pk invite _ -> void (Group.acceptInvite pk invite "Guest" password)
          _                       -> pure ()
        meets password who sim = answering (accept password) (Time.seconds 10) (command alice (void (Group.inviteFriend 0 (realKey who sim))) sim)
        locked = calls alice [void $ Group.setPrivacy 0 False, changePassword "secret"] (room 1 clear [])
        stranger = meets "wrong" dave (meets "secret" bob locked)
        keyOf a = Group.selfEncPk (fromJust (groupOf a stranger))
        told = sends "secret" [bob] (keyOf dave)
        -- Ignore the rejection and connect like a member.
        introduced = command dave (do
          Group.modifyGroup 0 $ \gr -> gr { Group.grState = Group.Connecting }
          _ <- Group.addPeer 0 (keyOf bob) (Just bob) Nothing
          Group.modifyPeer 0 (keyOf bob) $ \p -> p { Group.peerPendingType = requestPeerInfoExchange }) stranger
        steps = take 200 (iterate (runFor (Time.milliseconds 5)) introduced)
        connected sim = or [ Group.peerHandshaked p | Just p <- [Map.lookup (keyOf dave) . Group.grPeers =<< groupOf bob sim] ]
    members bob stranger `shouldBe` ["Alice", "Guest"]
    (any connected steps, any told steps) `shouldBe` (True, False)

  -- The founder can't kick someone who is away, and has to change the password.
  it "don't tell a new password to someone who was away when it changed" $ do
    let away gone = runFor (Time.seconds 70) (foldl' (\s a -> setDown a True s) (calls alice [changePassword "old", void $ Group.setRole 0 (numberOf bob alice start) Moderator] start) gone)
        changed gone = calls alice [changePassword "new"] (away gone)
        key = Group.selfEncPk (fromJust (groupOf carol start))
        -- They look for missing members now and then.
        look a = command a (Group.modifyGroup 0 $ \gr -> gr { Group.grPeersLoaded = Just (Time.fromSeconds 0) })
        back = look alice . look bob . setDown carol False
    map (any (sends "new" [alice, bob] key) . states 60) [back (changed [carol]), restarted id bob alice (back (changed [carol]))]
      `shouldBe` replicate 2 False

  describe "with a new password" $ do
    -- With a moderator, the founder doesn't tell it to anybody who was away.
    let plain = calls alice [changePassword "old"] (room 1 clear [bob, carol, dave])
        four = calls alice [void $ Group.setRole 0 (numberOf bob alice plain) Moderator] plain
        change = calls alice [changePassword "new"]
        wait = runFor . Time.seconds
        cut as bs gone sim = foldl' (\s (a, b) -> setUdpCut a b gone s) sim [ (a, b) | a <- as, b <- bs ]
        -- A restart clears the events.
        fails a sim = [ r | (_, GroupJoinFail 0 r) <- eventsOf a sim ]
        password a sim = Group.passwordOf <$> groupOf a sim

    -- Bob missed the change. Only he answers at first.
    it "let a member back in after a restart, even if another one has the old password" $ do
      let missed = change (cut [bob] [alice, dave] True four)
          asking = wait 30 (restarted id carol alice (setDown dave True (setDown alice True missed)))
          back = wait 30 (setDown alice False asking)
      (fails carol back, password carol back, members carol back) `shouldBe` ([], Just "new", ["Alice", "Carol"])

    it "tell members that they have the old one" $ do
      let away = wait 5 (change (wait 70 (setDown carol True four)))
      [ (fails carol sim, password carol sim, members alice sim) | sim <-
        [ wait 40 (setDown carol False away)
        , wait 40 (restarted id carol alice away)
        -- Bob and Dave have the new one, but don't say so.
        , wait 30 (cut [alice] [carol] False (wait 110 (change (cut [alice] [carol] True four))))
        ] ] `shouldBe` replicate 3 ([Group.JoinFailBadPassword], Just "old", ["Alice", "Bob", "Dave"])

    -- Carol and Dave still accept each other. They only believe Alice, but don't
    -- have her as a friend.
    it "tell them also if several have the old one" $ do
      let halves = cut [alice, bob] [carol, dave]
          apart = change (wait 70 (halves True four))
          asking a sim = command a (do
            void $ Messenger.deleteFriend (realKey alice sim)
            Group.modifyGroup 0 $ \gr -> gr { Group.grPeersLoaded = Just (Time.fromSeconds 0) }) sim
          back = wait 40 (asking dave (asking carol (halves False apart)))
      [ (fails a back, password a back) | a <- [carol, dave] ] `shouldBe` replicate 2 ([Group.JoinFailBadPassword], Just "old")
      members alice back `shouldBe` ["Alice", "Bob"]

    -- Alice restores an old backup. She has no friends in the group.
    it "learn it from another member as the founder" $ do
      let two = calls alice [changePassword "old"] (room 1 clear [bob])
          back = wait 10 (restored id two alice erin (change two))
      (password alice back, map (`members` back) [alice, bob]) `shouldBe` (Just "new", replicate 2 ["Alice", "Bob"])

    -- Nobody knows Carol as a member. She is a friend of Alice, but could have been
    -- kicked.
    it "don't answer a friend that they don't know" $ do
      let key = Group.selfEncPk (fromJust (groupOf carol four))
          forgets a = command a (do
            void $ Group.deletePeer 0 key Group.ExitDisconnected ""
            Group.modifyGroup 0 $ \gr -> gr { Group.grSavedPeers = [], Group.grMembers = [] })
          unknown = wait 5 (forgets alice (forgets bob (forgets dave (setDown carol True four))))
          sims = map (wait 30 . restarted id carol alice) [unknown, change unknown]
      map (fails carol) sims `shouldBe` [[], []]
      map (any (isJust . Group.peerFriend) . Group.grPeers . fromJust . groupOf carol) sims `shouldBe` [False, False]
      map (members alice) sims `shouldBe` replicate 2 ["Alice", "Bob", "Dave"]

    -- Alice moved to another address. Bob and Carol find her as a friend.
    it "ask a friend about it as soon as that friend is online" $ do
      let away = change (wait 70 (cut [alice, dave] [bob, carol] True four))
          moved a = command a (Group.modifyGroup 0 $ \gr -> gr
            { Group.grSavedPeers = [ PG.SavedPeer (Just erin) Nothing pk | PG.SavedPeer _ _ pk <- Group.grSavedPeers gr ] })
          met = foldl' introduce (cut [alice] [bob, carol] False (moved bob (moved carol away))) (concat [ [(a, alice), (alice, a)] | a <- [bob, carol] ])
      map (`fails` wait 40 met) [bob, carol] `shouldBe` replicate 2 [Group.JoinFailBadPassword]

    -- Bob and Dave still know Carol. She contacts them again after a minute.
    it "don't tell it to a member who missed it" $ do
      let missed later = change (cut [alice] [carol] True (wait later four))
          key = Group.selfEncPk (fromJust (groupOf carol four))
      [ any (sends "new" [bob, dave] key) (states 90 (missed later)) | later <- [0, 4, 8] ] `shouldBe` replicate 3 False

    -- Alice is trying to reach Carol at that moment. At the end, only Alice has lost
    -- her. The others introduce her again.
    it "don't tell it to a member that they look for" $ do
      let key = Group.selfEncPk (fromJust (groupOf carol four))
          trying sim = maybe False (not . Group.peerHandshaked) (Map.lookup key . Group.grPeers =<< groupOf alice sim)
          lost = until trying (wait 1) (wait 50 (setDown carol True four))
          alone seconds = cut [alice] [carol] False (change (wait seconds (cut [alice] [carol] True four)))
      map (any (sends "new" [alice, bob, dave] key) . states 40) (map (setDown carol False . change) [lost, wait 2 lost] ++ map alone [60, 70])
        `shouldBe` replicate 4 False

    -- Alice tells Carol while Bob is away. The two have to show it to each other.
    it "find each other again without the founder" $ do
      let missed = change (wait 70 (setDown carol True plain))
          told = wait 20 (setDown carol False (wait 70 (setDown bob True missed)))
          met = wait 40 (setDown bob False (wait 70 (setDown alice True (setDown dave True told))))
      (password carol told, members bob met, members carol met) `shouldBe` (Just "new", ["Bob", "Carol"], ["Bob", "Carol"])

    -- Alice is away, so nobody can tell Carol and Dave.
    it "let a member in who enters it, and tell her if it is wrong" $ do
      let missed = change (wait 70 (setDown carol True (setDown dave True plain)))
          alone = wait 60 (setDown carol False (setDown dave False (wait 70 (setDown alice True missed))))
          enters pw = wait 45 (command carol (void (Group.rejoin 0 "" pw)) alone)
      [ (fails carol sim, members bob sim) | sim <- [enters "new", enters "typo"] ]
        `shouldBe` [([], ["Bob", "Carol"]), ([Group.JoinFailBadPassword], ["Bob"])]

    -- Carol and Dave have the old one. She doesn't get any further with Bob than
    -- the handshake, but tries again and again. Dave leaves after a minute.
    it "don't show a member who has another one" $ do
      let missed = change (cut [alice] [carol, dave] True four)
          key = Group.selfEncPk (fromJust (groupOf bob four))
          meet = command carol $ do
            void $ Group.deletePeer 0 key Group.ExitTimeout ""
            void $ Group.addPeer 0 key (Just bob) Nothing
            Group.modifyPeer 0 key $ \p -> p { Group.peerPendingType = requestPeerInfoExchange }
      members bob (iterate (wait 20 . meet) missed !! 4) `shouldBe` ["Alice", "Bob"]

  -- We wait with our invite request until we get the password.
  it "let in someone who knows the password, even if we contact them first" $ do
    let locked = calls alice [void $ Group.setPrivacy 0 False, changePassword "secret"] start
        chatId = Group.grChatId (fromJust (groupOf alice locked))
        waiting = calls dave [void $ Group.joinPublicGroup chatId "Dave" "secret"] locked
        key = Group.selfEncPk (fromJust (groupOf dave waiting))
        met = runFor (Time.seconds 40) (command bob (void (Group.addPeer 0 key (Just dave) Nothing)) waiting)
    members dave waiting `shouldBe` ["Dave"]
    map (`members` met) [alice, bob, carol, dave] `shouldBe` replicate 4 ["Alice", "Bob", "Carol", "Dave"]

  it "tell the others when someone leaves or is kicked" $ do
    let left = calls carol [void $ Group.leave 0 "Bye"] start
        kicked = calls alice [void $ Group.kickPeer 0 (numberOf carol alice start)] start
        later = runFor (Time.seconds 60) kicked
    map (\a -> news a start left) [alice, bob] `shouldBe` replicate 2 [Exit "Carol" Group.ExitQuit "Bye"]
    news bob start kicked `shouldBe` [Moderates (Just "Alice") (Just "Carol") ModKick, Exit "Carol" Group.ExitKicked ""]
    let (moderation, exits) = splitAt 1 (news carol start kicked)
    moderation `shouldBe` [Moderates (Just "Alice") Nothing ModKick]
    exits `shouldMatchList` [ Exit a Group.ExitSelfDisconnected "" | a <- ["Alice", "Bob"] ]
    map (`members` later) [alice, bob, carol] `shouldBe` [["Alice", "Bob"], ["Alice", "Bob"], ["Carol"]]

  -- There is no topic lock. The founder decides, even if members think that they
  -- missed a change.
  it "take the last topic of the founder, even if it was the topic before" $ do
    let set topic seconds = runFor (Time.seconds seconds) . command alice (void (Group.setTopic 0 topic))
        topics old new = [ maybe "" (tiTopic . fst) (Group.grTopic =<< groupOf a sim) | a <- [alice, bob, carol] ]
          where sim = set old 150 . set old 1 . set new 5 . set old 120 $ calls alice [void $ Group.setTopicLock 0 False] start
    -- The second pair has the same checksum.
    [topics "cats" "dogs", topics "dogs" "cats", topics "aaaa" "zzzz"] `shouldBe` map (replicate 3) ["cats", "dogs", "aaaa"]

  describe "that someone was kicked from while cut off" $ do
    let four = room 1 clear [bob, carol, dave]
        wait = runFor . Time.seconds
        cut a bs gone sim = foldl' (\s b -> setUdpCut a b gone s) sim bs
        kick a b sim = calls a [void $ Group.kickPeer 0 (numberOf b a sim)] sim
        told since sim = or [ True | Moderates _ Nothing ModKick <- news carol since sim ]
        -- Alice has no network for some time. She kicks Carol at the start.
        alone seconds = wait 45 . cut alice [bob, carol] False . wait seconds . kick alice carol . cut alice [bob, carol] True
        outcome sim = (told start sim, map (`members` sim) [alice, bob, carol])

    -- After two minutes, only Bob still knows Carol. He introduces her again.
    it "tell them once they can" $
      map (outcome . (`alone` start)) [10, 120] `shouldBe` replicate 2 (True, [["Alice", "Bob"], ["Alice", "Bob"], ["Carol"]])

    -- She also stays when the group gets private again.
    it "let them come back if the group is public" $ do
      let private is = calls alice [void $ Group.setPrivacy 0 is]
          back = alone 120 (private False start)
          later = wait 30 (restarted id carol alice (private True back))
      map outcome [back, later] `shouldBe` replicate 2 (False, replicate 3 ["Alice", "Bob", "Carol"])

    -- Alice restarts while she is cut off. Nobody heard of the kick yet.
    it "also remember that after a restart" $
      outcome (wait 90 (cut alice [bob, carol] False (restarted id alice bob (wait 70 (kick alice carol (cut alice [bob, carol] True start))))))
        `shouldBe` (True, [["Alice", "Bob"], ["Alice", "Bob"], ["Carol"]])

    -- Clients only know members that joined.
    it "tell them when they come back" $ do
      let back = map snd . eventsOf carol . wait 10 . restarted id carol alice . wait 120 . kick alice carol $ setDown carol True start
          known = [ n | GroupPeerJoin 0 n _ <- back ]
      [ (maybe False (`elem` known) by, who) | GroupModeration 0 by who ModKick <- back ] `shouldBe` [(True, Nothing)]

    -- Alice looks for Bob and Dave, and asks her friend Carol. She is still in the
    -- group with Dave.
    it "don't bring them back when looking for others" $ do
      let kicked = wait 91 (kick alice carol (cut alice [carol, dave] True (setDown bob True four)))
          online = wait 14 (foldl' introduce (cut alice [carol] False kicked) [(alice, carol), (carol, alice)])
          probe = wait 1 . command alice (Group.probeFriend (realKey carol online))
          later = iterate probe online !! 30
      (told four later, map (`members` later) [alice, carol]) `shouldBe` (True, [["Alice"], ["Carol"]])

    -- Dave can't hear Bob, and introduces Carol to Alice again.
    it "only do this while the one who kicked them is a moderator" $ do
      let role r sim = calls alice [void $ Group.setRole 0 (numberOf bob alice sim) r] sim
          kicked = kick bob carol (cut bob [carol, dave] True (role Moderator four))
          later = wait 50 . cut bob [carol, dave] False . wait 70
          result sim = (told four sim, map (`members` sim) [alice, bob, dave, carol])
      map (result . later) [kicked, role User kicked] `shouldBe`
        [ (True, replicate 3 ["Alice", "Bob", "Dave"] ++ [["Carol"]])
        , (False, replicate 4 ["Alice", "Bob", "Carol", "Dave"]) ]

    -- Bob kicks Carol at the same moment. All members ignore him if she is a moderator.
    -- An observer leaves, because she can have lost that role before the kick.
    it "only do this if nobody made them a moderator" $ do
      let moderated = calls alice [void $ Group.setRole 0 (numberOf bob alice four) Moderator] four
          crossed role = command bob (void (Group.kickPeer 0 (numberOf carol bob moderated)))
            (command alice (void (Group.setRole 0 (numberOf carol alice moderated) role)) moderated)
      [ map (`members` sim) [alice, bob, dave] | role <- [Moderator, Observer], let sim = wait 100 (crossed role) ]
        `shouldBe` [replicate 3 ["Alice", "Bob", "Carol", "Dave"], replicate 3 ["Alice", "Bob", "Dave"]]

    -- A member on toxcore keeps its key, and comes back by itself here. Bob is a
    -- moderator.
    it "let them in again after a new invite from the founder" $ do
      let promoted = calls alice [void $ Group.setRole 0 (numberOf bob alice four) Moderator] four
          key = Sodium.encode (Group.selfEncPk (fromJust (groupOf carol four)))
          chatId = Group.grChatId (fromJust (groupOf alice four))
          accepts = packets carol alice [BS.pack [packetIdGroupInvite, friendInviteMarker, inviteAccepted] <> chatId <> key]
          invited = accepts . calls alice [void $ Group.inviteFriend 0 (realKey carol four)]
          back kicker later = wait 120 . calls carol [void $ Group.rejoin 0 "" ""] . invited . wait later $ kick kicker carol promoted
      [ map (`members` back kicker later) [alice, bob, carol, dave] | (kicker, later) <- [(alice, 100), (bob, 100), (bob, 2)] ]
        `shouldBe` replicate 3 (replicate 4 ["Alice", "Bob", "Carol", "Dave"])

    it "ask them again after a new invite" $ do
      let kicked = wait 5 (kick alice carol four)
          invited = answering join (Time.seconds 40) (command alice (void $ Group.inviteFriend 0 (realKey carol four)) kicked)
      length [ () | GroupInvite {} <- said carol kicked invited ] `shouldBe` 1
      map (`members` invited) [alice, bob, carol, dave] `shouldBe` replicate 4 ["Alice", "Bob", "Carol", "Dave"]

    -- This client ignores the kick. In the handshake, it sends a response instead
    -- of an acknowledgement.
    it "don't let them in again if their client is modified" $ do
      let self = Group.grSelf (fromJust (groupOf carol start))
          key = extEncPk self
          kicked = wait 60 (kick alice carol start)
          -- Any key does for this session.
          shake ty = void . Group.handleHandshake 0 (Just carol) key $
            Handshake ty (realKey carol start) (extSigPk self) requestPeerInfoExchange joinPrivate Nothing
          back = command alice (do
            shake handshakeRequest
            shake handshakeResponse
            void $ Group.dispatchLossless 0 key gpPeerInfoResponse (packPeerInfo "Carol" 0)) kicked
          later = wait 1 back
      (members alice later, Map.member key . Group.grPeers <$> groupOf alice later) `shouldBe` (["Alice", "Bob"], Just False)

    -- Alice just asked Carol for her peers. She normally asks again.
    it "don't tell them a new password" $ do
      let key = Group.selfEncPk (fromJust (groupOf carol start))
          asking = calls alice [void $ Group.sendSyncRequest 0 key syncPeers]
          locked = wait 15 (calls alice [changePassword "old"] start)
          apart = states 60 . calls alice [changePassword "new"] . kick alice carol . asking $ cut alice [carol] True locked
          back = states 60 (cut alice [carol] False (last apart))
      any (sends "new" [alice, bob] key) (apart ++ back) `shouldBe` False

  describe "that someone left while packets got lost" $ do
    let cut gone sim = foldl' (\s a -> setUdpCut a carol gone s) sim [alice, bob]
        left = runFor (Time.seconds 1) (command carol (void (Group.leave 0 "Bye")) (cut True start))
        waiting = peekAt carol (gets (Map.size . Group.leftGroups . groupChats))

    it "tell the others once they can" $ do
      let sim = runFor (Time.seconds 10) (cut False left)
      map (\a -> news a start sim) [alice, bob] `shouldBe` replicate 2 [Exit "Carol" Group.ExitQuit "Bye"]
      map waiting [left, sim] `shouldBe` [1, 0]

    it "forget about it if nobody answers" $
      waiting (runFor (Time.seconds 15) left) `shouldBe` 0

    it "let them come right back" $ do
      let back = answering join (Time.seconds 60) (command alice (void (Group.inviteFriend 0 (realKey carol start))) (cut False left))
      map (`members` back) [alice, bob, carol] `shouldBe` replicate 3 ["Alice", "Bob", "Carol"]

  it "take back a member after a restart, with its role" $
    forM_ [id, \g -> g { PG.groupSavedPeers = PG.SavedPeers [] }] $ \load -> do
      let before = calls alice [void $ Group.setRole 0 (numberOf bob alice start) Moderator, void $ Group.setTopic 0 "Plans"] start
          back = runFor (Time.seconds 60) (restarted load bob alice (runFor (Time.seconds 5) (setDown bob True before)))
          role a = (\gr -> Group.peerRole gr <$> Map.lookup (Group.selfEncPk (fromJust (groupOf bob before))) (Group.grPeers gr)) =<< groupOf a back
      map (`members` back) [alice, bob, carol] `shouldBe` replicate 3 ["Alice", "Bob", "Carol"]
      (map role [alice, carol], Group.selfRole <$> groupOf bob back) `shouldBe` ([Just Moderator, Just Moderator], Just Moderator)

  it "remember the observers when everybody restarts" $ do
    let muted = calls alice [void $ Group.setRole 0 (numberOf carol alice start) Observer] start
        back = runFor (Time.seconds 40) (foldl' (\sim (a, b) -> restarted id a b sim) muted [(alice, bob), (bob, alice), (carol, alice)])
        key = Group.selfEncPk (fromJust (groupOf carol start))
        role a = (\gr -> Group.memberRole gr key) <$> groupOf a back
    map role [alice, bob, carol] `shouldBe` replicate 3 (Just Observer)

  -- Bob restarts twice. He saves the group a few seconds after each start. Carol
  -- comes back when Alice is gone.
  it "remember members who were away before a restart" $ do
    let gone = runFor (Time.seconds 70) (setDown carol True start)
        early = runFor (Time.seconds 5) (restarted id bob alice gone)
        back = runFor (Time.seconds 30) (setDown carol False (restarted id bob alice (setDown alice True early)))
    members bob early `shouldBe` ["Alice", "Bob"]
    map (`members` back) [bob, carol] `shouldBe` replicate 2 ["Bob", "Carol"]

  -- We only save the addresses of the last 100 members that left.
  it "remember members who left before 100 others" $ do
    let others = map KeyPair.publicKey (evalRand (replicateM 100 newKeyPair) (mkStdGen 1))
        leave = Group.modifyGroup 0 $ \gr -> gr { Group.grLost = [], Group.grSavedPeers = [ PG.SavedPeer (Just (at 99)) Nothing pk | pk <- others ] }
        crowded sim = runFor (Time.seconds 1) (foldl' (\s a -> command a leave s) sim [alice, bob])
        gone = crowded (runFor (Time.seconds 70) (setDown carol True start))
        restart = runFor (Time.seconds 5) . restarted id bob alice . runFor (Time.seconds 5) . restarted id alice bob
        back = runFor (Time.seconds 60) . setDown carol False
        everybody = replicate 3 ["Alice", "Bob", "Carol"]
    map (`members` back gone) [alice, bob, carol] `shouldBe` everybody
    map (`members` back (restart gone)) [alice, bob, carol] `shouldBe` everybody
    -- We still forget the ones that we kicked.
    let kicked = crowded (runFor (Time.seconds 70) (setDown carol True (calls alice [void (Group.kickPeer 0 (numberOf carol alice start))] start)))
    map (`members` back (restart kicked)) [alice, bob] `shouldBe` replicate 2 ["Alice", "Bob"]

  -- Everybody can enter a public group, so we don't need the keys.
  it "only remember the members of a private group" $ do
    let known sim = [ maybe 0 (length . Group.grMembers) (groupOf a sim) | a <- [alice, bob, carol] ]
        public = calls alice [void $ Group.setPrivacy 0 False] start
    map known [start, public, calls alice [void $ Group.setPrivacy 0 True] public] `shouldBe` [[2, 2, 2], [0, 0, 0], [2, 2, 2]]

  -- Bob has the new settings, but not the new list of moderators.
  it "come back after a restart while the moderators change" $ do
    let two = room 1 clear [bob]
        invited = answering join (Time.seconds 2) (command alice (void (Group.inviteFriend 0 (realKey carol two))) (setUdpCut bob carol True two))
        promoted = runFor (Time.milliseconds 500) (command alice (void (Group.setRole 0 (numberOf carol alice invited) Moderator)) invited)
        back = runFor (Time.seconds 30) (setUdpCut bob carol False (restarted id bob alice promoted))
        key = Group.selfEncPk (fromJust (groupOf carol invited))
    (members bob promoted, members bob back) `shouldBe` (["Alice", "Bob"], ["Alice", "Bob", "Carol"])
    ((`Group.memberRole` key) <$> groupOf bob back) `shouldBe` Just Moderator

  -- Alice doesn't get any pings while she is alone.
  it "are connected again when somebody joins a founder that restarted alone" $ do
    let alone = runFor (Time.seconds 5) (restarted id alice bob (room 1 clear []))
        joined = answering join (Time.seconds 2) (command alice (void (Group.inviteFriend 0 (realKey bob alone))) alone)
    map (fmap Group.grState . groupOf alice) [alone, joined] `shouldBe` [Just Group.Connecting, Just Group.Connected]

  -- Dave stops right after joining and comes back a minute later. Alice may
  -- not have heard his answer to her invite.
  it "let someone in who restarted before they were in the group" $ do
    let invite = void . Group.inviteFriend 0 $ realKey dave start
        closed = calls alice [changePassword "secret"] (room 1 clear [])
        invited = calls alice [invite] closed
        accept = sequence_ [ Group.acceptInvite pk bytes "Dave" "secret" | GroupInvite pk bytes _ <- said dave closed invited ]
        cut = setUdpCut alice dave
        joining = [ runFor (Time.milliseconds 30) (command dave accept sim) | sim <- [invited, cut True invited] ]
        gone = runFor (Time.seconds 65) . cut False . setDown dave True
        back = runFor (Time.seconds 40) . restarted id dave alice
        again = runFor (Time.seconds 40) (command alice invite (back (restarted id alice dave (gone (last joining)))))
        both sim = map (`members` sim) [alice, dave]
    map both joining `shouldBe` replicate 2 [["Alice"], ["Dave"]]
    map both (map (back . gone) joining ++ [again]) `shouldBe` replicate 3 [["Alice", "Dave"], ["Alice", "Dave"]]

-- | All states of the network during this many seconds.
states :: Integer -> Sim -> [Sim]
states seconds start = go start
  where
    end = Time.addTime (simTime start) (Time.seconds seconds)
    go sim = sim : maybe [] (go . snd) (stepUntil end sim)

-- | Whether one of these members has this text in a packet for another one.
sends :: ByteString -> [SocketAddress] -> PublicKey -> Sim -> Bool
sends text from key sim = or
  [ text `BS.isInfixOf` Group.sentPayload m
  | a <- from, Just p <- [Map.lookup key . Group.grPeers =<< groupOf a sim], m <- Map.elems (Group.peerSendArray p) ]

isSetting :: News -> Bool
isSetting = \case { Setting _ -> True; _ -> False }
