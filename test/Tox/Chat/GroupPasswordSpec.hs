{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.GroupPasswordSpec (spec) where

import           Control.Monad                    (filterM, forM, forM_,
                                                   replicateM, replicateM_,
                                                   void, when)
import qualified Crypto.Saltine.Class             as Sodium
import           Data.ByteString                  (ByteString)
import qualified Data.ByteString                  as BS
import qualified Data.Map                         as Map
import           Data.Maybe                       (fromJust, isJust)
import qualified Data.Set                         as Set
import           Data.Word                        (Word8)
import           Test.Hspec

import           Tox.Application.AppTest          (runApp)
import           Tox.Application.State            (App, Output (..), takeOutbox)
import           Tox.Chat.GroupChat
import           Tox.Chat.GroupChatPackets
import qualified Tox.Core.Time                    as Time
import           Tox.Core.Timed                   (askTime)
import qualified Tox.Crypto.Core.CombinedKey      as CombinedKey
import           Tox.Crypto.Core.Key              (CombinedKey, PublicKey)
import qualified Tox.Crypto.Core.KeyPair          as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes (newKeyPair)
import           Tox.Network.Core.HostAddress     (HostAddress (..),
                                                   tupleToHostAddress)
import qualified Tox.Network.Core.PacketKind      as PacketKind
import           Tox.Network.Core.SocketAddress   (SocketAddress (..))
import           Tox.Onion.GroupAnnounce          (Announce (..), packAnnounce)
import qualified Tox.Onion.Operation              as Onion
import qualified Tox.Persistence.Groups           as PG

addr :: SocketAddress
addr = SocketAddress (IPv4 $ tupleToHostAddress (127, 0, 0, 1)) 33445

newKey :: App PublicKey
newKey = KeyPair.publicKey <$> newKeyPair

group :: GroupNumber -> App Group
group g = fromJust <$> getGroup g

-- | Create a private group with a password. We are the founder.
founded :: App GroupNumber
founded = do
  g <- fromJust <$> createGroup True "group" "nick"
  g <$ setPassword g "secret"

-- | Become another member of our group. Get the key of the founder.
join :: GroupNumber -> App PublicKey
join g = do
  founder <- selfEncPk <$> group g
  self <- newExtKeys
  founder <$ modifyGroup g (\gr -> gr { grSelf = self })

saved :: PublicKey -> PG.SavedPeer
saved = PG.SavedPeer (Just addr) Nothing

-- | All peers use the same session key here.
session :: CombinedKey
session = fromJust $ do
  secret <- Sodium.decode (BS.replicate keyLength 1)
  CombinedKey.precompute secret (KeyPair.publicKey (KeyPair.fromSecretKey secret))

-- | Finish the handshake with a peer.
meet :: GroupNumber -> (Peer -> Peer) -> PublicKey -> App ()
meet g f pk = do
  now <- askTime
  _ <- addPeer g pk (Just addr) Nothing
  modifyPeer g pk $ \p -> f p { peerHandshaked = True, peerShared = Just session, peerLastDirect = Just now }

-- | Get the types of the reliable packets that a peer didn't confirm yet.
queued :: GroupNumber -> PublicKey -> App [Word8]
queued g pk = maybe [] (map sentType . Map.elems . peerSendArray) <$> getPeer g pk

-- | Get the unreliable packets that we sent since the last time.
unreliable :: App [(Word8, ByteString)]
unreliable = do
  packets <- takeOutbox
  return [ (ty, body) | SendUdp _ bytes <- packets, Just (kind, rest) <- [BS.uncons bytes], kind == PacketKind.kindToByte PacketKind.GroupLossy
                      , Just (ty, _, body) <- [unwrapPacket False session rest] ]

-- | The sender of a packet.
data Who = Founder' | Member | Other | Stranger
  deriving (Bounded, Enum, Eq, Show)

spec :: Spec
spec = describe "Group passwords" $ do
  -- An older shared state with the same password is enough. The last proof is the one
  -- that we would send. Our user can enter another password.
  it "are known to peers that prove it" $ do
    let known typed = runApp $ do
          g <- fromJust <$> createGroup True "group" "nick"
          signatures <- forM [void $ setPassword g "old", void $ setPassword g "secret", void $ setPeerLimit g 5] $ \change ->
            change >> signatureOf . snd . fromJust . grSharedState <$> group g
          modifyGroup g $ \gr -> gr { grPassword = typed }
          self <- selfEncPk <$> group g
          forM (map settingsProof signatures ++ [flip (settingsProof (last signatures))]) $ \proof -> do
            pk <- newKey
            meet g id pk
            _ <- handleLossy g pk gpSettingsProof . packProof 99 $ proof pk self
            (`canTell` pk) <$> group g
    known Nothing `shouldReturn` [False, True, True, False]
    known (Just "typed") `shouldReturn` replicate 4 False

  -- Packets can get lost.
  it "are proven every 3 seconds while a peer waits for us" $ do
    (due, sent) <- runApp $ do
      now <- askTime
      g <- founded
      _ <- join g
      pk <- newKey
      meet g (\p -> p { peerLastHandshake = Just now, peerLastRecv = now }) pk
      sendInviteRequest g pk
      due <- (\gr -> (`Time.diffTime` now) . fst . peerDue now gr <$> Map.lookup pk (grPeers gr)) <$> group g
      sent <- forM [0, 2, 3, 5, 6] $ \n -> do
        getPeer g pk >>= mapM_ (\p -> doPeer g p (Time.addTime now (Time.seconds n)))
        map fst <$> unreliable
      return (due, sent)
    due `shouldBe` Just handshakeInterval
    sent `shouldBe` [[gpSettingsProof], [], [gpSettingsProof], [], [gpSettingsProof]]

  -- toxcore ignores the proof. It would never send its password then.
  it "are proven to a member once it has proven them" $ do
    sent <- runApp $ do
      g <- founded
      gr <- group g
      pk <- newKey
      meet g (\p -> p { peerConfirmed = True }) pk
      replicateM 2 $ do
        _ <- handleLossy g pk gpSettingsProof . packProof 2 $ settingsProof (signatureOf . snd . fromJust $ grSharedState gr) pk (selfEncPk gr)
        map fst <$> unreliable
    sent `shouldBe` [[gpSettingsProof], []]

  it "are only known to the sender of a new one" $ do
    let told typed = runApp $ do
          now <- askTime
          g <- founded
          _ <- join g
          (sender, informed, other) <- (,,) <$> newKey <*> newKey <*> newKey
          mapM_ (meet g id) [sender, other]
          meet g (\p -> p { peerInformed = True, peerGoFirst = True }) informed
          modifyGroup g $ \gr -> gr { grPassword = typed, grSavedPeers = map saved [sender, informed, other] }
          gr <- group g
          let (s, signed) = fromJust (grSharedState gr)
              next = withSharedState now (Just sender) s { ssPassword = "new" } signed gr
          return (map (canTell next) [sender, informed, other], [ pk `Set.member` grUninformed next | pk <- [sender, informed, other] ])
    told Nothing `shouldReturn` ([True, False, False], [False, True, True])
    -- We already know the new one from another peer.
    told (Just "new") `shouldReturn` ([True, True, False], [False, False, True])

  -- One of two peers has to go first.
  it "are first sent by newcomers, and to members who knew them when we last met" $ do
    let first f = runApp $ do
          now <- askTime
          g <- founded
          _ <- join g
          peers@(informed, other, stranger) <- (,,) <$> newKey <*> newKey <*> newKey
          modifyGroup g $ \gr -> f peers gr { grSavedPeers = map saved [informed, other], grUninformed = Set.singleton other }
          gr <- group g
          return [ goesFirst now gr pk weContact | pk <- [informed, other, stranger], weContact <- [True, False] ]
        public gr = gr { grSharedState = (\(s, signed) -> (s { ssPrivacy = 0 }, signed)) <$> grSharedState gr }
        typed gr = gr { grPassword = Just "typed" }
        nobodyKnown (_, other, _) gr = gr { grSavedPeers = [saved other] }
        yes = [True, True]
        no = [False, False]
        contacted = [True, False]
    first (\_ gr -> gr) `shouldReturn` yes ++ no ++ no
    first (\_ gr -> gr { grSharedState = Nothing }) `shouldReturn` yes ++ yes ++ yes
    first (const typed) `shouldReturn` yes ++ yes ++ no
    first (const (typed . public)) `shouldReturn` yes ++ yes ++ contacted
    first (const public) `shouldReturn` yes ++ no ++ no
    -- We are alone and don't remember anybody who knows it.
    first (\peers -> public . nobodyKnown peers) `shouldReturn` contacted ++ no ++ contacted
    first nobodyKnown `shouldReturn` no ++ no ++ no

  it "aren't sent first to somebody who just accepted our invite" $ do
    first <- runApp $ do
      g <- founded
      _ <- join g
      forM [False, True] $ \known -> do
        pk <- newKey
        modifyGroup g $ \gr -> gr { grAccepted = [pk], grSavedPeers = [ saved pk | known ] }
        _ <- addPeer g pk (Just addr) Nothing
        sendHandshake g pk handshakeRequest requestInvite
        (`canTell` pk) <$> group g
    first `shouldBe` [False, True]

  -- He can miss a kick by a moderator, or a kick after a backup.
  it "are told to members that the founder lost a short while ago, if nobody else could kick them" $ do
    let told f = runApp $ do
          now <- askTime
          g <- founded
          (lost, other) <- (,) <$> newKey <*> newExtKeys
          let ago = Time.addTime now . negate . Time.seconds
          (\gr -> canTellLost now (f ago other gr { grLost = [(lost, ago 10)] }) lost) <$> group g
    told (\_ _ gr -> gr) `shouldReturn` True
    told (\ago _ gr -> gr { grLost = map (ago 899 <$) (grLost gr) }) `shouldReturn` True
    told (\ago _ gr -> gr { grLost = map (ago 900 <$) (grLost gr) }) `shouldReturn` False
    told (\_ _ gr -> gr { grLost = [] }) `shouldReturn` False
    told (\_ other gr -> gr { grSelf = other }) `shouldReturn` False
    told (\_ other gr -> gr { grModList = [extSigPk other] }) `shouldReturn` False
    told (\ago _ gr -> gr { grModeratedAt = Just (ago 899) }) `shouldReturn` False
    told (\ago _ gr -> gr { grModeratedAt = Just (ago 900) }) `shouldReturn` True
    told (\_ _ gr -> gr { grRestored = True }) `shouldReturn` False

  it "aren't told to lost members after a moderator lost that role" $ do
    told <- runApp $ do
      now <- askTime
      g <- founded
      (lost, moderator) <- (,) <$> newKey <*> newExtKeys
      meet g (\p -> p { peerConfirmed = True, peerSigPk = Just (extSigPk moderator) }) (extEncPk moderator)
      modifyGroup g $ \gr -> gr { grLost = [(lost, now)] }
      forM [Moderator, User] $ \role -> do
        n <- maybe 0 peerId <$> getPeer g (extEncPk moderator)
        changed <- setRole g n role
        (\gr -> (changed, null (grModList gr), canTellLost now gr lost)) <$> group g
    told `shouldBe` [(Right (), False, False), (Right (), True, False)]

  -- They contain the password. Only the founder tells a new one. We can go first with
  -- somebody who was kicked, if our user entered it or if we just joined.
  it "are told with the settings by the founder, and by others to peers who knew them" $ do
    let told byFounder f = runApp $ do
          now <- askTime
          g <- founded
          founder <- selfEncPk <$> group g
          when (not byFounder) . void $ join g
          (other, known) <- (,) <$> newKey <*> newKey
          forM ([(other, id), (other, \p -> p { peerGoFirst = True }), (other, \p -> p { peerConfirmed = True }), (other, \p -> p { peerInformed = True }), (known, id)]
                ++ [ (founder, id) | not byFounder ]) $ \(pk, set) -> do
            meet g (\p -> set p { peerConfirmed = False, peerInformed = False, peerGoFirst = False }) pk
            modifyGroup g $ \gr -> gr { grSavedPeers = map saved [other, known], grUninformed = Set.singleton other }
            gr <- f <$> group g
            return $ canSendSettings now gr (grPeers gr Map.! pk)
    told False id `shouldReturn` [False, False, False, True, True, True]
    told True id `shouldReturn` [False, False, True, True, True]
    -- He gets newer settings from others after a backup.
    told True (\gr -> gr { grRestored = True }) `shouldReturn` [False, False, False, True, True]
    -- Informed peers know what our user entered.
    told False (\gr -> gr { grPassword = Just "typed" }) `shouldReturn` [False, False, False, False, False, True]
    told False (\gr -> gr { grSharedState = (\(s, signed) -> (s { ssPassword = "" }, signed)) <$> grSharedState gr })
      `shouldReturn` replicate 6 True

  it "are only told to members who know them, if the founder changes other settings after a backup" $ do
    let told restored change = runApp $ do
          g <- founded
          (other, known) <- (,) <$> newKey <*> newKey
          meet g (\p -> p { peerConfirmed = True }) other
          meet g (\p -> p { peerConfirmed = True, peerInformed = True }) known
          modifyGroup g $ \gr -> gr { grRestored = restored }
          () <- change g
          mapM (fmap (gpSharedState `elem`) . queued g) [other, known]
        limit = void . (`setPeerLimit` 50)
    told False limit `shouldReturn` [True, True]
    told True limit `shouldReturn` [False, True]
    told True (void . (`setPassword` "new")) `shouldReturn` [True, True]

  -- Nobody else tells them the new one.
  it "can't be changed while the founder can't tell members that he should tell" $ do
    let changes online sees started lost moderated = runApp $ do
          now <- askTime
          g <- founded
          (missing, here) <- (,) <$> newKey <*> newKey
          let ago = Time.addTime now . negate . Time.seconds
          when sees $ meet g (\p -> p { peerConfirmed = True }) here
          modifyGroup g $ \gr -> gr { grSavedPeers = [saved missing], grLost = [(missing, ago lost)], grAloneUntil = Just (ago started)
                                    , grModeratedAt = ago <$> moderated, grPassword = Just "typed", grRestored = True }
          modifyGroup g $ \gr -> if sees then gr else gr { grRestored = False }
          Onion.modifyOnion $ \s -> s { Onion.onionConnected = if online then maxBound else 0 }
          result <- setPassword g "new"
          (,) result . (\gr -> (passwordOf gr, grRestored gr)) <$> group g
        done = (Right (), ("new", False))
        refused = Left PasswordNotConnected
    sequence [changes True True 58 10 (Just 10), changes True False 58 10 Nothing, changes True False 58 10 (Just 900), changes True False 58 900 (Just 10)]
      `shouldReturn` replicate 4 done
    mapM (fmap fst) [changes False True 58 10 Nothing, changes True True 57 10 Nothing, changes True False 58 899 (Just 10)] `shouldReturn` replicate 3 refused

  it "can only be changed by the founder" $ do
    let changes pw prepare = runApp $ do
          g <- founded
          _ <- prepare g
          setPassword g pw
    -- Nobody is missing.
    changes "new" return `shouldReturn` Right ()
    changes (BS.replicate 33 0) return `shouldReturn` Left PasswordTooLong
    changes "new" join `shouldReturn` Left PasswordNotAllowed
    changes "new" (`leave` "") `shouldReturn` Left PasswordNoGroup
    changes "new" disconnect `shouldReturn` Left PasswordNotConnected

  -- We have version 2 of the settings. toxcore doesn't tell us a version.
  it "are wrong once somebody rejects us who can know that" $ do
    let leaves (typed, who, version, first, accepted) = runApp $ do
          now <- askTime
          g <- founded
          founder <- join g
          keys <- (founder :) <$> replicateM 3 newKey
          let key = (keys !!) . fromEnum
              ago = Time.addTime now . negate . Time.seconds
          modifyGroup g $ \gr -> gr
            { grPassword = if typed then Just "typed" else Nothing
            , grSavedPeers = map (saved . key) [Member, Other]
            , grRejectedBy = (\(by, seconds) -> (key by, ago seconds)) <$> first
            }
          when accepted $ newKey >>= meet g (\p -> p { peerConfirmed = True })
          meet g (\p -> p { peerGoFirst = True, peerVersion = version }) (key who)
          events <- handleLossy g (key who) gpInviteResponseReject (BS.singleton 1)
          return $ or [ True | GroupJoinFail _ JoinFailBadPassword <- events ]
        newer = Just 3
        -- Others can have an old password. The founder can still tell us the new one.
        right =
          [ (False, Founder', newer, Nothing, True), (False, Founder', Nothing, Just (Founder', 12), True)
          , (False, Member, newer, Just (Other, 58), False), (False, Member, Nothing, Just (Other, 58), False)
          , (True, Founder', newer, Nothing, True), (True, Member, newer, Just (Member, 12), False), (True, Member, Nothing, Just (Other, 12), False) ]
        wrong =
          [ (False, Founder', Nothing, Nothing, False), (False, Founder', Just 2, Just (Founder', 58), False), (False, Founder', Just 1, Just (Founder', 58), False)
          , (False, Member, newer, Just (Other, 58), True), (False, Member, newer, Just (Other, 57), False), (False, Member, newer, Just (Member, 58), False)
          , (False, Member, Just 2, Just (Other, 58), False), (False, Stranger, newer, Just (Other, 58), False)
          , (True, Member, newer, Just (Member, 11), False), (True, Member, Nothing, Just (Member, 58), False), (True, Member, Just 1, Just (Other, 58), False) ]
    filterM leaves (right ++ wrong) `shouldReturn` right

  -- Other peers of a public group can have an old one.
  it "are wrong if we are new and the friend who invited us rejects us, or nobody accepts us" $ do
    let leaves (friend, others, seconds) = runApp $ do
          now <- askTime
          g <- founded
          _ <- join g
          (pk, first) <- (,) <$> newKey <*> newKey
          modifyGroup g $ \gr -> gr { grSharedState = Nothing, grState = Connecting, grRejectedBy = Just (first, Time.addTime now (Time.seconds (negate seconds))) }
          when others $ newKey >>= meet g id
          meet g (\p -> p { peerFriend = if friend then Just pk else Nothing }) pk
          events <- handleLossy g pk gpInviteResponseReject (BS.singleton 1)
          return $ or [ True | GroupJoinFail _ JoinFailBadPassword <- events ]
    mapM leaves [(True, True, 0), (False, False, 0), (False, True, 11), (False, True, 12)] `shouldReturn` [True, True, False, True]

  -- We take the one from our settings again.
  it "are wrong if our user entered another one than the founder has set" $ do
    let hears version = runApp $ do
          g <- founded
          founder <- join g
          modifyGroup g $ \gr -> gr { grPassword = Just "typo" }
          (_, signed) <- fromJust . grSharedState <$> group g
          forM [\_ -> handleLossy g founder gpInviteResponseReject (BS.singleton 1), \_ -> dispatchLossless g founder gpSharedState signed] $ \answer -> do
            modifyGroup g $ \gr -> gr { grPassword = Just "typo", grPeers = Map.empty }
            meet g (\p -> p { peerVersion = Just version }) founder
            events <- answer ()
            sent <- maybe [] (map sentPayload . Map.elems . peerSendArray) <$> getPeer g founder
            (,,) (length events) (optionalPassword "secret" `elem` sent) . passwordOf <$> group g
    hears 2 `shouldReturn` replicate 2 (0, True, "secret")

  -- The others hear that we left.
  it "can be entered by a member who missed the new one" $ do
    let rejoins nick pw byFounder = runApp $ do
          g <- founded
          when (not byFounder) . void $ join g
          pk <- newKey
          meet g (\p -> p { peerConfirmed = True }) pk
          _ <- takeOutbox
          ok <- rejoin g nick pw
          sent <- takeOutbox
          (\gr -> (ok, grNick gr, grPassword gr, grState gr, Map.size (grPeers gr), length [ () | SendUdp _ _ <- sent ])) <$> group g
    rejoins "" "new" False `shouldReturn` (True, "nick", Just "new", Connecting, 0, 1)
    rejoins "name" "" False `shouldReturn` (True, "name", Nothing, Connecting, 0, 1)
    -- These don't need it.
    rejoins "" "secret" False `shouldReturn` (True, "nick", Nothing, Connecting, 0, 1)
    rejoins "" "new" True `shouldReturn` (True, "nick", Nothing, Connecting, 0, 1)
    rejoins "" (BS.replicate 33 0) False `shouldReturn` (False, "nick", Nothing, Connected, 1, 0)

  it "are remembered after a restart, with those who know them" $ do
    remembered <- runApp $ do
      g <- founded
      _ <- join g
      _ <- setPeerLimit g 5
      (known, other) <- (,) <$> newKey <*> newKey
      modifyGroup g $ \gr -> gr { grPassword = Just "typed", grSavedPeers = map saved [known, other], grUninformed = Set.singleton other
                                , grSignatures = [BS.replicate 64 1, BS.replicate 64 2] }
      gr <- group g
      let values x = (grPassword x, grUninformed x, grSignatures x, grInvitedBy x)
          -- This one isn't in the group yet.
          new = gr { grSharedState = Nothing, grInvitedBy = Just known, grUninformed = Set.empty, grSignatures = [] }
      return [ (values <$> (saveGroup x >>= uncurry loadGroup), values x) | x <- [gr, new] ]
    map fst remembered `shouldBe` map (Just . snd) remembered

  -- The founder tells everybody that he sees. The others can have been kicked.
  it "have to be shown by all members in the first minute after a change" $ do
    let pinged byFounder restored informed seconds = runApp $ do
          now <- askTime
          g <- founded
          when (not byFounder) . void $ join g
          pk <- newKey
          meet g (\p -> p { peerConfirmed = True, peerInformed = informed, peerLastRecv = now, peerLastPing = Time.addTime now (Time.seconds (-12)) }) pk
          modifyGroup g $ \gr -> gr { grPasswordAt = Just (Time.addTime now (Time.seconds (negate seconds))), grRestored = restored }
          gr <- group g
          _ <- ping g gr (grPeers gr Map.! pk) now
          (,,) <$> (map fst <$> unreliable) <*> queued g pk <*> (isJust <$> getPeer g pk)
        asked = ([gpSettingsProof, gpPing], [gpPeerInfoRequest], True)
        closed = ([gpSettingsProof, gpInviteResponseReject], [], False)
    pinged False False False 57 `shouldReturn` asked
    pinged False False False 58 `shouldReturn` closed
    pinged False False True 58 `shouldReturn` ([gpPing], [], True)
    pinged True False False 58 `shouldReturn` asked
    pinged True True False 58 `shouldReturn` closed

  -- The founder may tell this peer, but others may not.
  it "are answered with the settings if we can tell them, and with a rejection if not" $ do
    let answers byFounder ty body = runApp $ do
          now <- askTime
          g <- founded
          when (not byFounder) . void $ join g
          pk <- newKey
          modifyGroup g $ \gr -> gr { grSavedPeers = [saved pk], grUninformed = Set.singleton pk, grLost = [(pk, now)] }
          meet g id pk
          replicateM_ 2 $ dispatchLossless g pk ty body
          (,) <$> queued g pk <*> (map fst <$> unreliable)
        old = optionalPassword "old"
        asks = [(gpInviteRequest, old), (gpPeerInfoResponse, old <> packPeerInfo "member" 0), (gpSyncRequest, BS.pack [0, 1] <> old)]
    -- Once is enough.
    mapM (uncurry (answers True)) asks `shouldReturn` replicate 3 ([gpSharedState], [])
    mapM (uncurry (answers False)) asks `shouldReturn` replicate 3 ([], concat (replicate 2 [gpSettingsProof, gpInviteResponseReject]))

  it "are not needed any more once a member hears that the group has none" $ do
    sent <- runApp $ do
      g <- founded
      _ <- setPassword g ""
      _ <- join g
      pk <- newKey
      meet g id pk
      _ <- dispatchLossless g pk gpPeerInfoResponse (optionalPassword "old" <> packPeerInfo "member" 0)
      (,) <$> queued g pk <*> (maybe False peerConfirmed <$> getPeer g pk)
    sent `shouldBe` ([gpSharedState], False)

  it "aren't needed by a member who changes the nick after a change" $ do
    let renames confirmed = runApp $ do
          g <- founded
          _ <- join g
          pk <- newKey
          meet g (\p -> p { peerConfirmed = confirmed, peerJoinReported = confirmed, peerNick = "old" }) pk
          events <- handlePeerInfo g pk (optionalPassword "old" <> packPeerInfo "new" 0)
          (,) [ nick | GroupPeerName _ _ nick <- events ] . maybe False peerConfirmed <$> getPeer g pk
    mapM renames [True, False] `shouldReturn` [(["new"], True), ([], False)]

  it "have to be right before a peer counts as back" $ do
    let introduces password = runApp $ do
          now <- askTime
          g <- founded
          _ <- join g
          pk <- newKey
          meet g (\p -> p { peerConfirmed = True, peerAwaitedSince = Just now }) pk
          modifyGroup g $ \gr -> gr { grRejectedBy = Just (pk, now) }
          _ <- handlePeerInfo g pk (optionalPassword password <> packPeerInfo "member" 0)
          (\gr -> (isJust (peerAwaitedSince (grPeers gr Map.! pk)), isJust (grRejectedBy gr))) <$> group g
    mapM introduces ["old", "secret"] `shouldReturn` [(True, True), (False, False)]

  -- A member can have missed the change. It asks for our nick, and knows more peers
  -- than we do. It can also lie about the version of its settings.
  it "are only sent to members that prove that they know them" $ do
    sent <- runApp $ do
      g <- founded
      gr <- group g
      pk <- newKey
      meet g (\p -> p { peerConfirmed = True }) pk
      let proof = settingsProof (maybe "" (signatureOf . snd) (grSharedState gr)) pk (selfEncPk gr)
      forM [BS.replicate 32 0, proof] $ \hash -> do
        _ <- handleLossy g pk gpSettingsProof (packProof 2 hash)
        _ <- handleLossy g pk gpPing (packPing (PingInfo 0 99 2 0 0 0 0) Nothing)
        _ <- dispatchLossless g pk gpPeerInfoRequest ""
        maybe [] (map sentType . filter (BS.isInfixOf "secret" . sentPayload) . Map.elems . peerSendArray) <$> getPeer g pk
    sent `shouldBe` [[], [gpSyncRequest, gpPeerInfoResponse]]

  -- He has set all of them. If he restored a backup, he can have older settings.
  it "are always sent to the founder, after the settings, and he can have any" $ do
    let meets byFounder = runApp $ do
          g <- founded
          founder <- join g
          pk <- if byFounder then return founder else newKey
          modifyGroup g $ \gr -> gr { grSavedPeers = [saved pk], grUninformed = Set.singleton pk }
          meet g id pk
          sendInviteRequest g pk
          sent <- queued g pk
          _ <- dispatchLossless g pk gpInviteRequest (optionalPassword "old")
          (,) sent . drop (length sent) <$> queued g pk
    mapM meets [True, False] `shouldReturn` [([gpSharedState, gpInviteRequest], [gpInviteResponse]), ([], [])]

  -- The other ones can have an old password. We know who missed the last change.
  it "are needed for introductions, and are sent first to those that an informed member introduces" $ do
    let introduces byFounder = runApp $ do
          g <- founded
          when (not byFounder) . void $ join g
          (asks, knows, other) <- (,,) <$> newKey <*> newKey <*> newKey
          forM_ [(asks, True), (knows, True), (other, False)] $ \(pk, informed) ->
            meet g (\p -> p { peerConfirmed = True, peerInformed = informed }) pk
          sendSync g asks syncPeers
          sent <- maybe [] (map sentPayload . Map.elems . peerSendArray) <$> getPeer g asks
          first <- forM [(knows, False), (knows, True), (other, False)] $ \(pk, away) -> do
            new <- newKey
            modifyGroup g $ \gr -> gr { grSavedPeers = [ saved new | away ], grUninformed = Set.singleton new }
            _ <- dispatchLossless g pk gpSyncResponse (packAnnounce (Announce new (Just addr) Nothing))
            (`canTell` new) <$> group g
          return (map (\pk -> any (BS.isInfixOf (keyBytes pk)) sent) [knows, other], first)
    mapM introduces [False, True] `shouldReturn` [([True, False], [True, False, False]), ([True, False], [False, False, False])]

  -- Other clients reject us first if we restored a backup.
  it "are asked for again after newer settings from a member that we rejected" $ do
    let rejects known informed = runApp $ do
          g <- founded
          pk <- newKey
          meet g id pk
          modifyGroup g $ \gr -> gr { grSavedPeers = [ saved pk | known ], grUninformed = Set.fromList [ pk | not informed ] }
          _ <- dispatchLossless g pk gpInviteRequest (optionalPassword "new")
          gr <- group g
          let (s, _) = fromJust (grSharedState gr)
          _ <- dispatchLossless g pk gpSharedState (signSharedState (fromJust (grChatKeys gr)) s { ssVersion = ssVersion s + 1, ssPassword = "new" })
          sent <- fmap (map (\m -> (sentType m, BS.isInfixOf "new" (sentPayload m))) . Map.elems . peerSendArray) <$> getPeer g pk
          (\gr' -> (sent, (passwordOf gr', grRestored gr'))) <$> group g
    -- We don't know who was kicked since the backup.
    rejects True False `shouldReturn` (Just [(gpInviteRequest, True)], ("new", True))
    -- A member that knew our password can lose a newer one in a crash.
    rejects True True `shouldReturn` (Just [(gpSharedState, False), (gpInviteRequest, True)], ("new", True))
    -- We hang up on others.
    fst <$> rejects False False `shouldReturn` Nothing

  -- It can't ask for them with an old password. Otherwise, it does that itself.
  it "are told with the settings to a member that has older ones in its pings" $ do
    let hears password version = runApp $ do
          g <- founded
          _ <- setPassword g password
          pk <- newKey
          meet g (\p -> p { peerConfirmed = True }) pk
          _ <- handleLossy g pk gpPing (packPing (PingInfo 0 0 version 0 0 0 0) Nothing)
          queued g pk
    mapM (uncurry hears) [("new", 2), ("new", 3), ("", 2)] `shouldReturn` [[gpSharedState], [], []]

  -- A member that knew our password can lose it in a crash.
  it "are told with the settings to a member that rejects us with an old one" $ do
    sent <- runApp $ do
      g <- founded
      _ <- join g
      pk <- newKey
      modifyGroup g $ \gr -> gr { grSavedPeers = [saved pk] }
      meet g (\p -> p { peerGoFirst = True, peerVersion = Just 1 }) pk
      _ <- handleLossy g pk gpInviteResponseReject (BS.singleton 1)
      queued g pk
    sent `shouldBe` [gpSharedState]
