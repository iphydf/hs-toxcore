{-# LANGUAGE OverloadedStrings #-}
module Tox.Chat.ConferenceSpec (spec) where

import           Control.Exception           (evaluate)
import           Control.Monad               (forM, forM_, replicateM)
import           Control.Monad.State         (modify)
import           Data.ByteString             (ByteString)
import qualified Data.ByteString             as BS
import qualified Data.Map                    as Map
import           Data.Maybe                  (fromJust, isJust)
import qualified Data.Set                    as Set
import           Data.Word                   (Word32, Word8)
import           Test.Hspec

import           Tox.Application.AppTest     (runApp)
import qualified Tox.Application.Save        as Save
import           Tox.Application.State       (App, GlobalState (..), gets)
import qualified Tox.Chat.Conference         as Conference
import           Tox.Chat.Conference         (Conference (..),
                                              ConferenceEvent (..),
                                              ConferenceNumber, Peer (..),
                                              PeerNumber)
import           Tox.Core.Size               (Size (..))
import qualified Tox.Core.Time               as Time
import           Tox.Core.Time               (Timestamp)
import           Tox.Core.Timed              (Timed (..))
import           Tox.Crypto.Core.Key         (PublicKey)
import qualified Tox.Crypto.Core.KeyPair     as KeyPair
import           Tox.Evaluated               (fullyEvaluated)
import qualified Tox.Messenger               as Messenger
import qualified Tox.Persistence.Conferences as PC
import qualified Tox.Session.Connection      as Connection

at :: Timestamp -> App ()
at t = modify $ \gs -> gs { stepTime = t }

-- | When the conference is next due, after running the work due at that time.
ranAt :: Timestamp -> App (Maybe Timestamp)
ranAt t = at t >> Conference.runDue >> gets (Conference.nextDue . conferences)

newKeys :: Int -> IO [PublicKey]
newKeys n = replicateM n (KeyPair.publicKey <$> KeyPair.newKeyPair)

get :: ConferenceNumber -> (Conference -> a) -> App a
get g f = f . fromJust <$> Conference.getConference g

-- | Run this in a conference with an online peer. The peer has the number 1 and
-- the same real key and DHT key.
with :: (ConferenceNumber -> PublicKey -> App a) -> IO a
with act = do
  [peer] <- newKeys 1
  runApp $ do
    g <- fromJust <$> Conference.newConference
    _ <- Conference.addPeer g peer peer 1 True
    Conference.addConn g peer peer Conference.Closest
    Conference.setOnline g peer 0
    act g peer

-- | Receive a packet from this peer or friend.
receive :: PublicKey -> Word8 -> ByteString -> App [ConferenceEvent]
receive from ident = Conference.handleConnectionEvent . Connection.FriendData from . BS.cons ident

direct :: ConferenceNumber -> PublicKey -> Word8 -> ByteString -> App [ConferenceEvent]
direct g from ident bytes = receive from Conference.packetIdDirect $ Conference.word16 g <> BS.singleton ident <> bytes

-- | Receive the message of another peer with this number.
message :: ConferenceNumber -> PublicKey -> PeerNumber -> Word32 -> Word8 -> ByteString -> App [ConferenceEvent]
message g from n number ident bytes = receive from Conference.packetIdMessage $
  Conference.word16 g <> Conference.word16 n <> Conference.word32 number <> BS.singleton ident <> bytes

-- | Receive a list of peers.
list :: ConferenceNumber -> PublicKey -> [(PeerNumber, PublicKey, ByteString)] -> App [ConferenceEvent]
list g from peers = direct g from Conference.peerResponseId $
  BS.concat [ peerKeys n pk <> BS.singleton (fromIntegral (BS.length name)) <> name | (n, pk, name) <- peers ]

peerKeys :: PeerNumber -> PublicKey -> ByteString
peerKeys n pk = Conference.word16 n <> Conference.keyBytes pk <> Conference.keyBytes pk

spec :: Spec
spec = describe "Conference" $ do
  it "learns peers listed after a frozen one" $ do
    [frozen, new] <- newKeys 2
    known <- with $ \g peer -> do
      _ <- Conference.addPeer g frozen frozen 2 True
      _ <- Conference.freezePeer g 2
      _ <- list g peer [(2, frozen, ""), (3, new, "")]
      get g (Map.keys . cfPeers)
    known `shouldBe` [0, 1, 3]

  it "is due when a quiet peer must freeze, between its pings" $ do
    (dues, left) <- with $ \g peer -> do
      start <- askTime
      let past = Time.addTime start . Time.seconds
      -- Last heard of 5 s in.
      Conference.modifyConference g $ \c ->
        c { cfPeers = Map.map (\p -> if peerRealPk p == peer then p { peerLastActive = past 5 } else p) (cfPeers c) }
      dues <- mapM (ranAt . past) [0, 20, 40, 60]
      _ <- ranAt (past 65)
      left <- get g (Map.size . cfPeers)
      return (map (fmap (Time.toMilliseconds . (`Time.diffTime` start))) dues, left)
    (dues, left) `shouldBe` ([Just 20000, Just 40000, Just 60000, Just 65000], 1)

  -- Otherwise, the memory of a client grows as long as it is in a conference.
  it "keeps nothing of old message numbers" $ do
    seen <- with $ \g peer -> do
      forM_ [1 .. 100] $ \n -> message g peer 1 n Conference.messagePing ""
      get g (peerSeen . (Map.! 1) . cfPeers)
    (evaluate seen >>= fullyEvaluated) `shouldReturn` True
    length seen `shouldBe` 8

  it "takes the name of a frozen peer from others, who still hear from it" $ do
    [frozen] <- newKeys 1
    name <- with $ \g peer -> do
      _ <- Conference.addPeer g frozen frozen 2 True
      _ <- message g peer 2 1 Conference.messageName "old"
      _ <- Conference.freezePeer g 2
      _ <- list g peer [(2, frozen, "new")]
      _ <- message g peer 2 2 Conference.messagePing ""
      get g (fmap peerName . Map.lookup 2 . cfPeers)
    name `shouldBe` Just "new"

  it "only takes back a peer that left if it has a new number" $ do
    [leaver, other] <- newKeys 2
    (there, events) <- with $ \g peer -> do
      let left = message g peer 2 7 Conference.messageKillPeer (Conference.word16 2)
      results <- forM
        [ list g peer [(2, leaver, "Leaver")]
        , left
        -- This also comes from other neighbours.
        , left
        , list g peer [(2, leaver, "Leaver")]
        , message g peer 2 5 Conference.messageTitle "old"
        , message g peer 2 6 Conference.messageChat "old"
        , message g peer 1 1 Conference.messageNewPeer (peerKeys 2 leaver)
        , message g peer 1 2 Conference.messageNewPeer (peerKeys 3 leaver)
        , message g peer 1 3 Conference.messageNewPeer (peerKeys 2 other)
        ] $ \act -> (,) <$> act <*> get g (filter (> 1) . Map.keys . cfPeers)
      return (map snd results, concatMap fst results)
    there `shouldBe` [[2], [], [], [], [], [], [], [3], [2, 3]]
    [ title | ConferenceTitle _ _ title <- events ] ++ [ text | ConferenceMessage _ _ _ text <- events ] `shouldBe` []

  -- It restored an old save.
  it "takes back a peer that writes again after it left" $ do
    [leaver] <- newKeys 1
    there <- with $ \g peer -> forM
      [ list g peer [(2, leaver, "Leaver")]
      , message g peer 2 7 Conference.messageKillPeer (Conference.word16 2)
      , message g peer 2 8 Conference.messageChat "back" >> list g peer [(2, leaver, "Leaver")]
      ] $ \act -> act >> get g (filter (> 1) . Map.keys . cfPeers)
    there `shouldBe` [[2], [], [2]]

  -- Audio of toxcore only goes to one or two neighbours.
  it "passes audio on once, also if our client doesn't play it" $ do
    [other] <- newKeys 1
    passed <- with $ \g peer -> do
      _ <- message g peer 1 1 Conference.messageNewPeer (peerKeys 2 other)
      let lossy number = Conference.handleLossy peer $
            Conference.word16 g <> Conference.word16 1 <> Conference.word16 number <> BS.pack [192, 1, 2, 3]
          text = Conference.typeText
      forM [(Conference.typeAv, 5), (Conference.typeAv, 5), (Conference.typeAv, 4), (Conference.typeAv, 6), (text, 7)] $ \(ty, number) -> do
        Conference.modifyConference g $ \c -> c { cfType = ty }
        lossy number
    passed `shouldBe` [True, False, True, True, False]

  it "takes a new title from a peer that it doesn't know yet" $ do
    title <- with $ \g peer -> message g peer 9 1 Conference.messageTitle "new" >> get g cfTitle
    title `shouldBe` "new"

  it "sends the title again for a new peer, who can have an old one" $ do
    [new] <- newKeys 1
    (now, due) <- with $ \g peer -> do
      _ <- message g peer 1 1 Conference.messageTitle "new"
      now <- askTime
      _ <- ranAt now
      _ <- message g peer 1 2 Conference.messageNewPeer (peerKeys 2 new)
      (,) now <$> ranAt now
    -- The next ping is only due then.
    due `shouldSatisfy` (< Just (Time.addTime now Conference.pingInterval))

  it "believes the others about the title after it was alone" $ do
    title <- with $ \g peer -> do
      _ <- message g peer 1 1 Conference.messageTitle "old"
      _ <- Conference.handleConnectionEvent (Connection.FriendOffline peer)
      Conference.addConn g peer peer Conference.Closest
      _ <- direct g peer Conference.peerTitleId "new"
      get g cfTitle
    title `shouldBe` "new"

  it "still sends the title if everybody was gone before it could" $ do
    [new] <- newKeys 1
    (now, due) <- with $ \g peer -> do
      _ <- message g peer 1 1 Conference.messageTitle "new"
      now <- (`Time.addTime` Time.seconds 1) <$> askTime
      at now
      _ <- message g peer 1 2 Conference.messageNewPeer (peerKeys 2 new)
      _ <- Conference.handleConnectionEvent (Connection.FriendOffline peer)
      -- The peer is back. We don't know if it has the title.
      _ <- Conference.addPeer g peer peer 1 True
      Conference.setOnline g peer 0
      _ <- ranAt now
      (,) now <$> ranAt now
    due `shouldSatisfy` (< Just (Time.addTime now Conference.pingInterval))

  it "ignores its own old messages when they come back" $ do
    [other] <- newKeys 1
    (known, still) <- with $ \g peer -> do
      let view = get g $ \c -> (cfTitle c, Map.map (\p -> (peerRealPk p, peerName p)) (cfPeers c))
      _ <- message g peer 1 1 Conference.messageNewPeer (peerKeys 7 other)
      _ <- message g peer 1 2 Conference.messageTitle "new"
      known <- view
      -- Our number is 0 because we created the conference.
      _ <- message g peer 0 1 Conference.messageNewPeer (peerKeys 6 other)
      _ <- message g peer 0 2 Conference.messageTitle "old"
      _ <- message g peer 0 3 Conference.messageName "old"
      (,) known <$> view
    still `shouldBe` known

  it "doesn't change the title before it's connected" $ do
    (changed, title) <- with $ \g peer -> do
      Conference.modifyConference g $ \c -> c { cfConnected = False, cfPeers = Map.delete 0 (cfPeers c) }
      changed <- Conference.changeTitle g "mine"
      _ <- direct g peer Conference.peerTitleId "theirs"
      (,) changed <$> get g cfTitle
    (changed, title) `shouldBe` (False, "theirs")

  -- toxcore does this if the friend connection didn't break.
  it "tells a peer that comes back who is there, also if it asked too early" $ do
    [friend] <- newKeys 1
    told <- with $ \g _ -> do
      _ <- Conference.addPeer g friend friend 2 True
      _ <- Conference.freezePeer g 2
      befriend friend
      ident <- get g Conference.identifier
      _ <- receive friend Conference.packetIdRejoin ident
      _ <- direct g friend Conference.peerQueryId ""
      _ <- receive friend Conference.packetIdOnline $ Conference.word16 5 <> ident
      get g (fmap (isJust . Conference.ccLastPeerQuery) . Map.lookup friend . cfConns)
    told `shouldBe` Just True

  it "remembers friends that want to rejoin a conference before we are in it, and nobody else" $ do
    [friend, stranger, ident] <- newKeys 3
    waiting <- runApp $ do
      befriend friend
      mapM_ (\pk -> receive pk Conference.packetIdRejoin (BS.cons 0 (Conference.keyBytes ident))) [friend, stranger]
      gets (map sizeCount . filter ((== "Friends that want to rejoin a conference") . sizeName) . Conference.sizes . conferences)
    waiting `shouldBe` [1]

  it "has room for everybody who answers at the same time" $ do
    guests <- newKeys 20
    (connected, count) <- with $ \g _ -> do
      connected <- forM guests $ \guest -> do
        _ <- answer g guest
        get g (maybe False Conference.ccOnline . Map.lookup guest . cfConns)
      (,) connected <$> get g (Map.size . cfConns)
    connected `shouldBe` map (const True) guests
    count `shouldBe` Conference.maxConnections

  it "doesn't give a friend the number of a peer that left" $ do
    guests <- newKeys 20
    numbers <- with $ \g _ -> do
      Conference.modifyConference g $ \c -> c { cfLeft = [ (n, (Nothing, 0)) | n <- [0, 2 .. maxBound] ] }
      mapM_ (answer g) guests
      get g $ \c -> [ odd . fst <$> Conference.findPeer guest c | guest <- guests ]
    numbers `shouldBe` map (const (Just True)) guests

  it "stops looking for the others a minute after it lost them" $ do
    sought <- with $ \g peer -> do
      start <- askTime
      -- As if we had asked it to introduce us.
      Conference.addConn g peer peer Conference.Introducer
      _ <- Conference.handleConnectionEvent (Connection.FriendOffline peer)
      forM [0, 59, 60] $ \t -> ranAt (Time.addTime start (Time.seconds t)) >> get g (Map.size . cfConns)
    sought `shouldBe` [1, 1, 0]

  it "is only saved once it's connected" $ do
    saved <- with $ \g _ -> do
      Conference.modifyConference g $ \c -> c { cfConnected = False }
      get g (Save.savedConference (const 0))
    saved `shouldBe` Nothing

  -- They expect us for a minute.
  it "looks for the closest peers that were there when it was saved" $ do
    ident : present <- newKeys 3
    absent <- newKeys 20
    let times = [200, 150] ++ map (const 130) absent
        peers = [ PC.Peer pk pk n t "" | (n, pk, t) <- zip3 [1 ..] (present ++ absent) times ]
    (sought, saved) <- runApp $ do
      now <- askTime
      g <- fromJust <$> Conference.restoreConference (PC.Conference 0 ident 0 0 0 "" peers)
      _ <- ranAt now
      let unixAt t = 1000 - fromIntegral (Time.toMilliseconds (Time.diffTime now t) `div` 1000)
      (,) <$> get g (Map.keys . cfConns) <*> get g (Save.savedConference unixAt)
    Set.fromList sought `shouldBe` Set.fromList present
    -- After the next restart, it still knows who wasn't there.
    map PC.lastActiveTime (maybe [] PC.peers saved) `shouldBe` map (+ 800) times
  where
    -- The friend accepts our invite.
    answer g friend = do
      befriend friend
      ident <- get g Conference.identifier
      receive friend Conference.packetIdInvite $
        BS.singleton Conference.inviteAcceptId <> Conference.word16 5 <> Conference.word16 g <> ident
    befriend pk = do
      Messenger.addFriend pk
      _ <- Connection.setFriendDhtPk pk pk
      return ()
