{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
-- | Change the network of one of two friends. We don't tell the nodes or the
-- clients.
module Tox.Application.RouteSpec (spec) where

import           Control.Monad                      (forM_, replicateM_, void,
                                                     when)
import           Control.Monad.State                (modify)
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString.Char8              as Char8
import           Data.Function                      ((&))
import           Data.List                          (foldl')
import qualified Data.Map                           as Map
import qualified Data.Text                          as Text
import           Test.Hspec

import           Tox.Application.Friends            (alice, answering, at, bob,
                                                     join)
import           Tox.Application.Node
import           Tox.Application.State              (App, GlobalState (..),
                                                     RelaySocket (..), gets,
                                                     relayWritten)
import qualified Tox.Chat.GroupChat                 as Group
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import qualified Tox.Crypto.Core.Nonce              as Nonce
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.Networked         (maxLinkQueue)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import qualified Tox.Transport.SecureSession        as SecureSession
import           Tox.Transport.SecureSession        (HandshakeMode (..))

udp, tcpOnly :: Setup
udp     = Setup True False False NoiseAndLegacy
tcpOnly = Setup False False False NoiseAndLegacy

relays, others :: [SocketAddress]
relays = map at [3, 4]
others = map at [5, 6]

-- | Introduce a node to the others and add a friend.
introduce :: SocketAddress -> SocketAddress -> Sim -> Sim
introduce a b sim = foldl' (&) sim $
  [ command a (bootstrapNode (dhtNode UDP c sim)) | c <- relays ++ others ] ++
  [ command a (Tcp.addRelay (dhtNode TCP r sim)) | r <- relays ] ++
  [ command a (Messenger.addFriend (realKey b sim)) ]

-- | Alice and Bob are friends. Both know two relays. Alice may have UDP or not.
friendsWith :: Setup -> (Sim -> Sim) -> Sim
friendsWith setup place = runFor (Time.seconds 30) . introduce alice bob . introduce bob alice . place $ foldl' (&) nodes
  [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- relays ++ others, b <- relays ++ others, a /= b ]
  where
    nodes = addNode setup alice . addNode udp bob . flip (foldr (addRelay udp)) relays $
      foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) 0 0)) others

direct, relayed, atHome :: Sim
direct  = friendsWith udp id
relayed = friendsWith tcpOnly id
-- | Both are behind the same router. Their public addresses don't work there.
atHome = friendsWith udp $ \sim -> foldl' (\s a -> setNat a router s) sim [alice, bob]
  where router = Nat (IPv4 $ tupleToHostAddress (198, 18, 0, 2)) SamePort FromAddressesSentTo (Time.seconds 60)

-- | Another address for Alice.
newAddress :: Nat
newAddress = Nat (IPv4 $ tupleToHostAddress (198, 18, 0, 1)) SamePort FromAnyone (Time.seconds 60)

-- | Block UDP in the network of Alice, or stop that.
blockUdp :: Bool -> Sim -> Sim
blockUdp blocked sim = foldl' (\s b -> setUdpCut alice b blocked s) sim (bob : relays ++ others)

-- | Let both write a message every second after the change. Check that the first
-- new messages arrive within this many seconds.
heardAfter :: Int -> (Sim -> Sim) -> Sim -> (Sim, [Bool])
heardAfter seconds change start = heard isMessage say seconds change start
  where
    say b = void . Messenger.sendMessage (realKey b start) MessageNormal

-- | The same in the group.
heardInGroup :: Int -> (Sim -> Sim) -> Sim -> (Sim, [Bool])
heardInGroup = heard isGroupMessage (const sayInGroup)

isMessage, isGroupMessage :: Event -> Bool
isMessage = \case { FriendMessage {} -> True; _ -> False }
isGroupMessage = \case { GroupMessage {} -> True; _ -> False }

sayInGroup :: ByteString -> App ()
sayInGroup = void . Group.sendMessage 0 MessageNormal

-- | Get different moments. The relays ping every 30 s.
moments :: Sim -> [Sim]
moments = take 3 . iterate (runFor (Time.seconds 10))

heard :: (Event -> Bool) -> (SocketAddress -> ByteString -> App ()) -> Int -> (Sim -> Sim) -> Sim -> (Sim, [Bool])
heard isMessage say seconds change start = (end, [ any (isMessage . snd) (drop (length (eventsOf a start)) (eventsOf a end)) | a <- [alice, bob] ])
  where
    end = foldl' (\sim n -> runFor (Time.seconds 1) $ foldl' (&) sim [ command a (say b (Char8.pack (show n))) | (a, b) <- [(alice, bob), (bob, alice)] ])
      (change start) [1 .. seconds]

-- | Create a group for both.
inGroup :: Sim -> Sim
inGroup sim = runFor (Time.seconds 10) $ answering join (Time.seconds 5) (command alice create sim)
  where create = Group.createGroup True "group" "Alice" >>= mapM_ (\g -> void (Group.inviteFriend g (realKey bob sim)))

-- | Return the friend statuses that the clients received since an earlier state.
statuses :: Sim -> Sim -> [[ConnectionStatus]]
statuses start end =
  [ [ status | (_, FriendConnectionChanged _ status) <- drop (length (eventsOf a start)) (eventsOf a end) ] | a <- [alice, bob] ]

-- | Move this relay far away. A message takes 40 ms over the other one, and 320 ms
-- over this one.
farAway :: SocketAddress -> Sim -> Sim
farAway relay = setDistance relay (Time.milliseconds 140)

-- | Check if messages arrive within 100 ms, in both directions.
quick :: Sim -> [Bool]
quick start = [ any (isMessage . snd) (drop (length (eventsOf b start)) (eventsOf b end)) | (a, b) <- both, let end = runFor (Time.milliseconds 100) (say a b start) ]
  where
    both = [(alice, bob), (bob, alice)]
    say a b = command a . void $ Messenger.sendMessage (realKey b start) MessageNormal "hello"

-- | Let the first one send to the other one over this relay.
sendOver :: SocketAddress -> SocketAddress -> SocketAddress -> Sim -> Sim
sendOver relay a b sim = command a (void . Connection.withSession (realKey b sim) $ SecureSession.useLink link) sim
  where link = NodeInfo TCP relay (publicKey (dhtNode UDP b sim))

spec :: Spec
spec = describe "Two friends" $ do
  it "use a relay when UDP stops, and UDP when it works again" $ do
    let (blocked, arrived) = heardAfter 2 (blockUdp True) direct
        back = runFor (Time.seconds 20) (blockUdp False blocked)
    (arrived, statuses direct blocked, statuses blocked back)
      `shouldBe` ([True, True], replicate 2 [ConnectedTcp], replicate 2 [ConnectedUdp])

  it "find each other through a relay when only the old address is wrong" $ do
    let gone = runFor (Time.seconds 40) (setDown alice True direct)
        back = runFor (Time.seconds 12) . setDown alice False $ blockUdp True gone
    (map last (statuses direct gone), statuses gone back) `shouldBe` (replicate 2 NotConnected, replicate 2 [ConnectedTcp])

  it "use another relay when one goes silent" $ do
    let silent = [ heardAfter 2 (setSilent r True) relayed | r <- relays ]
    [ (arrived, statuses relayed end) | (end, arrived) <- silent ] `shouldBe` replicate 2 ([True, True], [[], []])

  -- We only connect to that relay again when the other one goes silent.
  it "use a relay again that failed earlier" $ do
    let back seconds r = runFor (Time.seconds seconds) . setSilent r False . runFor (Time.seconds 60) $ setSilent r True relayed
        silent = [ (start, heardAfter 2 (setSilent r True) start) | seconds <- [2, 20, 100], (r, other) <- zip relays (reverse relays), let start = back seconds other ]
    [ (arrived, statuses start end) | (start, (end, arrived)) <- silent ] `shouldBe` replicate 6 ([True, True], [[], []])

  it "take the closer relay, also while they write all the time" $ do
    let say a b sim = command a (void $ Messenger.sendMessage (realKey b sim) MessageNormal "hello") sim
        writing change times start = foldl' (\sim _ -> runFor (Time.milliseconds 300) . say alice bob . say bob alice $ change sim) start [1 .. times :: Int]
        -- First, they get used to the relay that is far away.
        far r = writing (sendOver r alice bob . sendOver r bob alice) 100 (farAway r relayed)
    [ quick (runFor (Time.seconds 1) (wait (far r))) | r <- relays, wait <- [runFor (Time.seconds 150), writing id 500] ] `shouldBe` replicate 4 [True, True]

  -- Such a relay can still say that the friend is there.
  it "don't take a closer relay that doesn't deliver" $ do
    let end r other = runFor (Time.seconds 150) . setSilent other True $ farAway r relayed
    [ snd (heardAfter 1 id (end r other)) | (r, other) <- zip relays (reverse relays) ] `shouldBe` replicate 2 [True, True]

  -- toxcore always takes the first relay in the list, and only answers there.
  describe "if one of them always uses the relay that is far away" $ do
    let bobOn r = sendOver r bob alice . command bob (void . Connection.withSession (realKey alice relayed) . modify $ \s ->
          s { SecureSession.ssReportedOn = Just (Time.fromSeconds 1000000) })
        during r step start = foldl' (\sim n -> runFor (Time.milliseconds 20) . step n $ bobOn r sim) start
        apart = [ (r, other, during r (const id) (farAway r relayed) [1 .. 7500 :: Int]) | (r, other) <- zip relays (reverse relays) ]
        sound from to sim = command from (void $ Messenger.sendCustomPacket (const True) False (realKey to sim) (Char8.pack "\200sound")) sim
        talk r start count = during r (\_ -> sound alice bob . sound bob alice) start [1 .. count :: Int]

    it "the other one stays on the closer relay" $
      [ take 1 (quick (during r (const id) start [1 .. n])) | (r, _, start) <- apart, n <- [0, 5 .. 25] ] `shouldBe` replicate 12 [True]

    it "the other one stays on the closer relay during a call" $
      [ take 1 (quick (talk r start n)) | (r, _, start) <- apart, n <- [20, 40 .. 200] ] `shouldBe` replicate 20 [True]

    it "the other one sends less than a packet per second when nothing happens" $ do
      let sent = peekAt alice (gets (fmap (Nonce.nonceToInteger . SecureSession.ssSentNonce) . (Connection.fcSession =<<) . Map.lookup (realKey bob relayed) . Connection.friends . connManager))
      [ (-) <$> sent (during r (const id) start [1 .. 3000]) <*> sent start | (r, _, start) <- apart ] `shouldSatisfy` all (maybe False (<= 40))

    it "the other one leaves the closer relay when it goes silent" $ do
      let say sim = command alice (void $ Messenger.sendMessage (realKey bob sim) MessageNormal "hello") sim
          arrived start end = any (isMessage . snd) $ drop (length (eventsOf bob start)) (eventsOf bob end)
      [ arrived start (during r (const id) (say (setSilent other True start)) [1 .. 75]) | (r, other, start) <- apart ] `shouldBe` [True, True]

    -- The gap is about as long as if both used that relay.
    it "they hear each other again when the closer relay goes silent during a call" $ do
      let sounds a sim = length [ () | (_, FriendLossyPacket {}) <- eventsOf a sim ]
          heardOf r other start = [ sounds a (talk r (setSilent other True start) 150) - sounds a start | a <- [alice, bob] ]
      [ heardOf r other (talk r start 25) | (r, other, start) <- apart ] `shouldSatisfy` all (all (> 45))

  it "use another relay when one goes silent while UDP is blocked" $ do
    let blocked = fst $ heardAfter 5 (blockUdp True) direct
    [ snd (heardAfter 2 (setSilent r True) blocked) | r <- relays ] `shouldBe` replicate 2 [True, True]

  -- Nobody has to answer sound. The regular pings are 8 s apart, so we try different
  -- moments. Half of the sound is 1.5 s.
  it "hear each other again when UDP stops during a call" $ do
    let sound from to = command from . void $ Messenger.sendCustomPacket (const True) False (realKey to direct) (Char8.pack "\200sound")
        talk packets sim = foldl' (\s _ -> runFor (Time.milliseconds 20) . sound alice bob $ sound bob alice s) sim [1 .. packets :: Int]
        sounds a sim = length [ () | (_, FriendLossyPacket {}) <- eventsOf a sim ]
        heardOf start = [ sounds a (talk 150 (blockUdp True start)) - sounds a start | a <- [alice, bob] ]
    map (heardOf . talk 10) (take 4 (iterate (runFor (Time.seconds 2)) direct)) `shouldSatisfy` all (all (> 75))

  -- Here, the connection to the relay is busy most of the time.
  it "send a file through a relay as fast as the line allows, and sound at the same time" $ do
    let fast = setLine alice (Line 4000000 (Time.milliseconds 50)) relayed
        offered = command alice (void $ Messenger.sendFile (realKey bob fast) 0 100000000 (Char8.replicate 32 'i') "film") fast
        client _ = \case
          FileReceive pk n _ _ _ _ -> void $ Messenger.controlFile pk (Messenger.Incoming n) Messenger.FileResume
          FileChunkRequest pk n position size -> void $ Messenger.sendFileChunk pk n position (Char8.replicate size 'x')
          _ -> pure ()
        sound = command alice . void $ Messenger.sendCustomPacket (const True) False (realKey bob fast) (Char8.pack "\200sound")
        end = foldl' (\sim _ -> answering client (Time.milliseconds 20) (sound sim)) offered [1 .. 100 :: Int]
    sum [ Char8.length bytes | (_, FileReceiveChunk _ _ _ bytes) <- eventsOf bob end ] `shouldSatisfy` (> 3500000)
    length [ () | (_, FriendLossyPacket {}) <- eventsOf bob end ] `shouldSatisfy` (> 90)

  -- Only the first and the last one leave on both ways at once. Without sending all of
  -- them again after the change, this takes 0.2 seconds longer.
  it "lose nothing that was on the way when UDP stops" $ do
    let say sim text = command alice (void $ Messenger.sendMessage (realKey bob direct) MessageNormal text) sim
        end = runFor (Time.milliseconds 600) $ foldl' say (blockUdp True direct) (map (Char8.pack . show) [1 .. 8 :: Int])
    [ text | (_, FriendMessage _ _ text) <- eventsOf bob end ] `shouldBe` map (Char8.pack . show) [1 .. 8 :: Int]

  -- Bob doesn't have to answer the sound, so Alice pings. The pings have to wait.
  it "ping at most twice a second while the relays are busy" $ do
    let sound = command alice . void $ Messenger.sendCustomPacket (const True) False (realKey bob relayed) (Char8.pack "\200sound")
        -- As if the system took nothing for a long time.
        busy = command alice $ mapM_ (\r -> relayWritten Nothing (publicKey (dhtNode TCP r relayed)) (-1000000)) relays
        end = runFor (Time.seconds 5) . busy $ sound relayed
        waiting = peekAt alice (gets (fmap SecureSession.sendQueueLength . (Connection.fcSession =<<) . Map.lookup (realKey bob relayed) . Connection.friends . connManager)) end
    waiting `shouldSatisfy` maybe False (<= 12)

  it "write a lot when UDP stops" $ do
    let say from to text = command from (void $ Messenger.sendMessage (realKey to direct) MessageNormal (Char8.pack (show text)))
        end = foldl' (\sim n -> runFor (Time.milliseconds 100) $ say alice bob n sim) (blockUdp True direct) [1 .. 30 :: Int]
    length [ () | (_, FriendMessage {}) <- eventsOf bob end ] `shouldSatisfy` (> 10)

  it "connect to their relays again when a network changes" $ do
    -- They only have one relay and just wrote to each other.
    let oneRelay = fst . heardAfter 5 id . runFor (Time.seconds 5) $ setDown (relays !! 1) True relayed
    [ (arrived, statuses start end) | start <- oneRelay : moments relayed, let (end, arrived) = heardAfter 3 (loseRelays alice) start ]
      `shouldBe` replicate 4 ([True, True], [[], []])

  it "talk through a relay while a new address isn't known" $ do
    snd (heardAfter 3 (setNat alice newAddress . loseRelays alice) direct) `shouldBe` [True, True]

  -- Alice only uses this relay because of Bob. She learns his new DHT key from the
  -- handshake that he sends there.
  it "find each other over the relay of one who restarts, before the onion does" $ do
    let onlyRelay = relays !! 1
        withRelay a relay b sim = foldl' (&) sim $
          [ command a (bootstrapNode (dhtNode UDP c sim)) | c <- relays ++ others ] ++
          [ command a (Tcp.addRelay (dhtNode TCP relay sim)), command a (Messenger.addFriend (realKey b sim)) ]
        nodes = addNode tcpOnly alice . addNode tcpOnly bob . flip (foldr (addRelay udp)) relays $
          foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) 0 0)) others
        known = foldl' (&) nodes [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- relays ++ others, b <- relays ++ others, a /= b ]
        start = runFor (Time.seconds 60) . withRelay alice (head relays) bob $ withRelay bob onlyRelay alice known
        keys = peekAt bob (gets (Connection.ourRealKeys . connManager)) start
        again = withRelay bob onlyRelay alice (addNodeWith tcpOnly keys bob start)
        found = command bob . void . Connection.handleOnionEvent $
          Onion.FriendDhtPkFound (realKey alice start) (publicKey (dhtNode UDP alice start)) [dhtNode TCP onlyRelay start]
        sim = runFor (Time.milliseconds 700) . found $ runFor (Time.milliseconds 300) again
    [ status | (_, FriendConnectionChanged _ status) <- eventsOf bob sim ] `shouldBe` [ConnectedTcp]

  -- Many routers do this at night. Then they have a new address.
  it "talk again when the router of one was gone for some time" $ do
    let back = loseRelays alice . setSilent alice False
        gone seconds = fst $ heardAfter seconds (setSilent alice True) relayed
    [ snd (heardAfter 3 back (gone seconds)) | seconds <- [3, 8, 15, 25] ] `shouldBe` replicate 4 [True, True]
    -- Now only Alice writes, and only once.
    let start = command alice (void $ Messenger.sendMessage (realKey bob direct) MessageNormal "hello") $ setSilent alice True direct
        arrived = any (isMessage . snd) . drop (length (eventsOf bob start)) . eventsOf bob
    [ arrived . runFor (Time.seconds 2) . setNat alice newAddress . back $ runFor (Time.seconds seconds) start | seconds <- [3, 8, 15, 21] ]
      `shouldBe` replicate 4 True

  it "ask once a second where a relay says again and again that the friend is back" $ do
    let gone = runFor (Time.seconds 3) . command alice (void $ Messenger.sendMessage (realKey bob relayed) MessageNormal "hello") $ setDown bob True relayed
        link = NodeInfo TCP (at 3) (publicKey (dhtNode UDP bob relayed))
        again sim _ = runFor (Time.milliseconds 10) $ command alice (void $ Connection.linkAppeared link) sim
        sent = peekAt alice (gets (fmap (Nonce.nonceToInteger . SecureSession.ssSentNonce) . (Connection.fcSession =<<) . Map.lookup (realKey bob relayed) . Connection.friends . connManager))
    (-) <$> sent (foldl' again gone [1 .. 150 :: Int]) <*> sent (runFor (Time.milliseconds 1500) gone) `shouldSatisfy` maybe False (<= 4)

  it "don't hurry to connect to relays when only the friend is gone" $ do
    let attempts sim = length [ () | (_, line) <- logOf alice sim, "Connecting to TCP relay" `Text.isPrefixOf` line ]
        gone = fst $ heardAfter 30 (setDown (relays !! 1) True . setDown bob True) relayed
    attempts gone - attempts relayed `shouldSatisfy` (<= 4)

  -- A group has relay connections of its own.
  it "talk in a group again when a network changes" $
    map (snd . heardInGroup 11 (loseRelays alice)) (moments (inGroup relayed)) `shouldBe` replicate 3 [True, True]

  it "hear each other in a group again when a network changes and only one writes" $ do
    let onlyBob to text = when (to == alice) (sayInGroup text)
    [ take 1 arrived | start <- moments (inGroup relayed), let (_, arrived) = heard isGroupMessage onlyBob 21 (loseRelays alice) start ]
      `shouldBe` replicate 3 [True]

  it "talk in a group through a relay when UDP stops" $
    snd (heardInGroup 5 (blockUdp True) (inGroup direct)) `shouldBe` [True, True]

  it "talk directly in a group once they have found each other at home" $ do
    let found = foldl' (&) group [ command a (Connection.setFriendIpPort (realKey b group) (dhtNode UDP b group)) | (a, b) <- [(alice, bob), (bob, alice)] ]
        group = inGroup atHome
        later = runFor (Time.seconds 30) found
        alone sim = foldl' (\s relay -> setDown relay True s) sim relays
    statuses atHome group `shouldBe` [[], []]
    statuses group later `shouldBe` [[ConnectedUdp], [ConnectedUdp]]
    map (\sim -> snd (heardInGroup 3 alone sim)) [group, later] `shouldBe` [[False, False], [True, True]]

  -- Anyone can join a public group and find out who knocks.
  it "talk directly in a private group at home, even if they aren't friends" $ do
    let home = [ SocketAddress (IPv4 $ tupleToHostAddress (192, 168, 1, n)) 33445 | n <- [2, 3] ]
        router = Nat (IPv4 $ tupleToHostAddress (198, 18, 0, 2)) SamePort FromAddressesSentTo (Time.seconds 60)
        nodes = foldl' (\s a -> setNat a router (addNode udp a s)) (flip (foldr (addRelay udp)) relays $ foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) 0 0)) others) home
        -- After some time, they find each other in the local network.
        online = runFor (Time.seconds 30) $ foldl' (&) nodes $
          [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- relays ++ others ++ home, b <- relays ++ others, a /= b ] ++
          [ command a (Tcp.addRelay (dhtNode TCP b nodes)) | a <- home, b <- relays ]
        founded = runFor (Time.seconds 1) $ command (head home) (void $ Group.createGroup False "public" "founder") online
        chatId = peekAt (head home) (gets (maybe mempty Group.grChatId . Map.lookup 0 . Group.groups . groupChats)) founded
        joined = runFor (Time.seconds 30) $ command (last home) (void $ Group.joinPublicGroup chatId "joiner" "") founded
        closed = runFor (Time.seconds 5) $ command (head home) (void $ Group.setPrivacy 0 True) joined
        find start = runFor (Time.seconds 30) $ foldl' (&) start [ command a (bootstrapNode (dhtNode UDP b start)) | a <- home, b <- home, a /= b ]
        alone sim = foldl' (\s relay -> setDown relay True s) sim relays
        talk start = [ any (isGroupMessage . snd) (drop (length (eventsOf a start)) (eventsOf a end)) | a <- home ]
          where end = runFor (Time.seconds 3) $ foldl' (&) start [ command a (sayInGroup "hello") | a <- home ]
    map talk [closed, alone closed, alone (find closed), alone (find joined)]
      `shouldBe` [[True, True], [False, False], [True, True], [False, False]]

  -- This happens when Alice shares a file. The queue would delay her messages.
  it "only queue a few packets of the group if the relay is busy" $ do
    let share = replicateM_ 10 (Group.sendCustomPacket 0 Nothing False (Char8.replicate 1300 'x'))
        slow = setLine alice (Line 100000 (Time.milliseconds 50)) (inGroup relayed)
        busy = foldl' (\sim _ -> runFor (Time.milliseconds 10) (command alice share sim)) slow [1 .. 100 :: Int]
    peekAt alice (gets (maximum . map socketQueued . Map.elems . relaySockets)) busy `shouldSatisfy` (< 2 * maxLinkQueue)
    snd (heardInGroup 2 id busy) `shouldBe` [True, True]

  -- This happens when somebody with toxcore invited them both.
  it "tell each other their relays in a group where nobody knows any" $ do
    let forgetful sim = runFor (Time.seconds 15) $ foldl' (&) sim [ command a forget | a <- [alice, bob] ]
        forget = Group.getGroup 0 >>= mapM_ (\gr -> forM_ (Map.keys (Group.grPeers gr)) $ \pk -> do
          Group.groupTcp gr (Tcp.removePeer pk)
          Group.modifyPeer 0 pk $ \p -> p { Group.peerRelays = [], Group.peerRelaysShared = Nothing })
    snd (heardInGroup 5 (blockUdp True) (forgetful (inGroup direct))) `shouldBe` [True, True]
