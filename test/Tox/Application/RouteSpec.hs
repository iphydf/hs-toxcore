{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
-- | Change the network of one of two friends. We don't tell the nodes or the
-- clients.
module Tox.Application.RouteSpec (spec) where

import           Control.Monad                      (forM_, void, when)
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
                                                     gets, relayBusy)
import qualified Tox.Chat.GroupChat                 as Group
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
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
friendsWith :: Setup -> Sim
friendsWith setup = runFor (Time.seconds 30) . introduce alice bob . introduce bob alice $ foldl' (&) nodes
  [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- relays ++ others, b <- relays ++ others, a /= b ]
  where
    nodes = addNode setup alice . addNode udp bob . flip (foldr (addRelay udp)) relays $
      foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) 0 0)) others

direct, relayed :: Sim
direct  = friendsWith udp
relayed = friendsWith tcpOnly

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

  -- Only the first and the last one leave on both ways at once. Without sending all of
  -- them again after the change, this takes 0.2 seconds longer.
  it "lose nothing that was on the way when UDP stops" $ do
    let say sim text = command alice (void $ Messenger.sendMessage (realKey bob direct) MessageNormal text) sim
        end = runFor (Time.milliseconds 600) $ foldl' say (blockUdp True direct) (map (Char8.pack . show) [1 .. 8 :: Int])
    [ text | (_, FriendMessage _ _ text) <- eventsOf bob end ] `shouldBe` map (Char8.pack . show) [1 .. 8 :: Int]

  -- Bob doesn't have to answer the sound, so Alice pings. The pings have to wait.
  it "ping at most twice a second while the relays are busy" $ do
    let sound = command alice . void $ Messenger.sendCustomPacket (const True) False (realKey bob relayed) (Char8.pack "\200sound")
        busy = command alice $ mapM_ (\r -> relayBusy Nothing (publicKey (dhtNode TCP r relayed))) relays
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

  -- This happens when somebody with toxcore invited them both.
  it "tell each other their relays in a group where nobody knows any" $ do
    let forgetful sim = runFor (Time.seconds 15) $ foldl' (&) sim [ command a forget | a <- [alice, bob] ]
        forget = Group.getGroup 0 >>= mapM_ (\gr -> forM_ (Map.keys (Group.grPeers gr)) $ \pk -> do
          Group.groupTcp gr (Tcp.removePeer pk)
          Group.modifyPeer 0 pk $ \p -> p { Group.peerRelays = [], Group.peerRelaysShared = Nothing })
    snd (heardInGroup 5 (blockUdp True) (forgetful (inGroup direct))) `shouldBe` [True, True]
