{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Application.SimulatorSpec (spec) where

import           Control.Exception                  (evaluate)
import           Control.Monad                      (void, (<=<))
import           Data.Bifunctor                     (first)
import qualified Data.ByteString                    as BS
import           Data.Foldable                      (toList)
import           Data.Function                      ((&))
import           Data.List                          (foldl', sort)
import           Data.List.NonEmpty                 (nonEmpty)
import qualified Data.List.NonEmpty                 as NonEmpty
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust, isJust, mapMaybe)
import           Test.Hspec

import           Tox.Application.Node
import           Tox.Application.State              (conferences, connManager,
                                                     dhtState, gets, groupChats)
import qualified Tox.Chat.Conference                as Conference
import qualified Tox.Chat.GroupChat                 as Group
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import qualified Tox.DHT.DhtState                   as DhtState
import           Tox.Evaluated                      (fullyEvaluated)
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Persistence.Groups             as PG
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import qualified Tox.Transport.SecureSession        as SecureSession

-- | Build a TEST-NET-2 address. Non-LAN routing rules apply to this range.
at :: Int -> SocketAddress
at n = SocketAddress (IPv4 $ tupleToHostAddress (198, 51, 100, fromIntegral n)) 33445

udp, tcpOnly :: Setup
udp = Setup True False False SecureSession.NoiseAndLegacy
tcpOnly = Setup False False False SecureSession.NoiseAndLegacy

-- | Nodes that know each other, the first two friends.
introduced :: [SocketAddress] -> Sim -> Sim
introduced addrs sim = foldl' (&) sim $
  [ command a (bootstrapNode (dhtNode UDP b sim)) | a <- addrs, b <- addrs, a /= b ] ++
  [ command a (Messenger.addFriend (realKey b sim)) | (a, b) <- [(at 1, at 2), (at 2, at 1)] ]

-- | Return friend connection states observed by node 1 in chronological order.
seen :: Sim -> [ConnectionStatus]
seen sim = [ status | (_, FriendConnectionChanged pk status) <- eventsOf (at 1) sim, pk == realKey (at 2) sim ]

link :: Link
link = Link (Time.milliseconds 20) 0 0

-- | Two friends online, among four nodes. That is more than the two other nodes
-- needed for onion paths.
online :: Sim
online = runFor (Time.seconds 60) . introduced addrs $ foldr (addNode udp) (newSim 1 link) addrs
  where addrs = map at [1 .. 4]

-- | Start two friends in a network of 20 nodes. They know two relays, so many of the
-- nodes, and 12 others that are gone.
friendsWith :: Int -> Setup -> Sim
friendsWith count setup = foldl' (&) joined $
  [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- us, b <- take count others ++ gone ] ++
  [ command a (Tcp.addRelay (dhtNode TCP b nodes)) | a <- us, b <- relays ] ++
  [ command a (Messenger.addFriend (realKey b joined)) | (a, b) <- [(at 1, at 2), (at 2, at 1)] ]
  where
    us = map at [1, 2]
    others = map at [11 .. 30]
    gone = map at [31 .. 42]
    relays = take 2 others
    nodes = foldl' (\sim a -> setDown a True sim) (foldr (addRelay udp) (foldr (addNode udp) (newSim 1 link) (drop 2 others ++ gone)) relays) gone
    joined = foldr (addNode setup) warm us
    warm = runFor (Time.seconds 60) $ foldl' (&) nodes [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- others, b <- others, a /= b ]

seenBy2 :: Sim -> [ConnectionStatus]
seenBy2 sim = [ status | (_, FriendConnectionChanged pk status) <- eventsOf (at 2) sim, pk == realKey (at 1) sim ]

-- | A host in a range that nothing treats as a LAN.
publicHost :: Int -> HostAddress
publicHost n = IPv4 $ tupleToHostAddress (198, 18, 0, fromIntegral n)

-- | Simulate two NAT-ed friends and four public nodes. One public node acts as
-- a TCP relay.
behindNats :: (HostAddress -> Nat) -> Sim
behindNats nat = runFor (Time.seconds 120) . introduced (friends ++ others) $ foldl' (&) nodes relays
  where
    friends = map at [1, 2]
    others = map at [3 .. 6]
    nodes = foldr (\(n, a) -> setNat a (nat (publicHost n))) relayed (zip [1 ..] friends)
    relayed = addRelay udp (at 3) . foldr (addNode udp) (newSim 1 link) $ friends ++ drop 1 others
    relays = [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- friends ]

-- | The number of events that the flooded client takes at each wake.
floodRoom :: Int
floodRoom = 5

-- | Send 200 numbered packets from node 1 to node 2 over lossy links with
-- buffer size 'floodRoom'.
floodStart :: Sim
floodStart = foldl' (&) (setClientRoom (at 2) floodRoom lossy) (map send [0 .. 199])
  where
    addrs = map at [1 .. 4]
    lossy = runFor (Time.seconds 60) . introduced addrs $
      foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) (Time.milliseconds 5) 0.1)) addrs
    send n = command (at 1) . void $ Messenger.sendCustomPacket clientLossless True (realKey (at 2) lossy) (BS.pack [160, n])

-- | 'floodStart', then each step for 30 s.
flooded :: [Sim]
flooded = floodStart : steps floodStart
  where
    steps sim = maybe [] (\(_, sim') -> sim' : steps sim') (stepUntil (Time.addTime (simTime floodStart) (Time.seconds 30)) sim)

floodTaken :: Sim -> [BS.ByteString]
floodTaken sim = [ BS.drop 1 bytes | (_, FriendLosslessPacket _ bytes) <- eventsOf (at 2) sim ]

spec :: Spec
spec = describe "Simulator" $ do
  it "connects two friends over the DHT" $
    take 1 (seen online) `shouldBe` [ConnectedUdp]

  it "lets nodes with private IPv6 addresses find each other" $ do
    let addrs = [ SocketAddress (IPv6 (0xfd000000, 0, 0, n)) 33445 | n <- [1 .. 3] ]
        nodes = foldr (addNode udp { setupIpv6 = True }) (newSim 1 link) addrs
        sim = runFor (Time.seconds 30) $ foldl' (&) nodes
          [ command a (bootstrapNode (dhtNode UDP (head addrs) nodes)) | a <- drop 1 addrs ]
        known a = sort . map address $ peekAt a (gets (DhtState.closeListNodes . dhtState)) sim
    map known addrs `shouldBe` [ filter (/= a) addrs | a <- addrs ]

  -- There is no other node, for example in a home without internet.
  it "connects two friends if there are only two or three nodes" $ do
    let among count = take 1 . seen . runFor (Time.seconds 40) . introduced addrs $ foldr (addNode udp) (newSim 1 link) addrs
          where addrs = map at [1 .. count]
    map among [2, 3] `shouldBe` replicate 2 [ConnectedUdp]

  it "connects two friends at home without internet, although they know nodes outside" $ do
    let home = [ SocketAddress (IPv4 $ tupleToHostAddress (192, 168, 1, n)) 33445 | n <- [2, 3] ]
        outside = map at [3 .. 8]
        nodes = foldr (`setDown` True) (foldr (addNode udp) (newSim 1 link) (home ++ outside)) outside
        sim = runFor (Time.seconds 40) $ foldl' (&) nodes $
          [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- home, b <- home ++ outside, a /= b ] ++
          [ command a (Messenger.addFriend (realKey b nodes)) | a <- home, b <- home, a /= b ]
    [ status | a <- home, (_, FriendConnectionChanged _ status) <- eventsOf a sim ] `shouldBe` [ConnectedUdp, ConnectedUdp]

  -- Node 1 can't ask its only relay about node 2, because all its paths start there.
  it "delivers a friend request without UDP if the friend comes later" $ do
    let others = map at [3 .. 8]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (addNode tcpOnly (at 1) (newSim 1 link)) $ at 2 : drop 1 others
        meets sim a bs = foldl' (&) sim [ command a (bootstrapNode (dhtNode UDP b sim)) | b <- bs, b /= a ]
        nospam = peekAt (at 2) (Messenger.getsMessenger Messenger.nospamBytes) nodes
        asks = Tcp.addRelay (dhtNode TCP (at 3) nodes) >> void (Messenger.addFriendWithRequest (realKey (at 2) nodes) nospam "hi")
        alone = foldl' (`meets'` others) (setDown (at 2) True nodes) others
        meets' sim = flip (meets sim)
        asked = runFor (Time.seconds 30) . command (at 1) asks $ meets alone (at 1) (take 4 others)
        sim = runFor (Time.seconds 90) $ meets (setDown (at 2) False asked) (at 2) others
    [ text | (_, FriendRequest _ text) <- eventsOf (at 2) sim ] `shouldBe` ["hi"]

  it "connects two friends without UDP through a relay, and stays" $ do
    let friends = map at [1, 2]
        others = map at [3 .. 8]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (foldr (addNode tcpOnly) (newSim 1 link) friends) $ drop 1 others
        relays = [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- friends ]
        sim = runFor (Time.seconds 120) . introduced (friends ++ others) $ foldl' (&) nodes relays
    seen sim `shouldBe` [ConnectedTcp]

  it "is offline without UDP while its relay is gone, and then finds a new friend soon" $ do
    let others = map at [3 .. 8]
        boot addrs sim = foldl' (&) sim [ command a (bootstrapNode (dhtNode UDP b sim)) | a <- addrs, b <- others, a /= b ]
        nodes = boot (at 1 : others) . addRelay udp (at 3) . foldr (addNode udp) (addNode tcpOnly (at 1) (newSim 1 link)) $ drop 1 others
        relayed = runFor (Time.seconds 60) $ command (at 1) (Tcp.addRelay (dhtNode TCP (at 3) nodes)) nodes
        joined = boot [at 2] . addNode udp (at 2) . runFor (Time.seconds 60) $ setDown (at 3) True relayed
        befriended = runFor (Time.seconds 120) $ foldl' (&) joined
          [ command a (Messenger.addFriend (realKey b joined)) | (a, b) <- [(at 1, at 2), (at 2, at 1)] ]
        back = runFor (Time.seconds 5) (setDown (at 3) False befriended)
    [ status | (_, SelfConnectionChanged status) <- eventsOf (at 1) back ] `shouldBe` [ConnectedTcp, NotConnected, ConnectedTcp]
    seen back `shouldBe` [ConnectedTcp]

  -- The other node can't help. It doesn't reach anybody outside either.
  it "connects a friend from a network that blocks UDP, although there's another node in it" $ do
    let office = [ SocketAddress (IPv4 (tupleToHostAddress (192, 168, 1, n))) 33445 | n <- [1, 2] ]
        others = map at [2 .. 8]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (newSim 1 link) $ office ++ filter (/= at 3) others
        cut = foldl' (&) nodes [ setUdpCut a b True | a <- office, b <- others ]
        booted = foldl' (&) cut $ [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- office ++ others, b <- office ++ others, a /= b ]
          ++ [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- office ]
        us = SocketAddress (IPv4 (tupleToHostAddress (192, 168, 1, 1))) 33445
        befriended = foldl' (&) (runFor (Time.seconds 30) booted)
          [ command a (Messenger.addFriend (realKey b nodes)) | (a, b) <- [(us, at 2), (at 2, us)] ]
    [ status | (_, FriendConnectionChanged _ status) <- eventsOf us (runFor (Time.seconds 60) befriended) ] `shouldBe` [ConnectedTcp]

  -- Node onion paths start at the relay immediately. This avoids waiting 2 s
  -- for the next upkeep tick.
  it "connects a friend without UDP within a second of joining" $ do
    let others = map at [3 .. 8]
        boot addrs sim = foldl' (&) sim [ command a (bootstrapNode (dhtNode UDP b sim)) | a <- addrs, b <- others, a /= b ]
        relay a sim = command a (Tcp.addRelay (dhtNode TCP (at 3) sim)) sim
        warm = runFor (Time.seconds 60) . relay (at 2) . boot (at 2 : others) . addRelay udp (at 3)
          . foldr (addNode udp) (addNode tcpOnly (at 2) (newSim 1 link)) $ drop 1 others
        joined = relay (at 1) . boot [at 1] $ addNode tcpOnly (at 1) warm
        befriended = foldl' (&) joined [ command a (Messenger.addFriend (realKey b joined)) | (a, b) <- [(at 1, at 2), (at 2, at 1)] ]
        connected = [ t | (t, FriendConnectionChanged _ ConnectedTcp) <- eventsOf (at 1) (runFor (Time.seconds 5) befriended) ]
    map ((< Time.seconds 1) . (`Time.diffTime` simTime warm)) (take 1 connected) `shouldBe` [True]

  it "connects friends within seconds although most of the nodes that they know are gone" $
    map (not . null . seen . runFor (Time.seconds 8) . friendsWith 4) [udp, tcpOnly] `shouldBe` [True, True]

  it "finds a friend again after all nodes that worked are gone" $ do
    let relays = map at [11, 12]
        old = map at [13 .. 30]
        new = map at [31 .. 42]
        met = runFor (Time.seconds 60) (friendsWith 10 tcpOnly)
        -- Now the 12 others are there instead. We know them since the start.
        swapped = foldr (\a -> setDown a False) (foldr (\a -> setDown a True) met old) new
        ready = runFor (Time.seconds 30) $ foldl' (&) swapped [ command a (bootstrapNode (dhtNode UDP b swapped)) | a <- new, b <- relays ++ new, a /= b ]
        keys = peekAt (at 2) (gets (Connection.ourRealKeys . connManager)) ready
        restarted = addNodeWith tcpOnly keys (at 2) ready
        back = foldl' (&) restarted $
          [ command (at 2) (bootstrapNode (dhtNode UDP b restarted)) | b <- relays ++ new ] ++
          [ command (at 2) (Tcp.addRelay (dhtNode TCP b restarted)) | b <- relays ] ++
          [ command (at 2) (Messenger.addFriend (realKey (at 1) restarted)) ]
    seen back `shouldBe` [ConnectedTcp]
    seen (runFor (Time.seconds 50) back) `shouldBe` [ConnectedTcp, NotConnected, ConnectedTcp]

  it "asks less and less often while all nodes that it knows are gone" $ do
    let asked seconds = maybe 0 Traffic.countTimes . Map.lookup (Traffic.Requests Traffic.AnnounceUs) . trafficOf (at 1) $
          runFor (Time.seconds seconds) (friendsWith 0 tcpOnly)
    (asked 10, asked 600) `shouldSatisfy` \(soon, later) -> soon >= 30 && later < 400

  it "tells the client when a friend moves from a relay to UDP" $ do
    let friends = map at [1, 2]
        others = map at [3 .. 6]
        nodes = setUdpCut (at 1) (at 2) True . addRelay udp (at 3) . foldr (addNode udp) (newSim 1 link) $ friends ++ drop 1 others
        relays = [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- friends ]
        relayed = runFor (Time.seconds 60) . introduced (friends ++ others) $ foldl' (&) nodes relays
        sim = runFor (Time.seconds 120) (setUdpCut (at 1) (at 2) False relayed)
    seen sim `shouldBe` [ConnectedTcp, ConnectedUdp]

  it "comes back once after an outage" $ do
    let outage = setDown (at 1) False . runFor (Time.seconds 300) $ setDown (at 1) True online
    seen (runFor (Time.seconds 60) outage) `shouldBe` [ConnectedUdp, NotConnected, ConnectedUdp]

  it "holds a conference with a friend, and freezes it when it goes" $ do
    let invited = runFor (Time.seconds 2) $ command (at 1)
          (Conference.newConference >>= mapM_ (void . Conference.invite (realKey (at 2) online))) online
        cookies = [ cookie | (_, ConferenceInvite _ _ cookie) <- eventsOf (at 2) invited ]
        joined = runFor (Time.seconds 30) $ foldl' (&) invited
          [ command (at 2) (void $ Conference.join (realKey (at 1) invited) cookie) | cookie <- take 1 cookies ]
        gone = runFor (Time.seconds 70) (setDown (at 2) True joined)
        peers = peekAt (at 1) (gets (maybe 0 (Map.size . Conference.cfPeers . snd) . Map.lookupMin . Conference.conferences . conferences))
    (length cookies, peers joined, peers gone) `shouldBe` (1, 2, 1)

  it "holds a group, and lets a peer go 58 s after it last heard from it" $ do
    let invited = runFor (Time.seconds 2) $ command (at 1)
          (Group.createGroup True "group" "one" >>= mapM_ (\g -> void $ Group.inviteFriend g (realKey (at 2) online))) online
        invites = [ invite | (_, GroupInvite _ invite _) <- eventsOf (at 2) invited ]
        joined = runFor (Time.seconds 20) $ foldl' (&) invited
          [ command (at 2) (void $ Group.acceptInvite (realKey (at 1) invited) invite "two" "") | invite <- take 1 invites ]
        heard = peekAt (at 1) (gets (maybe [] (map Group.peerLastRecv . Map.elems . Group.grPeers) . Map.lookup 0 . Group.groups . groupChats)) joined
        gone = runFor (Time.seconds 70) (setDown (at 2) True joined)
        exits = [ t | (t, GroupPeerExit 0 _ Group.ExitTimeout _ _) <- drop (length (eventsOf (at 1) joined)) (eventsOf (at 1) gone) ]
    (length invites, exits) `shouldBe` (1, map (`Time.addTime` Group.confirmedTimeout) heard)

  -- The friends ask each other at once, and the response of one goes to a
  -- relay that the other isn't on yet for the group.
  it "lets a friend into a group when both use a relay" $ do
    let friends = map at [1, 2]
        others = map at [3 .. 6]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (newSim 1 link) $ friends ++ drop 1 others
        relays = [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- friends ]
        met = runFor (Time.seconds 60) . introduced (friends ++ others) $ foldl' (&) nodes relays
        invited = runFor (Time.seconds 2) $ command (at 1)
          (Group.createGroup True "group" "one" >>= mapM_ (\g -> void $ Group.inviteFriend g (realKey (at 2) met))) met
        invites = [ invite | (_, GroupInvite _ invite _) <- eventsOf (at 2) invited ]
        joined = runFor (Time.seconds 20) $ foldl' (&) invited
          [ command (at 2) (void $ Group.acceptInvite (realKey (at 1) invited) invite "two" "") | invite <- take 1 invites ]
        confirmed a = peekAt a (gets (maybe [] (map Group.peerConfirmed . Map.elems . Group.grPeers) . Map.lookup 0 . Group.groups . groupChats)) joined
    (length invites, confirmed (at 1), confirmed (at 2)) `shouldBe` (1, [True], [True])

  -- The joiner knows only the chat ID. Local nodes store all group
  -- announcements. Another one restarts before it finds anybody.
  it "finds a public group's founder through the onion" $ do
    let addrs = map at [1 .. 6]
        base = foldr (addNode udp) (newSim 1 link) addrs
        net = runFor (Time.seconds 60) $ foldl' (&) base
          [ command a (bootstrapNode (dhtNode UDP b base)) | a <- addrs, b <- addrs, a /= b ]
        founded = runFor (Time.seconds 1) $ command (at 1) (void $ Group.createGroup False "public" "founder") net
        chatId = peekAt (at 1) (gets (maybe BS.empty Group.grChatId . Map.lookup 0 . Group.groups . groupChats)) founded
        joining = runFor (Time.milliseconds 100) $ command (at 2) (void $ Group.joinPublicGroup chatId "joiner" "") founded
        (keys, saved) = peekAt (at 2) ((,) <$> gets (Connection.ourRealKeys . connManager)
          <*> gets (Group.saveGroup <=< Map.lookup 0 . Group.groups . groupChats)) joining
        back = addNodeWith udp keys (at 7) (setDown (at 2) True joining)
        restarted = foldl' (&) back $
          [ command (at 7) (void $ uncurry Group.restoreGroup sg) | Just sg <- [saved] ] ++
          [ command (at 7) (bootstrapNode (dhtNode UDP a back)) | a <- addrs ]
        finds a sim = or [ True | (_, GroupPeerJoin {}) <- eventsOf a (runFor (Time.seconds 60) sim) ]
    (finds (at 2) joining, finds (at 7) restarted) `shouldBe` (True, True)

  -- Here, no node knows all the others. Two members must ask the same ones.
  it "finds public groups in a larger network" $ do
    let addrs = map at [1 .. 24]
        base = foldr (addNode udp) (newSim 1 link) addrs
        net = runFor (Time.seconds 60) $ foldl' (&) base
          [ command a (bootstrapNode (dhtNode UDP b base)) | a <- addrs, b <- take 4 addrs, a /= b ]
        founded = runFor (Time.seconds 10) $ foldl' (&) net (replicate 4 (command (at 1) (void $ Group.createGroup False "public" "founder")))
        chatIds = peekAt (at 1) (gets (map Group.grChatId . Map.elems . Group.groups . groupChats)) founded
        joined = runFor (Time.seconds 20) $ foldl' (&) founded
          [ command (at 2) (void $ Group.joinPublicGroup chatId "joiner" "") | chatId <- chatIds ]
        met = peekAt (at 2) (gets (map (any Group.peerConfirmed . Group.grPeers) . Map.elems . Group.groups . groupChats)) joined
    met `shouldBe` replicate 4 True

  -- Wake once at startup and every 2 s for DHT and onion maintenance.
  it "sleeps while it has nothing to do" $ do
    let alone = runFor (Time.seconds 60) $ addNode udp (at 1) (newSim 1 link)
    wakeUps (at 1) alone `shouldBe` 1 + 60 `div` 2

  -- It can't announce itself for the group then.
  it "sleeps while a public group has neither an address nor a relay" $ do
    let others = map at [3 .. 8]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (addNode tcpOnly (at 1) (newSim 1 link)) $ drop 1 others
        base = foldl' (&) nodes [ command a (bootstrapNode (dhtNode UDP b nodes)) | a <- others, b <- others, a /= b ]
        relayed = runFor (Time.seconds 60) . command (at 1) (void $ Group.createGroup False "public" "founder") $
          command (at 1) (Tcp.addRelay (dhtNode TCP (at 3) nodes)) base
        announced = peekAt (at 1) (gets (fmap (isJust . Group.grAnnounced) . Map.lookup 0 . Group.groups . groupChats))
        gone = runFor (Time.seconds 70) (setDown (at 3) True relayed)
        back = runFor (Time.seconds 60) (setDown (at 3) False gone)
    map announced [relayed, gone, back] `shouldBe` [Just True, Just False, Just True]
    wakeUps (at 1) gone - wakeUps (at 1) relayed `shouldSatisfy` (< 100)

  -- Expect wakeups every 2 s for DHT, onion and session keepalives plus extra
  -- wakeups for pings and replies.
  it "sleeps while a friend is online but quiet" $
    wakeUps (at 1) (runFor (Time.seconds 60) online) - wakeUps (at 1) online `shouldSatisfy` (< 130)

  -- toxcore moves us off UDP when it hears nothing from us there for 8 s,
  -- counted in whole seconds.
  it "keeps a quiet friend hearing from it over UDP, with room for two losses" $ do
    let session = Connection.fcSession <=< Map.lookup (realKey (at 1) online) . Connection.friends . connManager
        heard = peekAt (at 2) (gets (SecureSession.ssLastRecv <=< session))
        times = map NonEmpty.head . NonEmpty.group . mapMaybe heard . take 600 $ iterate (runFor (Time.milliseconds 100)) online
        gaps = zipWith (flip Time.diffTime) times (drop 1 times)
    (* 3) . maximum <$> nonEmpty gaps `shouldSatisfy` maybe False (< Time.seconds 7)

  -- An incoming packet makes us send the next request within a quarter of a
  -- second.
  it "hears at once that a friend has its message" $ do
    let message sim = runFor spacing $ command (at 1) (void $ Messenger.sendMessage (realKey (at 2) online) MessageNormal "hi") sim
        spacing = Time.milliseconds 770
        sent = iterate message online !! 20
        receipts = [ t | (t, FriendReadReceipt _ _) <- drop (length (eventsOf (at 1) online)) (eventsOf (at 1) sent) ]
        delays = zipWith (\i t -> Time.diffTime t (Time.addTime (simTime online) (fromIntegral i * spacing))) [0 :: Int ..] receipts
    (length receipts, maximum <$> nonEmpty delays) `shouldSatisfy` \(n, d) ->
      n == 20 && maybe False (<= Time.milliseconds 250 + 2 * linkDelay link) d

  -- The node still wakes for keepalives, packet retransmission requests and DHT
  -- maintenance.
  it "sleeps while a receipt can't come" $ do
    let gone = setDown (at 2) True online
        sent = command (at 1) (void $ Messenger.sendMessage (realKey (at 2) online) MessageNormal "hi") gone
    wakeUps (at 1) (runFor (Time.seconds 20) sent) - wakeUps (at 1) gone `shouldSatisfy` (< 70)

  it "tells an online friend its relay as soon as it has one" $ do
    let addrs = map at [1 .. 4]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (newSim 1 link) $ filter (/= at 3) addrs
        friends = runFor (Time.seconds 60) (introduced addrs nodes)
        relay = dhtNode TCP (at 3) friends
        relayed = runFor (Time.seconds 5) $ command (at 1) (Tcp.addRelay relay) friends
        told = peekAt (at 2) (gets (maybe [] (map publicKey . Connection.fcRelays) . Map.lookup (realKey (at 1) friends) . Connection.friends . connManager))
    (take 1 (seen friends), publicKey relay `elem` told relayed) `shouldBe` ([ConnectedUdp], True)

  -- Work for each added friend is due straight away, between inputs.
  it "adds many friends at once" $ do
    let added = foldl' (&) (addNode udp (at 1) (newSim 1 link)) [ command (at 1) (Messenger.addFriend pk) | pk <- keys ]
        keys = [ realKey (at n) many | n <- [2 .. 201] ]
        many = foldr (addNode udp . at) (newSim 2 link) [2 .. 201]
    wakeUps (at 1) (runFor (Time.seconds 1) added) `shouldSatisfy` (> 0)

  -- Filling a sequence gap can deliver all subsequent buffered packets
  -- together.
  it "gives a client that's behind no more of a friend's data than it has room for" $ do
    let counts = map (length . floodTaken) flooded
        most = maximum <$> nonEmpty (zipWith (-) (drop 1 counts) counts)
    (most, map BS.unpack (floodTaken (last flooded)))
      `shouldBe` (Just floodRoom, [ [n] | n <- [0 .. 199] ])

  -- Unlike lossless data, lossy data can't wait for the client.
  it "drops a friend's lossy data while its client has no room" $ do
    let send = command (at 1) . void $ Messenger.sendCustomPacket clientLossy False (realKey (at 2) online) (BS.pack [200, 0])
        sent = iterate (runFor (Time.milliseconds 100) . send) (setClientRoom (at 2) 0 online) !! 50
        lossy sim = length [ () | (_, FriendLossyPacket _ _) <- eventsOf (at 2) sim ]
    lossy sent - lossy online `shouldBe` 0

  -- Session pings queue behind data too. The client frees buffer space 10% of
  -- the time.
  it "keeps a friend online while its client is too far behind to take its data" $ do
    let send = command (at 1) . void $ Messenger.sendCustomPacket clientLossless True (realKey (at 2) online) (BS.pack [160, 0])
        tick = runFor (Time.milliseconds 90) . setClientRoom (at 2) 0
          . runFor (Time.milliseconds 10) . setClientRoom (at 2) 1 . (!! 10) . iterate send
        flooding = iterate tick online !! 400
    drop (length (seenBy2 online)) (seenBy2 flooding) `shouldBe` []

  -- Unevaluated counters retain references to counted packets.
  it "keeps its counts evaluated" $ do
    counts <- evaluate (trafficOf (at 1) online)
    fullyEvaluated counts `shouldReturn` True

  it "counts what each node sends and gets, as its core and its shell do" $ do
    let bytes addr what = sum [ Traffic.countBytes c | (w, c) <- Map.toList (trafficOf addr online), what w ]
        overUdp way = \case Traffic.Packets w Traffic.Udp _ -> w == way; _ -> False
        announcing = (== Traffic.Requests Traffic.AnnounceUs)
    [ all (\what -> bytes a what > 0) [overUdp Traffic.Sent, overUdp Traffic.Received, announcing] | a <- map at [1 .. 4] ]
      `shouldBe` replicate 4 True

  it "connects two friends behind NATs that keep their port, punching holes" $
    take 1 (reverse (seen (behindNats (\host -> Nat host SamePort FromAddressesSentTo (Time.seconds 60))))) `shouldBe` [ConnectedUdp]

  -- The older client has to start the session. It needs a relay from us for that.
  it "connects a friend with an older client who can only reach one of our relays" $ do
    let friends = map at [1, 2]
        relays = map at [3 .. 5]
        others = map at [6 .. 8]
        nodes = foldr (addRelay udp) (foldr (addNode udp) (addNode udp { setupHandshake = SecureSession.LegacyOnly } (at 2) (newSim 1 link)) (at 1 : others)) relays
        reaching relay = foldl' (&) (setUdpCut (at 1) (at 2) True nodes) $
          [ setRelayCut (at 2) r True | r <- relays, r /= relay ] ++ [ command a (Tcp.addRelay (dhtNode TCP r nodes)) | a <- friends, r <- relays ]
    [ seen . runFor (Time.seconds 60) . introduced (friends ++ relays ++ others) $ reaching relay | relay <- relays ]
      `shouldBe` replicate 3 [ConnectedTcp]

  it "connects two friends behind symmetric NATs through a relay" $
    seen (behindNats (\host -> Nat host PortPerDestination FromAddressesSentTo (Time.seconds 60))) `shouldBe` [ConnectedTcp]

  -- We search rarely by then, so it takes a while to notice.
  it "finds a friend after 20 minutes although our first hop has moved" $ do
    let helpers = map at [3 .. 14]
        friendKeys = peekAt (at 2) (gets (Connection.ourRealKeys . connManager)) (addNode udp (at 2) (newSim 1 link))
        friendPk = KeyPair.publicKey friendKeys
        joins a pk via sim = foldl' (&) sim [ command a (void $ Messenger.addFriend pk), command a (bootstrapNode (dhtNode UDP via sim)) ]
        alone seed = runFor (Time.seconds 1200) . joins (at 1) friendPk (at 4) . runFor (Time.seconds 60)
          . (\sim -> foldl' (&) sim [ command a (bootstrapNode (dhtNode UDP (at 4) sim)) | a <- helpers ])
          $ foldr (addNode udp) (newSim seed link) (at 1 : helpers)
        firstHop = peekAt (at 1) . Onion.getsOnion $ \o ->
          Map.lookup friendPk (Onion.onionFriends o) >>= \f -> Path.hopNode <$> Map.lookup (Onion.ofFirstHop f) (Path.firstHops (Onion.onionPaths o))
        secondsUntil done = length . takeWhile (not . done) . take 600 . iterate (runFor (Time.seconds 1))
        check seed = (isJust hop, secondsUntil isOnline comes <= 60, secondsUntil ((/= hop) . firstHop) moved <= 180)
          where
            before = alone seed
            hop = firstHop before
            -- It has the same key, but its packets come from another address now.
            moved = foldl' (&) before [ setNat (address node) (Nat (tupleToHostAddress' 203) SamePort FromAnyone (Time.seconds 300)) | node <- toList hop ]
            alive = head [ a | a <- helpers, a `notElem` map address (toList hop) ]
            comes = joins (at 2) (realKey (at 1) moved) alive (addNodeWith udp friendKeys (at 2) moved)
            isOnline = peekAt (at 1) (Messenger.isFriendOnline friendPk)
        tupleToHostAddress' n = IPv4 $ tupleToHostAddress (203, 0, 113, n)
    check 1 `shouldBe` (True, True, True)

  -- Without a goodbye packet a friend detects disconnect after 32 s.
  it "tells a friend it's going" $ do
    let gone = setDown (at 2) True . runFor (Time.milliseconds 100) $ command (at 2) goodbye online
    seen (runFor (Time.seconds 10) gone) `shouldBe` [ConnectedUdp, NotConnected]

  -- Stress the small 4-helper topology where the old joiner was bootstrapped
  -- first, both when reusing the old address/port and on a fresh address.
  it "rejoins a private group through a friend after restart on a 4-helper network" $ do
    let runRejoin seed =
          let helpers = map at [3 .. 6]
              addrs = at 1 : at 2 : helpers
              base = foldr (addNode udp) (newSim seed link) addrs
              met = runFor (Time.seconds 20) (introduced addrs base)
              invited = runFor (Time.seconds 2) $ command (at 1)
                (Group.createGroup True "Lab" "Founder" >>= mapM_ (\g -> void $ Group.inviteFriend g (realKey (at 2) met))) met
              invites = [ invite | (_, GroupInvite _ invite _) <- eventsOf (at 2) invited ]
              joined = runFor (Time.seconds 5) $ foldl' (&) invited
                [ command (at 2) (void $ Group.acceptInvite (realKey (at 1) invited) invite "Joiner" "") | invite <- take 1 invites ]
              oldKeys = peekAt (at 2) (gets (Connection.ourRealKeys . connManager)) joined
              saved = peekAt (at 2) (gets (Group.saveGroup <=< Map.lookup 0 . Group.groups . groupChats)) joined
              forgetful = first (\sg -> sg { PG.groupSavedPeers = PG.SavedPeers [] }) <$> saved
              killed = setDown (at 2) True . runFor (Time.milliseconds 100) $ command (at 2) goodbye joined
              others = at 1 : helpers
              rejoin reuseAddr = (peerJoined, not (null gotMsg))
                where
                  backAddr = if reuseAddr then at 2 else at 7
                  back0 = addNodeWith udp oldKeys backAddr killed
                  restored = foldl' (&) back0 $
                    [ command backAddr (void $ uncurry Group.restoreGroup sg) | Just sg <- [forgetful] ]
                    ++ [ command p (bootstrapNode (dhtNode UDP q back0))
                       | (p, q) <- concat [ [(backAddr, o), (o, backAddr)] | o <- others ] ]
                    ++ [ command backAddr (void $ Messenger.addFriend (realKey (at 1) back0)) ]
                  -- Wait past syncRequestLimit (13 s) so a fast rejoin also
                  -- recovers from founder's 12 s peerSyncLimit and becomes Connected.
                  -- The friends can take 45 s to find each other in such a small
                  -- network.
                  rejoined = runFor (Time.seconds 60) restored
                  peerJoined = not . null $ [ () | (_, GroupPeerJoin 0 _ _) <- eventsOf backAddr rejoined ]
                  sentMsg = runFor (Time.seconds 2) $ command backAddr (void $ Group.sendMessage 0 MessageNormal "back again") rejoined
                  gotMsg = [ txt | (_, GroupMessage 0 _ _ txt _) <- eventsOf (at 1) sentMsg, txt == "back again" ]
          in map rejoin [True, False]
    map runRejoin [1 .. 3] `shouldBe` replicate 3 [(True, True), (True, True)]

  -- If the first probed peer times out before handshaking, periodic re-probing
  -- recovers once the friend is reachable again.
  it "re-probes online friends when a private group loses its only unconfirmed peer" $ do
    let helpers = map at [3 .. 6]
        addrs = at 1 : at 2 : helpers
        base = foldr (addNode udp) (newSim 1 link) addrs
        met = runFor (Time.seconds 20) (introduced addrs base)
        invited = runFor (Time.seconds 2) $ command (at 1)
          (Group.createGroup True "Lab" "Founder" >>= mapM_ (\g -> void $ Group.inviteFriend g (realKey (at 2) met))) met
        invites = [ invite | (_, GroupInvite _ invite _) <- eventsOf (at 2) invited ]
        joined = runFor (Time.seconds 5) $ foldl' (&) invited
          [ command (at 2) (void $ Group.acceptInvite (realKey (at 1) invited) invite "Joiner" "") | invite <- take 1 invites ]
        oldKeys = peekAt (at 2) (gets (Connection.ourRealKeys . connManager)) joined
        saved = fromJust $ peekAt (at 2) (gets (Group.saveGroup <=< Map.lookup 0 . Group.groups . groupChats)) joined
        forgetful = first (\sg -> sg { PG.groupSavedPeers = PG.SavedPeers [] }) saved
        killed = setDown (at 2) True . runFor (Time.milliseconds 100) $ command (at 2) goodbye joined
        others = at 1 : helpers
        back0 = addNodeWith udp oldKeys (at 7) killed
        -- Reconnect as friends first. After restoring, wait just long enough
        -- for the friend-level probe and reply (2 x 20 ms = 40 ms) to add
        -- founder as an unconfirmed peer, then cut UDP so the group handshake
        -- times out after unconfirmedTimeout (12 s) while the friend session
        -- stays online (< 32 s). Only periodic re-probing (22 s) can recover.
        connected = runFor (Time.seconds 15) $ foldl' (&) back0 $
          [ command p (bootstrapNode (dhtNode UDP q back0))
          | (p, q) <- concat [ [(at 7, o), (o, at 7)] | o <- others ] ]
          ++ [ command (at 7) (void $ Messenger.addFriend (realKey (at 1) back0)) ]
        probed = runFor (Time.milliseconds 50) $ command (at 7) (void $ uncurry Group.restoreGroup forgetful) connected
        unconfirmedAtCut = peekAt (at 7) (gets (maybe [] (map Group.peerConfirmed . Map.elems . Group.grPeers) . Map.lookup 0 . Group.groups . groupChats)) probed
        timedOut = runFor (Time.seconds 15) $ setUdpCut (at 1) (at 7) True probed
        peersAfterTimeout = peekAt (at 7) (gets (maybe 0 (Map.size . Group.grPeers) . Map.lookup 0 . Group.groups . groupChats)) timedOut
        recovered = runFor (Time.seconds 30) $ setUdpCut (at 1) (at 7) False timedOut
        joinedAfter = [ () | (_, GroupPeerJoin 0 _ _) <- eventsOf (at 7) recovered ]
    (unconfirmedAtCut, peersAfterTimeout, not (null joinedAfter)) `shouldBe` ([False], 0, True)
