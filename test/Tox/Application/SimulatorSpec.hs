{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Application.SimulatorSpec (spec) where

import           Control.Exception                  (evaluate)
import           Control.Monad                      (void, (<=<))
import qualified Data.ByteString                    as BS
import           Data.Function                      ((&))
import           Data.List                          (foldl')
import           Data.List.NonEmpty                 (nonEmpty)
import qualified Data.List.NonEmpty                 as NonEmpty
import qualified Data.Map                           as Map
import           Data.Maybe                         (mapMaybe)
import           Test.Hspec

import           Tox.Application.Node
import           Tox.Application.State              (conferences, connManager,
                                                     gets, groupChats)
import qualified Tox.Chat.Conference                as Conference
import qualified Tox.Chat.GroupChat                 as Group
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Evaluated                      (fullyEvaluated)
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import qualified Tox.Transport.SecureSession        as SecureSession

-- | An address in the documentation range, so nothing treats it as a LAN
-- address.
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

-- | The connection status of the second, as the first sees it, oldest first.
seen :: Sim -> [ConnectionStatus]
seen sim = [ status | (_, FriendConnectionChanged pk status) <- eventsOf (at 1) sim, pk == realKey (at 2) sim ]

link :: Link
link = Link (Time.milliseconds 20) 0 0

-- | Two friends online, among four nodes. That is more than the two other nodes
-- needed for onion paths.
online :: Sim
online = runFor (Time.seconds 60) . introduced addrs $ foldr (addNode udp) (newSim 1 link) addrs
  where addrs = map at [1 .. 4]

-- | Two friends with these handshake modes, among four nodes.
onlineWith :: HandshakeMode -> HandshakeMode -> Sim
onlineWith one two = runFor (Time.seconds 60) . introduced addrs . addNode (Setup True False False one) (at 1)
  . addNode (Setup True False False two) (at 2) $ foldr (addNode udp) (newSim 1 link) (drop 2 addrs)
  where addrs = map at [1 .. 4]

seenBy2 :: Sim -> [ConnectionStatus]
seenBy2 sim = [ status | (_, FriendConnectionChanged pk status) <- eventsOf (at 2) sim, pk == realKey (at 1) sim ]

-- | Whether the session of the first friend with the second has Noise keys.
usesNoise :: Sim -> Maybe Bool
usesNoise sim = peekAt (at 1) (gets (fmap noise . lookupKeys . connManager)) sim
  where
    lookupKeys cm = Map.lookup (realKey (at 2) sim) (Connection.friends cm) >>= Connection.fcSession >>= SecureSession.ssKeys
    noise keys = case SecureSession.skCipher keys of
      SecureSession.NoiseCipher {}  -> True
      SecureSession.LegacyCipher {} -> False

-- | A host in a range that nothing treats as a LAN.
publicHost :: Int -> HostAddress
publicHost n = IPv4 $ tupleToHostAddress (198, 18, 0, fromIntegral n)

-- | Two friends, each behind a NAT of the kind, among four nodes without, one
-- of which is the friends' relay.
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

-- | The first friend sends the second 200 numbered packets at once, over lossy
-- links, to a client with 'floodRoom'.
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

  describe "with each pair of handshake modes" $ do
    let connects one two noise = do
          let sim = onlineWith one two
          (take 1 (seen sim), take 1 (seenBy2 sim), usesNoise sim) `shouldBe` ([ConnectedUdp], [ConnectedUdp], Just noise)
    it "uses Noise when both have it" $ connects NoiseAndLegacy NoiseAndLegacy True
    it "uses Noise with a peer that has only Noise" $ connects NoiseOnly NoiseAndLegacy True
    it "falls back to the legacy handshake with a peer that has only that" $ connects NoiseAndLegacy LegacyOnly False
    it "falls back the same when the other started" $ connects LegacyOnly NoiseAndLegacy False
    it "never connects with only Noise to only legacy" $ do
      let sim = onlineWith NoiseOnly LegacyOnly
      (seen sim, seenBy2 sim) `shouldBe` ([], [])

  -- A path from a relay needs two nodes with UDP after it. Long enough for the
  -- pings of the relay and our own.
  it "connects two friends without UDP through a relay, and stays" $ do
    let friends = map at [1, 2]
        others = map at [3 .. 8]
        nodes = addRelay udp (at 3) . foldr (addNode udp) (foldr (addNode tcpOnly) (newSim 1 link) friends) $ drop 1 others
        relays = [ command a (Tcp.addRelay (dhtNode TCP (at 3) nodes)) | a <- friends ]
        sim = runFor (Time.seconds 120) . introduced (friends ++ others) $ foldl' (&) nodes relays
    seen sim `shouldBe` [ConnectedTcp]

  -- The onion paths of the node start at its relay, so it doesn't wait for the
  -- next upkeep 2 s later.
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
        peers = peekAt (at 1) (gets (maybe 0 (Map.size . Conference.cfPeers) . Map.lookup 0 . Conference.conferences . conferences))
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

  -- The joiner has only the chat ID, and only our own nodes store group
  -- announcements.
  it "finds a public group's founder through the onion" $ do
    let addrs = map at [1 .. 6]
        base = foldr (addNode udp) (newSim 1 link) addrs
        net = runFor (Time.seconds 60) $ foldl' (&) base
          [ command a (bootstrapNode (dhtNode UDP b base)) | a <- addrs, b <- addrs, a /= b ]
        founded = runFor (Time.seconds 1) $ command (at 1) (void $ Group.createGroup False "public" "founder") net
        chatId = peekAt (at 1) (gets (maybe BS.empty Group.grChatId . Map.lookup 0 . Group.groups . groupChats)) founded
        joined = runFor (Time.seconds 60) $ command (at 2) (void $ Group.joinPublicGroup chatId "joiner" "") founded
    [ () | (_, GroupPeerJoin {}) <- eventsOf (at 2) joined ] `shouldNotBe` []

  -- At the start, then only for DHT and onion maintenance every 2 s.
  it "sleeps while it has nothing to do" $ do
    let alone = runFor (Time.seconds 60) $ addNode udp (at 1) (newSim 1 link)
    wakeUps (at 1) alone `shouldBe` 1 + 60 `div` 2

  -- DHT and onion maintenance every 2 s, the session keepalive as often, and a
  -- few more for pings and their answers.
  it "sleeps while a friend is online but quiet" $
    wakeUps (at 1) (runFor (Time.seconds 60) online) - wakeUps (at 1) online `shouldSatisfy` (< 120)

  -- toxcore moves us off UDP when it hears nothing from us there for 8 s,
  -- counted in whole seconds.
  it "keeps a quiet friend hearing from it over UDP, with room for two losses" $ do
    let session = Connection.fcSession <=< Map.lookup (realKey (at 1) online) . Connection.friends . connManager
        heard = peekAt (at 2) (gets (SecureSession.ssLastUdpRecv <=< session))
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

  -- It still wakes for keepalives, for requests for packets it sent, and for
  -- DHT maintenance.
  it "sleeps while a receipt can't come" $ do
    let gone = setDown (at 2) True online
        sent = command (at 1) (void $ Messenger.sendMessage (realKey (at 2) online) MessageNormal "hi") gone
    wakeUps (at 1) (runFor (Time.seconds 20) sent) - wakeUps (at 1) gone `shouldSatisfy` (< 60)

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

  -- A packet that fills a gap could release all the packets after it at once.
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

  -- Its pings wait behind the data too. The client makes room a tenth of
  -- the time.
  it "keeps a friend online while its client is too far behind to take its data" $ do
    let send = command (at 1) . void $ Messenger.sendCustomPacket clientLossless True (realKey (at 2) online) (BS.pack [160, 0])
        tick = runFor (Time.milliseconds 90) . setClientRoom (at 2) 0
          . runFor (Time.milliseconds 10) . setClientRoom (at 2) 1 . (!! 10) . iterate send
        flooding = iterate tick online !! 400
    drop (length (seenBy2 online)) (seenBy2 flooding) `shouldBe` []

  -- Unevaluated counts would keep the counted packets alive.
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

  it "connects two friends behind symmetric NATs through a relay" $
    seen (behindNats (\host -> Nat host PortPerDestination FromAddressesSentTo (Time.seconds 60))) `shouldBe` [ConnectedTcp]

  -- If we leave without the goodbye, a friend only notices after 32 s.
  it "tells a friend it's going" $ do
    let gone = setDown (at 2) True . runFor (Time.milliseconds 100) $ command (at 2) goodbye online
    seen (runFor (Time.seconds 10) gone) `shouldBe` [ConnectedUdp, NotConnected]
