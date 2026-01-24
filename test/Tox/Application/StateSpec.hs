{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections     #-}
module Tox.Application.StateSpec (spec) where

import           Control.Monad                      (replicateM, void)
import           Control.Monad.State                (get, modify)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.ByteString                    as BS
import           Data.List                          (nub, sort)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust, listToMaybe)
import           Test.Hspec

import           Tox.Application.AppTest            (runApp)
import           Tox.Application.State              hiding (runApp)
import           Tox.Core.Log                       (LogLevel (..), logInfo)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (Timed (..))
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (PlainText (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import           Tox.Crypto.Core.Key                (PublicKey)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (randomNonce)
import           Tox.Evaluated                      (evaluated)
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Network.TCP.Client             (Keys (..),
                                                     RelayConnection (..),
                                                     RouteStatus (..),
                                                     openFrame, packetPing,
                                                     packetRoutingRequest)
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Network.TCP.Pools              as Pools

spec :: Spec
spec =
  describe "App" $ do
    it "gives an evaluated time, so it holds no state" $ do
      (time, ()) <- runApp $ (, ()) <$> askTime
      evaluated time `shouldReturn` True

    it "evaluates each new state, so a step doesn't pile them up" $ do
      (gs, ()) <- runApp $ (, ()) <$> (modify (\gs -> gs { nextSocket = 1 }) >> get)
      evaluated gs `shouldReturn` True

    it "makes a log line only when something reads it" $ do
      outputs <- runApp $ logInfo (error "never read") >> takeOutbox
      [ level | Log level _ <- outputs ] `shouldBe` [LevelInfo]

    it "counts what waits for the system on a relay connection" $ do
      relay <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let node = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 33445) relay
          sent n = relaySend Nothing relay (BS.replicate n 0) >> Tcp.tcpQueue relay
      queues <- runApp $ do
        relayConnect Nothing node
        first <- sent 1000
        second <- sent 10
        relayWritten Nothing relay 1000
        written <- Tcp.tcpQueue relay
        relayConnect Nothing node
        reconnected <- Tcp.tcpQueue relay
        return [first, second, written, reconnected]
      queues `shouldBe` [1000, 1010, 10, 0]

    it "closes a left group's relays when they're due, and not before" $ do
      relay <- KeyPair.publicKey <$> KeyPair.newKeyPair
      keys <- KeyPair.newKeyPair
      let node = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 33445) relay
          closes = Pools.runDue >> takeOutbox >>= \outputs -> return [ (owner, pk) | RelayClose owner pk <- outputs ]
          closing = gets (Pools.nextDue . relayPools)
      (waits, early, due) <- runApp $ do
        Pools.inPool "chat" keys (Tcp.addRelay node)
        Pools.closePool "chat"
        now <- askTime
        waits <- fmap (`Time.diffTime` now) <$> closing
        early <- closes
        closing >>= mapM_ (\t -> modify (\gs -> gs { stepTime = t }))
        (,,) waits early <$> closes
      (Time.toMilliseconds <$> waits, early, due) `shouldBe` (Just 2000, [], [(Just "chat", relay)])

    it "gives up on a relay that doesn't take our handshake in time, and tries again" $ do
      relay <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let node = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 33445) relay
          waits :: Time.Timestamp -> App (Maybe Integer)
          waits start = gets (fmap (Time.toMilliseconds . (`Time.diffTime` start)) . Tcp.nextDue . tcpState)
          ran = Tcp.runDue >> takeOutbox >>= \os -> return (length [ () | RelayClose _ _ <- os ], length [ () | RelayConnect {} <- os ])
      result <- runApp $ do
        start <- askTime
        Tcp.addRelay node >> void takeOutbox
        first <- waits start
        early <- ran
        modify (\gs -> gs { stepTime = Time.addTime start Tcp.connectTimeout })
        late <- ran
        (,,,) first early late <$> waits start
      result `shouldBe` (Just 10000, (0, 0), (1, 1), Just 20000)

    it "tries a peer's relay that failed again when it's named again, not before, while one of ours works" $ do
      [ours, theirs] <- mapM (const relayNode) [(), ()]
      peer <- KeyPair.publicKey <$> KeyPair.newKeyPair
      result <- runApp $ do
        start <- askTime
        Tcp.addRelay ours >> confirmed ours >> void takeOutbox
        Tcp.addPeerRelay peer theirs
        first <- connects
        Tcp.relayClosed (publicKey theirs)
        at start 60 >> Tcp.runDue
        quiet <- connects
        Tcp.addPeerRelay peer theirs
        (first, quiet,) <$> connects
      result `shouldBe` (1, 0, 1)

    it "tries a relay that worked once more at once when it closes, and then waits" $ do
      [ours, theirs] <- mapM (const relayNode) [(), ()]
      peer <- KeyPair.publicKey <$> KeyPair.newKeyPair
      result <- runApp $ do
        start <- askTime
        Tcp.addRelay ours >> confirmed ours
        Tcp.addPeerRelay peer theirs >> confirmed theirs >> void takeOutbox
        at start 10
        Tcp.relayClosed (publicKey theirs)
        again <- connects
        Tcp.relayClosed (publicKey theirs)
        failed <- connects
        at start 60 >> Tcp.runDue
        (again, failed,) <$> connects
      result `shouldBe` (1, 0, 0)

    it "tries all our relays again when the last of them that worked closes" $ do
      [working, failing] <- mapM (const relayNode) [(), ()]
      result <- runApp $ do
        start <- askTime
        Tcp.addRelay working >> confirmed working >> Tcp.addRelay failing >> void takeOutbox
        Tcp.relayClosed (publicKey failing)
        at start 60 >> Tcp.runDue
        quiet <- connects
        Tcp.relayClosed (publicKey working)
        atOnce <- connects
        at start 70 >> Tcp.runDue
        (quiet, atOnce,) <$> connects
      result `shouldBe` (0, 1, 2)

    it "tells a peer the relay that it's on, and all others in turns" $ do
      ours <- replicateM 4 relayNode
      peer <- KeyPair.publicKey <$> KeyPair.newKeyPair
      (told, before) <- runApp $ do
        mapM_ (\relay -> Tcp.addRelay relay >> confirmed relay) ours
        before <- replicateM 100 (Tcp.relaysFor Nothing)
        Tcp.addPeerRelay peer (head ours)
        (, before) <$> replicateM 100 (Tcp.relaysFor (Just peer))
      (nub (map (take 1) told), sort (nub (map (!! 1) told))) `shouldBe` ([take 1 ours], sort (drop 1 ours))
      sort (nub (map head before)) `shouldBe` sort ours

    -- A friend can claim the DHT key of another friend and run a relay that lies about it.
    it "answers a peer on the relay it came through, whatever another relay says" $ do
      ours <- relayNode
      lying <- otherRelayNode
      peer <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let route = gets (listToMaybe . Tcp.peerRoutes (NodeInfo TCP (address ours) peer) . tcpState)
      routes <- runApp $ do
        mapM_ (\relay -> Tcp.addRelay relay >> confirmed relay) [ours, lying]
        never <- says lying peer RouteOnline >> route
        gone <- says ours peer RouteRegistered >> route
        back <- says ours peer RouteOnline >> route
        return [never, gone, back]
      routes `shouldBe` [Just (publicKey ours, False), Just (publicKey lying, True), Just (publicKey ours, True)]

    it "sends packets that are too big for out of band through a relay that routes to the peer" $ do
      (ours, other) <- (,) <$> relayNode <*> otherRelayNode
      peer <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let link = NodeInfo TCP (address ours) peer
          sends size = do
            void takeOutbox
            done <- Tcp.sendToPeer link (BS.replicate size 1)
            (\outputs -> (done, [ relay | RelaySend _ relay _ _ <- outputs ])) <$> takeOutbox
      (sent, waiting) <- runApp $ do
        mapM_ (\relay -> Tcp.addRelay relay >> confirmed relay) [ours, other]
        says other peer RouteOnline
        big <- sends 1025
        waiting <- (,) <$> Tcp.peerQueue link <*> Tcp.tcpQueue (publicKey other)
        (, waiting) . (big :) . pure <$> sends 1024
      sent `shouldBe` [(True, [publicKey other]), (True, [publicKey ours])]
      waiting `shouldSatisfy` \(link', queue) -> link' == queue && queue > 1025

    -- With a ping first, all routes are gone for a moment. toxcore leaves the relay then.
    it "asks a new relay connection for all routes before anything else" $ do
      node <- relayNode
      (temp, peers) <- (,) <$> KeyPair.newKeyPair <*> replicateM 2 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      (nonce, first) <- (,) <$> randomNonce <*> randomNonce
      packets <- runApp $ do
        mapM_ (`Tcp.addPeerRelay` node) peers >> void takeOutbox
        relay <- gets (fromJust . Map.lookup (publicKey node) . Tcp.tsRelays . tcpState)
        let hello = Box.encrypt (rcHandshakeKey relay) nonce (PlainText (Sodium.encode (KeyPair.publicKey temp) <> Sodium.encode first))
            keys = Keys (fromJust (CombinedKey.precompute (KeyPair.secretKey temp) (KeyPair.publicKey (rcTempKeys relay)))) first (rcSentNonce relay)
            open k bytes = case openFrame bytes k of { Right (Just (plain, k', rest)) -> plain : open k' rest; _ -> [] }
        _ <- Tcp.handleRelayBytes (publicKey node) (Sodium.encode nonce <> Box.unCipherText hello)
        open keys . BS.concat <$> (takeOutbox >>= \outputs -> return [ bytes | RelaySend _ _ _ bytes <- outputs ])
      map BS.head packets `shouldBe` [packetRoutingRequest, packetRoutingRequest, packetPing]
      sort (map (BS.drop 1) (take 2 packets)) `shouldBe` sort (map Sodium.encode peers)

    it "takes input only from a relay connection's latest socket" $ do
      relay <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let node = NodeInfo TCP (SocketAddress (IPv4 0x0100007f) 33445) relay
      current <- runApp $ do
        relayConnect Nothing node
        relayConnect Nothing node
        replaced <- mapM (currentSocket Nothing relay) [0, 1]
        relayClose Nothing relay
        closed <- currentSocket Nothing relay 1
        return (replaced, closed)
      current `shouldBe` ([False, True], False)

relayNode :: IO NodeInfo
relayNode = NodeInfo TCP (SocketAddress (IPv4 (tupleToHostAddress (198, 51, 100, 1))) 33445) . KeyPair.publicKey <$> KeyPair.newKeyPair

-- | Create a relay at another address.
otherRelayNode :: IO NodeInfo
otherRelayNode = (\node -> node { address = SocketAddress (IPv4 (tupleToHostAddress (198, 51, 100, 2))) 33445 }) <$> relayNode

-- | Set the status of the route to a peer on a relay.
says :: NodeInfo -> PublicKey -> RouteStatus -> App ()
says relay peer status = modify $ \gs -> gs { tcpState = (tcpState gs)
  { Tcp.tsRelays = Map.adjust (\rc -> rc { rcRoutes = Map.fromList [(16, (peer, status))] }) (publicKey relay) (Tcp.tsRelays (tcpState gs)) } }

-- | Mark the relay handshake as accepted.
confirmed :: NodeInfo -> App ()
confirmed relay = modify $ \gs -> gs { tcpState = (tcpState gs)
  { Tcp.tsRelays = Map.adjust (\rc -> rc { rcKeys = Just (Keys (rcHandshakeKey rc) (rcSentNonce rc) (rcSentNonce rc)), rcConfirmed = True })
      (publicKey relay) (Tcp.tsRelays (tcpState gs)) } }

-- | Count relay connections started since the previous check.
connects :: App Int
connects = (\os -> length [ () | RelayConnect {} <- os ]) <$> takeOutbox

-- | Set the time to this many seconds after the start.
at :: Time.Timestamp -> Integer -> App ()
at start seconds = modify $ \gs -> gs { stepTime = Time.addTime start (Time.seconds seconds) }

