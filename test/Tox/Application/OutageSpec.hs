{-# LANGUAGE OverloadedStrings #-}
-- | Disconnect a node for some minutes.
module Tox.Application.OutageSpec (spec) where

import           Control.Monad                      (replicateM)
import           Control.Monad.Random               (evalRand)
import           Data.Function                      ((&))
import           Data.List                          (foldl', group, unfoldr)
import qualified Data.Map                           as Map
import           Data.Maybe                         (listToMaybe)
import           System.Random                      (mkStdGen)
import           Test.Hspec

import           Tox.Application.Friends            (alice, at, bob)
import           Tox.Application.Node
import           Tox.Application.State              (App, GlobalState (..),
                                                     gets)
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair)
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.Messenger                      as Messenger
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Onion.Operation                as Onion
import           Tox.Simulator
import           Tox.Transport.SecureSession        (HandshakeMode (..))

named :: [SocketAddress]
named = map at [3, 4]

-- | Create the named nodes and some others. All of them bootstrap from the named
-- nodes.
network :: [SocketAddress] -> Sim
network others = foldl' (&) nodes [ tell a nodes | a <- others ++ named ]
  where
    nodes = foldr (addRelay udp) (foldr (addNode udp) (newSim 1 (Link (Time.milliseconds 20) 0 0)) others) named
    udp = Setup True False False NoiseAndLegacy

-- | Bootstrap a node from the named nodes.
tell :: SocketAddress -> Sim -> Sim -> Sim
tell a nodes = command a $ mapM_ (\b -> bootstrapNode (dhtNode UDP b nodes)) (filter (/= a) named)

-- | Disconnect Alice until she has no nodes left.
away :: Sim -> Sim
away = runFor (Time.seconds 140) . setDown alice True

-- | Alice and Bob are friends.
friends :: Sim
friends = runFor (Time.seconds 30) $ foldl' (&) start [ command a (Messenger.addFriend (realKey b start)) | (a, b) <- [(alice, bob), (bob, alice)] ]
  where start = network [alice, bob]

-- | Connect Alice again for some seconds. Return the time until both friends see
-- each other.
meetAgain :: Integer -> Sim -> Maybe TimeDiff
meetAgain seconds gone = maximum <$> mapM seen [alice, bob]
  where
    back = runFor (Time.seconds seconds) (setDown alice False gone)
    seen a = listToMaybe
      [ Time.diffTime t (simTime gone) | (t, FriendConnectionChanged _ ConnectedUdp) <- drop (length (eventsOf a gone)) (eventsOf a back) ]

-- | Stop the named nodes and disconnect Alice.
withoutNamed :: Sim
withoutNamed = away . (\sim -> foldr (`setDown` True) sim named) . runFor (Time.seconds 15) $ network [alice, at 5, at 6]

-- | Count the DHT nodes of Alice.
nodesOf :: Sim -> Int
nodesOf = peekAt alice (gets (length . DhtState.closeListNodes . dhtState))

-- | Get the seconds from now on in which Alice asks nodes.
rounds :: Int -> Sim -> [Int]
rounds seconds sim = [ n | (n, a, b) <- zip3 [1 .. seconds] counts (drop 1 counts), b > a ]
  where
    counts = map asked $ iterate (runFor (Time.seconds 1)) sim
    asked = maybe 0 Traffic.countTimes . Map.lookup nodesRequests . trafficOf alice
    nodesRequests = Traffic.Packets Traffic.Sent Traffic.Udp (PacketKind.kindToByte PacketKind.NodesRequest)

-- | Get the time of each onion request that Alice sends during this many seconds.
onionRequests :: Integer -> Sim -> [Timestamp]
onionRequests seconds start = concat (zipWith new states (drop 1 states))
  where
    end = Time.addTime (simTime start) (Time.seconds seconds)
    states = unfoldr (fmap (\sim -> (sim, snd <$> stepUntil end sim))) (Just start)
    new earlier later = replicate (sent later - sent earlier) (simTime later)
    sent = maybe 0 (fromIntegral . Traffic.countTimes) . Map.lookup requests . trafficOf alice
    requests = Traffic.Packets Traffic.Sent Traffic.Udp (PacketKind.kindToByte PacketKind.OnionRequest0)

spec :: Spec
spec = describe "After an outage" $ do
  -- The rounds are 8 s apart. These moments hit all phases.
  it "friends see each other within 10 s, whenever it ends" $
    map (meetAgain 11) (take 8 (iterate (runFor (Time.seconds 5)) (away friends)))
      `shouldSatisfy` all (maybe False (<= Time.seconds 10))

  -- Routers drop packets if we send thousands in the same moment. Then it takes longer
  -- to find the friends who are online.
  it "a node doesn't look for all its friends in the same moment" $ do
    let keys = map KeyPair.publicKey (evalRand (replicateM 100 newKeyPair) (mkStdGen 1))
        start = runFor (Time.seconds 20) (network (alice : map at [5 .. 20]))
        added = command alice (mapM_ Messenger.addFriend keys) start
        gone = away (runFor (Time.seconds 30) added)
        searched sim = peekAt alice (gets (length . filter (not . Map.null . Onion.ofNodes) . Map.elems . Onion.onionFriends . onionState)) sim
        bursts sim = maximum (map length (group (onionRequests 20 sim)))
    map bursts [added, setDown alice False gone] `shouldSatisfy` all (<= 16)
    searched (runFor (Time.seconds 5) added) `shouldBe` 100

  it "a node comes back without the nodes that its client named" $
    map nodesOf [withoutNamed, runFor (Time.seconds 20) (setDown alice False withoutNamed)] `shouldSatisfy` \n -> take 1 n == [0] && last n > 0

  it "a client can't put that off by repeating its nodes" $ do
    let again sim = runFor (Time.seconds 4) (tell alice sim sim)
    nodesOf (iterate again (setDown alice False withoutNamed) !! 5) `shouldSatisfy` (> 0)

  -- While a relay works, friends don't have to wait for UDP. We block UDP from the
  -- start.
  it "nodes are asked every 8 s, but only every minute while a relay works" $ do
    let start = network [alice]
        blocked = command alice (Tcp.addRelay (dhtNode TCP (at 3) start)) $ foldr (\a -> setUdpCut alice a True) start named
        gaps times = zipWith (-) (drop 1 times) times
        offline = foldr (`setDown` True) (runFor (Time.seconds 150) blocked) named
    drop 4 (gaps (rounds 200 blocked)) `shouldBe` [60, 60]
    rounds 30 offline `shouldSatisfy` \times -> all (<= 8) (gaps (0 : times ++ [30]))
