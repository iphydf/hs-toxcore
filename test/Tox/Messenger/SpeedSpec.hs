{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections     #-}
-- | Send a file over lines like the ones that people have.
module Tox.Messenger.SpeedSpec (spec) where

import           Control.Monad                      (forM_, void, (<=<))
import qualified Data.ByteString                    as BS
import           Data.List                          (foldl')
import qualified Data.Map                           as Map
import           Test.Hspec

import           Tox.Application.Friends
import           Tox.Application.Node               (Event (..), Setup (..))
import           Tox.Application.State              (App)
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import qualified Tox.Messenger                      as Messenger
import           Tox.Messenger                      (FileControl (..),
                                                     FileRef (..))
import           Tox.Network.Core.NodeInfo          (publicKey)
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import qualified Tox.Transport.SecureSession        as SecureSession
import           Tox.Transport.SecureSession        (HandshakeMode (..))

-- | Offer a file of this size from Alice.
offer :: Int -> SocketAddress -> Sim -> Sim
offer size friend sim = snd $ doing alice (Messenger.sendFile (realKey friend sim) 0 (fromIntegral size) (BS.replicate 32 1) "photo") sim

-- | Send a file that takes two seconds on an empty line. Returns the share of the line
-- that it uses.
used :: Double -> Sim -> TimeDiff -> Double
used megabits online queue = case [ t | (t, FileReceiveChunk _ _ position "") <- eventsOf bob after, position == fromIntegral size ] of
  t : _ -> 2 / Time.toSeconds (Time.diffTime t (simTime before))
  []    -> 0
  where
    bytes = megabits * 1000000 / 8
    -- Each chunk of 1371 bytes needs 57 more on the wire.
    size = floor (2 * bytes * 1371 / 1428) :: Int
    before = setLine alice (Line bytes queue) online
    after = answering client (Time.seconds 30) (offer size bob before)

client :: a -> Event -> App ()
client _ = \case
  FileChunkRequest pk n position size | size > 0 -> void $ Messenger.sendFileChunk pk n position (BS.replicate size 7)
  FileReceive pk n _ _ _ _ -> void $ Messenger.controlFile pk (Incoming n) FileResume
  _ -> pure ()

-- | Alice sends a file to each of these friends, one after the other. Returns whether her
-- connections to Bob and Carol know about files to somebody else.
otherFiles :: [SocketAddress] -> TimeDiff -> [Maybe Bool]
otherFiles receivers time = map knows [bob, carol]
  where
    three = acquainted 1 (Link (Time.milliseconds 20) 0 0) (map (, NoiseAndLegacy) [alice, bob, carol])
      [ (a, b, True) | friend <- [bob, carol], (a, b) <- [(alice, friend), (friend, alice)] ]
    after = answering client time $ foldl' (flip $ offer 5000000) (setLine alice (Line 250000 (Time.seconds 1)) three) receivers
    knows friend = peekAt alice (Connection.getsConn (fmap SecureSession.ssOtherFiles . (Connection.fcSession <=< Map.lookup (realKey friend after) . Connection.friends))) after

-- | Friends on a good line.
near :: Sim
near = friends (Link (Time.milliseconds 20) 0 0)

-- | Connect Alice and Bob through a relay. They don't have UDP.
relayed :: Sim
relayed = runFor (Time.seconds 10) $ foldl' meet nodes [(alice, bob), (bob, alice)]
  where
    nodes = addRelay (setup True) carol . addNode (setup False) alice . addNode (setup False) bob $ newSim 1 (Link (Time.milliseconds 20) 0 0)
    setup withUdp = Setup withUdp False False NoiseAndLegacy
    meet sim (a, b) = command a (do
      Messenger.addFriend (realKey b sim)
      void $ Connection.setFriendDhtPk (realKey b sim) (publicKey (dhtNode TCP b sim))
      Connection.addFriendRelay (realKey b sim) (dhtNode TCP carol sim)) sim

-- | Send a message from Alice to Bob.
message :: Sim -> Sim
message sim = snd $ doing alice (Messenger.sendMessage (realKey bob sim) MessageNormal "hello") sim

-- | Get the first of these times in seconds after 'near'.
soonest :: [Timestamp] -> Double
soonest = minimum . (1 / 0 :) . map (Time.toSeconds . (`Time.diffTime` simTime near))

-- | Send a message and lose everything for 0.1 seconds, starting this much later. Returns
-- when Bob gets the message and when Alice hears that, in seconds.
dropout :: TimeDiff -> (Double, Double)
dropout wait = (soonest [ t | (t, FriendMessage {}) <- eventsOf bob after ], soonest [ t | (t, FriendReadReceipt {}) <- eventsOf alice after ])
  where
    sent = message $ setUdpCut alice bob (wait == 0) near
    cut = runFor (Time.milliseconds 100) . setUdpCut alice bob True $ runFor wait sent
    after = runFor (Time.seconds 5) $ setUdpCut alice bob False cut

spec :: Spec
spec = describe "On the way to a friend" $ do
  it "a message that gets lost doesn't take a second" $
    fst (dropout 0) `shouldSatisfy` (< 0.6)

  it "a report that gets lost comes again" $ do
    let (arrived, heard) = dropout (Time.milliseconds 10)
    arrived `shouldSatisfy` (< 0.03)
    heard `shouldSatisfy` (\t -> t > 0.1 && t < 1)

  it "a missing message doesn't wait for the ones behind it" $ do
    let behind = iterate message (setUdpCut alice bob False . runFor (Time.milliseconds 1) . message $ setUdpCut alice bob True near) !! 100
    soonest [ t | (t, FriendMessage {}) <- eventsOf bob (runFor (Time.seconds 5) behind) ] `shouldSatisfy` (< 0.1)

  it "a message doesn't wait behind a film if the relay is busy" $ do
    let during = answering client (Time.seconds 5) . offer 60000000 bob $ setLine alice (Line 160000 (Time.milliseconds 100)) relayed
    [ Time.diffTime t (simTime during) < Time.seconds 1 | (t, FriendMessage {}) <- eventsOf bob (answering client (Time.seconds 5) (message during)) ] `shouldBe` [True]

  it "each connection knows if other friends get files as well" $ do
    otherFiles [] (Time.seconds 2) `shouldBe` [Just False, Just False]
    otherFiles [bob] (Time.seconds 2) `shouldBe` [Just False, Just True]
    otherFiles [bob, carol] (Time.seconds 2) `shouldBe` [Just True, Just True]

  describe "a file uses most of a line" $ forM_
    [ ("like DSL", 2, near, 1000, 0.9)
    , ("like Wi-Fi", 10, friends (Link (Time.milliseconds 10) (Time.milliseconds 3) 0.01), 100, 0.65)
    , ("like weak Wi-Fi", 10, friends (Link (Time.milliseconds 10) (Time.milliseconds 5) 0.05), 100, 0.6)
    , ("to a friend far away", 5, friends (Link (Time.milliseconds 125) 0 0.003), 200, 0.4)
    , ("through a relay", 2, relayed, 100, 0.85)
    ] $ \(name, megabits, online, queue, least) ->
      it name $ used megabits online (Time.milliseconds queue) `shouldSatisfy` (>= least)
