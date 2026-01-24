{-# LANGUAGE OverloadedStrings #-}
module Tox.Session.ConnectionSpec (spec) where

import           Control.Monad                      (forM, replicateM, void,
                                                     (<=<))
import qualified Data.Map                           as Map
import           Data.Maybe                         (isJust)
import qualified Data.Set                           as Set
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.AppTest            (runApp)
import           Tox.Application.Friends
import           Tox.Application.Node               (Event (..))
import           Tox.Application.State              (connManager, gets, keyRing)
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Schedule                  as Schedule
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (askTime)
import           Tox.Crypto.Core.Keyed              (KeyRing (..))
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Operation                  as DHT
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import           Tox.Transport.SecureSession        (HandshakeMode (..),
                                                     SecureSessionState (..),
                                                     SessionEvent (..),
                                                     SessionKeys (..),
                                                     TransportCipher (..))

spec :: Spec
spec = describe "Connection" $ do
  it "connects friends for each pair of handshake modes and whoever starts" $ do
    let talk one two (first, second) =
          let sim = meeting (Link (Time.milliseconds 20) 0 0) (one, first) (two, second)
              hi from to = command from (void $ Messenger.sendMessage (realKey to sim) MessageNormal "hi")
              later = runFor (Time.seconds 1) (hi alice bob (hi bob alice sim))
              session = Map.lookup (realKey bob sim) . Connection.friends <=< Just
              noise = (\k -> case skCipher k of { NoiseCipher {} -> True; LegacyCipher {} -> False })
                <$> peekAt alice (gets (ssKeys <=< Connection.fcSession <=< session . connManager)) sim
          in (noise, [ length [ () | FriendMessage {} <- said a sim later ] | a <- [alice, bob] ])
        -- We only fall back after receiving a legacy handshake.
        connect one two (first, second) = case (one, two) of
          (NoiseOnly, LegacyOnly)      -> False
          (LegacyOnly, NoiseOnly)      -> False
          (LegacyOnly, NoiseAndLegacy) -> first
          (NoiseAndLegacy, LegacyOnly) -> second
          _                            -> True
        expected one two starts
          | connect one two starts = (Just (LegacyOnly `notElem` [one, two]), [1, 1])
          | otherwise = (Nothing, [0, 0])
        modes = [minBound .. maxBound]
    [ (one, two, starts, got) | one <- modes, two <- modes, starts <- [(True, False), (False, True), (True, True)]
                              , let got = talk one two starts, got /= expected one two starts ] `shouldBe` []

  -- Nobody should be able to find it after the session.
  it "doesn't cache the key of a session" $ do
    let sim = meeting (Link (Time.milliseconds 20) 0 0) (LegacyOnly, True) (LegacyOnly, True)
        secret = peekAt alice (gets (fmap (KeyPair.secretKey . ssOurSessionKeyPair) . Connection.fcSession
          <=< Map.lookup (realKey bob sim) . Connection.friends . connManager)) sim
        cached = peekAt alice (gets (map fst . (\(KeyRing new old) -> Map.keys new ++ Map.keys old) . keyRing)) sim
    (isJust secret, null cached, maybe False (`elem` cached) secret) `shouldBe` (True, False, False)

  it "has the onion search for a friend as soon as it's added" $ do
    pk <- KeyPair.publicKey <$> KeyPair.newKeyPair
    searched <- runApp $ do
      Connection.addFriend pk
      Onion.getsOnion (Map.member pk . Onion.onionFriends)
    searched `shouldBe` True

  it "tells the onion when a friend connects and when it goes" $ do
    pk <- KeyPair.publicKey <$> KeyPair.newKeyPair
    let online = Onion.getsOnion (fmap Onion.ofOnline . Map.lookup pk . Onion.onionFriends)
    seen <- runApp $ do
      Connection.addFriend pk
      Onion.startFriendSearch pk
      _ <- Connection.sessionEvent pk SessionEstablished
      up <- online
      _ <- Connection.dropSession Connection.TimedOut pk
      down <- online
      return (up, down)
    seen `shouldBe` (Just True, Just False)

  -- Also search DHT keys learnt via relay handshakes to discover direct
  -- addresses.
  it "has the DHT search for a friend's current DHT key, however it came" $
    property $ \pk dhtPk newDhtPk -> dhtPk /= newDhtPk ==> ioProperty $ do
      let searched k = DhtState.containsSearchKey k <$> DHT.getDht
      runApp $ do
        Connection.addFriend pk
        void $ Connection.setFriendDhtPk pk dhtPk
        first <- searched dhtPk
        void $ Connection.setFriendDhtPk pk newDhtPk
        replaced <- (,) <$> searched dhtPk <*> searched newDhtPk
        return $ (first, replaced) === (True, (False, True))

  it "finds a session from any way its packets come, and only while it has one" $
    property $ \pk dhtPk session direct relay other -> session /= other && direct /= other ==> ioProperty $ do
      let found from = do
            cm <- Connection.getConnManager
            let rebuilt = Map.fromListWith Set.union
                  [ (route, Set.singleton k) | (k, f) <- Map.toList (Connection.friends cm), route <- Connection.routesOf f ]
            return (isJust (Connection.sessionFrom from cm), Connection.routes cm == rebuilt)
      runApp $ do
        Connection.addFriend pk
        void $ Connection.setFriendDhtPk pk dhtPk
        void $ Connection.connectThrough pk dhtPk (NodeInfo UDP session dhtPk)
        Connection.setFriendIpPort pk (NodeInfo UDP direct dhtPk)
        connected <- mapM found [NodeInfo UDP session dhtPk, NodeInfo UDP direct dhtPk, NodeInfo TCP relay dhtPk]
        stranger <- found (NodeInfo UDP other dhtPk)
        void $ Connection.dropSession Connection.TimedOut pk
        dropped <- found (NodeInfo UDP session dhtPk)
        return $ (connected, stranger, dropped) === (replicate 3 (True, True), (False, True), (False, True))

  it "costs nothing without a session until there's news of the friend, then connects" $
    property $ \pk dhtPk at -> ioProperty $ do
      let jobs = Connection.getsConn (Schedule.size . Connection.connJobs)
          hasSession = Connection.getsConn (isJust . (Connection.fcSession <=< Map.lookup pk . Connection.friends))
      runApp $ do
        Connection.addFriend pk
        added <- jobs
        void $ Connection.setFriendDhtPk pk dhtPk
        void Connection.runDue
        nowhere <- (,) <$> jobs <*> hasSession
        Connection.dhtNodeFound (NodeInfo UDP at dhtPk)
        void Connection.runDue
        found <- hasSession
        return $ (added, nowhere, found) === (0, (0, False), True)

  it "tries a failed session again a few times, then waits for news" $
    property $ \pk dhtPk at -> ioProperty $ do
      let connectDue = Connection.getsConn (Schedule.dueBy (Connection.Connect pk) . Connection.connJobs)
          failOnce = do
            void $ Connection.connect pk
            void $ Connection.dropSession Connection.TimedOut pk
            connectDue
      runApp $ do
        now <- askTime
        Connection.addFriend pk
        void $ Connection.setFriendDhtPk pk dhtPk
        Connection.setFriendIpPort pk (NodeInfo UDP at dhtPk)
        retries <- replicateM 5 failOnce
        void $ Connection.handleOnionEvent (Onion.FriendDhtPkFound pk dhtPk [])
        back <- connectDue
        let later s = Just (Time.addTime now (Time.seconds s))
        return $ (retries, back) === (map later [8, 16, 32, 64] ++ [Nothing], Just now)

  it "dials friends whose sessions timed out, once our connection is back or their node answers" $
    property $ \pk other dhtPk otherDht address -> pk /= other && dhtPk /= otherDht ==> ioProperty $ do
      let connectDue k = Connection.getsConn (Schedule.dueBy (Connection.Connect k) . Connection.connJobs)
          -- Online, then gone for long enough that it gave up connecting again.
          gone why k = do
            void $ Connection.connect k
            void $ Connection.sessionEvent k SessionEstablished
            Connection.modifyFriend k $ \f -> f { Connection.fcConnectWait = Nothing }
            void $ Connection.dropSession why k
          signs = [Connection.weAreBack, mapM_ (Connection.dhtNodeFound . NodeInfo UDP address) [dhtPk, otherDht]]
      results <- forM signs $ \sign -> runApp $ do
        now <- askTime
        mapM_ Connection.addFriend [pk, other]
        void $ Connection.setFriendDhtPk pk dhtPk
        void $ Connection.setFriendDhtPk other otherDht
        Connection.setFriendIpPort pk (NodeInfo UDP address dhtPk)
        Connection.setFriendIpPort other (NodeInfo UDP address otherDht)
        gone Connection.TimedOut pk
        -- The peer sent a kill notification.
        gone Connection.PeerKilled other
        away <- connectDue pk
        sign
        back <- (,) <$> connectDue pk <*> connectDue other
        -- Only once. The node of a friend that removed us answers too.
        void $ Connection.connect pk
        void $ Connection.dropSession Connection.GaveUp pk
        sign
        later <- connectDue pk
        return $ (away, back, later) === (Nothing, (Just now, Nothing), Just (Time.addTime now (Time.seconds 8)))
      return $ conjoin results
