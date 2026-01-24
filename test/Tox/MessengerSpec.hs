{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
module Tox.MessengerSpec (spec) where

import           Control.Monad                      (void)
import           Data.Bits                          (xor)
import qualified Data.ByteString                    as BS
import qualified Data.Map                           as Map
import           Data.Maybe                         (isJust)
import           Data.Word                          (Word32)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.AppTest            (runApp)
import           Tox.Application.Friends
import qualified Tox.Application.Node               as Node
import           Tox.Application.State              (Context (..), setContext)
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Schedule                  as Schedule
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (askTime)
import           Tox.Crypto.Core.Key                (PublicKey)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Messenger
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator

spec :: Spec
spec = do
  describe "a friend's work" $ do
    it "is due only while the friend has some" $ property $ \pk -> ioProperty $ do
      let due = getsMessenger (Schedule.dueBy (Working pk) . messengerJobs)
      runApp $ do
        now <- askTime
        addFriend pk
        added <- due
        -- Cannot send peer info without an active session.
        void $ setOnline pk True
        online <- due
        void $ setOnline pk False
        void runDue
        offline <- due
        return $ (added, online, offline) === (Nothing, Just now, Nothing)

    it "sends a friend request once nodes store the friend, and again after a wait that grows by a quarter" $
      property $ \pk holder dataPk at kp1 kp2 kp3 -> ioProperty $ do
        let due = getsMessenger (Schedule.dueBy (Request pk) . messengerJobs)
            stored = (Onion.newOnionNode (NodeInfo UDP at holder)) { Onion.onStatus = Onion.StoresFriend dataPk }
            hops = [ NodeInfo UDP at (KeyPair.publicKey kp) | kp <- [kp1, kp2, kp3] ]
        runApp $ do
          now <- askTime
          void $ addFriendWithRequest pk "nospam" "hi"
          void runDue
          unheld <- due
          path <- Onion.zoomOnionPath $ Path.createPath hops 1 (Time.addTime now Path.pathLifetime)
          Onion.modifyOnion $ \o -> o
            { Onion.onionPaths = Path.withPaths [] [path]
            , Onion.onionFriends =
                Map.adjust (\f -> f { Onion.ofNodes = Map.singleton holder stored }) pk (Onion.onionFriends o)
            }
          friendReachable pk
          reachable <- due
          void runDue
          sent <- due
          modifyFriend pk $ \f -> f
            { friendRequest = (\r -> r { orLastSent = Just (Time.addTime now (negate friendRequestTimeout)) }) <$> friendRequest f }
          schedule (Schedule.at now (Request pk))
          void runDue
          resent <- due
          return $ (unheld, reachable, sent, resent) ===
            (Nothing, Just now, Just (Time.addTime now friendRequestTimeout), Just (Time.addTime now (Time.milliseconds 6250)))

    it "sends a friend request along with our DHT key" $
      property $ \pk holder dataPk addr kp1 kp2 kp3 -> ioProperty . runApp $ do
        now <- askTime
        path <- Onion.zoomOnionPath $ Path.createPath [ NodeInfo UDP addr (KeyPair.publicKey kp) | kp <- [kp1, kp2, kp3] ] 1 (Time.addTime now Path.pathLifetime)
        Onion.modifyOnion $ \o -> o { Onion.onionPaths = Path.withPaths [] [path] }
        void $ addFriendWithRequest pk "nospam" "hi"
        void runDue
        Onion.handleAnnounceResult (Onion.Friend pk) (NodeInfo UDP addr holder) 1 (RPC.AnnounceResponsePayload 1 dataPk [])
        let due = getsMessenger (Schedule.dueBy (Request pk) . messengerJobs)
            later = Time.addTime now Onion.dhtPkCoalesce
        waiting <- due
        setContext (Context later 0 1)
        Onion.runDue
        sent <- due
        return $ (waiting, sent) === (Nothing, Just later)

    -- The session can be for a conference that we share. The other one still doesn't
    -- know that we want to be friends.
    it "keeps a friend request until the friend knows us" $ property $ \pk -> ioProperty . runApp $ do
      let pending = getsMessenger $ maybe False (isJust . friendRequest) . Map.lookup pk . messengerFriends
      void $ addFriendWithRequest pk "nospam" "hi"
      void $ handleConnectionEvent (Connection.FriendOnline pk)
      connected <- pending
      void $ handleFriendPacket pk (BS.singleton packetIdOnline)
      accepted <- pending
      return $ (connected, accepted) === (True, False)

  describe "a friend request" $
    it "is reported once, and again after we delete the friend" $ property $ \pk -> ioProperty $ runApp $ do
      nospam <- getsMessenger nospamBytes
      let reported = length <$> handleFriendRequest pk (nospam <> "hi")
      new <- reported
      repeated <- reported
      addFriend pk
      void $ deleteFriend pk
      again <- reported
      return $ (new, repeated, again) === (1, 0, 1)

  describe "Tox ID" $ do
    it "parses back to the public key and nospam" $ property $
      \(pk :: PublicKey) (nospam :: Word32) ->
        let m = initMessenger nospam
        in parseToxId (toxId pk m) `shouldBe` Just (pk, nospamBytes m)

    it "is rejected if any byte changed" $ property $
      \(pk :: PublicKey) (nospam :: Word32) (NonNegative i) (NonZero x) ->
        let bytes = toxId pk (initMessenger nospam)
            j = i `mod` BS.length bytes
            changed = BS.take j bytes <> BS.singleton (BS.index bytes j `xor` x) <> BS.drop (j + 1) bytes
        in parseToxId changed `shouldBe` Nothing

  describe "friends" $ do
    let online = friends (Link (Time.milliseconds 20) 0 0)

    it "get each other's name, statuses, typing and messages, and learn that they arrived" $ do
      let pk = realKey bob online
          sim = runFor (Time.seconds 2) $ command alice (do
            void $ setSelfName "Alice"
            void $ setSelfStatusMessage "Hi"
            setSelfStatus Busy
            void $ setTyping pk True
            void $ sendMessage pk MessageNormal "one"
            void $ sendMessage pk MessageAction "two") online
          from = realKey alice online
      said bob online sim `shouldBe`
        [ Node.FriendName from "Alice", Node.FriendStatusMessage from "Hi", Node.FriendStatus from Busy, Node.FriendTyping from True
        , Node.FriendMessage from MessageNormal "one", Node.FriendMessage from MessageAction "two" ]
      said alice online sim `shouldBe` [Node.FriendReadReceipt pk 1, Node.FriendReadReceipt pk 2]

    it "read the packets that toxcore sends, and ignore broken ones" $ do
      let from = realKey alice online
          read' raw = said bob online (runFor (Time.seconds 1) (packets alice bob [raw] online))
      map read' ["\x30\&Al", "\x31Hi", "\x32\1", "\x33\1", "\x33\0", "\x40Hello", "\x41waves", "\x19"] `shouldBe` map pure
        [ Node.FriendName from "Al", Node.FriendStatusMessage from "Hi", Node.FriendStatus from Away
        , Node.FriendTyping from True, Node.FriendTyping from False
        , Node.FriendMessage from MessageNormal "Hello", Node.FriendMessage from MessageAction "waves"
        , Node.FriendConnectionChanged from Node.NotConnected ]
      concatMap read' [BS.cons 0x30 (BS.replicate 129 65), BS.cons 0x31 (BS.replicate 1008 65), "\x32\3", "\x32", "\x33", "\x33\1\1", "\x40", "\x19\0"]
        `shouldBe` []

    it "aren't typing any more once they go offline" $ do
      let typing = runFor (Time.seconds 1) (command alice (void $ setTyping (realKey bob online) True) online)
          gone = runFor (Time.seconds 60) (setDown alice True typing)
      [ t | Node.FriendTyping _ t <- said bob online gone ] `shouldBe` [True, False]

  describe "file chunks" $ do
    it "are counted for a stream of unknown size" $
      chunksBetween 0 maxBound `shouldSatisfy` (> 0)

    it "are shared out between transfers in turn" $
      roundRobin 5 [10, 1, 10] `shouldBe` [2, 1, 2]
