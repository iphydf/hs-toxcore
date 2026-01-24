{-# LANGUAGE ScopedTypeVariables #-}
-- | Malformed peer packets must not crash the instance. The main loop does not
-- catch packet exceptions. Any unhandled exception or lazy error thunk in state
-- will terminate the instance.
module Tox.Application.FuzzSpec (spec) where

import           Control.Exception              (ErrorCall, try)
import           Control.Monad                  (forM_, void)
import qualified Data.Binary                    as Binary
import qualified Data.ByteString                as BS
import qualified Data.ByteString.Lazy           as LBS
import           Data.Maybe                     (fromJust)
import           Data.Word                      (Word8)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.AppTest        (runApp)
import qualified Tox.Application.Node           as Node
import           Tox.Application.State          hiding (runApp)
import qualified Tox.Chat.Conference            as Conference
import qualified Tox.Chat.GroupChat             as Group
import qualified Tox.Chat.GroupChatPackets      as GroupPackets
import           Tox.Crypto.Core.Box            (PlainText (..))
import           Tox.Crypto.Core.Key            (PublicKey)
import qualified Tox.Crypto.Core.KeyPair        as KeyPair
import qualified Tox.DHT.DhtPacket              as DhtPacket
import qualified Tox.DHT.DhtState               as DhtState
import qualified Tox.DHT.Node                   as DHTNode
import qualified Tox.DHT.Operation              as DHT
import           Tox.Evaluated                  (forceAll)
import qualified Tox.Messenger                  as Messenger
import           Tox.Network.Core.HostAddress   (HostAddress (..),
                                                 tupleToHostAddress)
import           Tox.Network.Core.Packet        (Packet (..), RawPayload (..))
import qualified Tox.Network.Core.PacketKind    as PacketKind
import           Tox.Network.Core.PortNumber    (PortNumber (..))
import           Tox.Network.Core.SocketAddress (SocketAddress (..))
import qualified Tox.Onion.Operation            as Onion
import qualified Tox.Session.Connection         as Connection

-- | Arbitrary byte string up to slightly above maximum UDP size.
newtype Garbage = Garbage BS.ByteString
  deriving Show

instance Arbitrary Garbage where
  arbitrary = Garbage . BS.pack <$> (choose (0, 1500) >>= vector)

-- | A friend packet with one of the IDs something handles, or any ID.
data FriendPacket = FriendPacket Word8 BS.ByteString
  deriving Show

-- | Conference packets name the conference next.
friendPacket :: Conference.ConferenceNumber -> FriendPacket -> BS.ByteString
friendPacket g (FriendPacket ident rest) = BS.cons ident (number <> rest)
  where number = if ident `elem` Conference.packetIds then Conference.word16 g else BS.empty

instance Arbitrary FriendPacket where
  arbitrary = do
    ident <- oneof [elements handled, arbitrary]
    Garbage rest <- arbitrary
    small <- BS.pack <$> (choose (0, 40) >>= vector)
    FriendPacket ident <$> elements [rest, small]
    where
      handled = Messenger.packetIds ++ Conference.packetIds ++ [GroupPackets.packetIdGroupInvite]

from :: SocketAddress
from = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) (PortNumber 1)

-- | Force the entire state afterwards to trigger any latent error thunks
-- immediately.
survives :: App () -> Property
survives act = ioProperty $ runApp (act >> gets id) >>= forceAll

-- | Run a single periodic state tick without sockets.
periodic :: App ()
periodic = do
  DHT.sendQueued
  DHTNode.handleMaintenance
  Onion.doOnion
  Onion.runDue
  void Messenger.runDue
  void $ Connection.runDue >>= Node.connectionEvents
  void Conference.runDue
  void Group.runDue

-- | Add the key as an online friend in a shared conference.
befriend :: PublicKey -> PublicKey -> App Conference.ConferenceNumber
befriend friend friendDht = do
  Messenger.addFriend friend
  void $ Node.connectionEvents [Connection.FriendData friend (BS.singleton Messenger.packetIdOnline)]
  g <- fromJust <$> Conference.newConference
  void $ Conference.addPeer g friend friendDht 1 True
  Conference.addConn g friend friendDht Conference.Introducer
  Conference.setOnline g friend 0
  return g

spec :: Spec
spec = describe "garbage from peers" $ do
  it "reaches the handlers, so the rest test something" $ property $ \friend friendDht -> ioProperty $ do
    events <- runApp $ do
      g <- befriend friend friendDht
      Node.connectionEvents
        [ Connection.FriendData friend (BS.pack [Messenger.packetIdMessage, 104, 105])
        -- Peer 1's first chat message in the conference.
        , Connection.FriendData friend . friendPacket g . FriendPacket Conference.packetIdMessage $
            BS.pack [0, 1, 0, 0, 0, 1, Conference.messageChat, 104, 105] ]
    held <- try (forceAll (Just (error "thunk" :: Int)))
    return $ (length events, either (\(_ :: ErrorCall) -> True) (const False) held) === (2, True)

  it "doesn't stop us, in any UDP packet" $ withMaxSuccess 500 $
    \(kind :: PacketKind.PacketKind) (Garbage bytes) -> survives $ do
      void $ Node.handleDatagram True from (Packet kind (RawPayload bytes))
      periodic

  it "doesn't stop us, in any packet sealed to our DHT key" $ withMaxSuccess 500 $
    \(kind :: PacketKind.PacketKind) sender nonce (Garbage plain) -> survives $ do
      ours <- gets (KeyPair.publicKey . DhtState.dhtKeyPair . dhtState)
      forM_ (DhtPacket.encrypt sender ours nonce (PlainText plain)) $ \pkt -> do
        let sealed = LBS.toStrict $ Binary.encode pkt
            -- DHT requests name who they're for first.
            bytes = if kind == PacketKind.Crypto then Conference.keyBytes ours <> sealed else sealed
        void $ Node.handleDatagram True from (Packet kind (RawPayload bytes))
        periodic

  it "doesn't stop us, from a friend" $ withMaxSuccess 200 $
    \friend friendDht (packets :: [FriendPacket]) (lossy :: [Garbage]) -> survives $ do
      g <- befriend friend friendDht
      forM_ packets $ \packet ->
        void $ Node.connectionEvents [Connection.FriendData friend (friendPacket g packet)]
      forM_ lossy $ \(Garbage bytes) ->
        void $ Node.connectionEvents [Connection.FriendLossyData friend bytes]
      periodic

  it "doesn't stop us, in a friend request" $ withMaxSuccess 500 $
    \sender (Garbage bytes) -> survives . void $ Node.connectionEvents [Connection.FriendRequest sender bytes]
