{-# LANGUAGE OverloadedStrings #-}
-- | Test setup for two friends who already know their addresses. This avoids
-- searching the DHT and the onion.
module Tox.Application.Friends
  ( at
  , alice
  , bob
  , carol
  , dave
  , erin
  , friends
  , meeting
  , room
  , join
  , groupOf
  , numberOf
  , acquainted
  , introduce
  , answering
  , doing
  , packets
  , said
  , changePassword
  ) where

import           Control.Monad                      (void)
import           Data.ByteString                    (ByteString)
import           Data.List                          (foldl')
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust)

import           Tox.Application.Node               (Event (..), Setup (..))
import           Tox.Application.State              (App, GlobalState (..),
                                                     gets)
import qualified Tox.Chat.GroupChat                 as Group
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff)
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Session.Connection             as Connection
import           Tox.Simulator
import           Tox.Transport.SecureSession        (HandshakeMode (..))

-- | Build a TEST-NET-2 address. Non-LAN routing rules apply to this range.
at :: Int -> SocketAddress
at n = SocketAddress (IPv4 $ tupleToHostAddress (198, 51, 100, fromIntegral n)) 33445

alice, bob, carol, dave, erin :: SocketAddress
alice = at 1
bob = at 2
carol = at 3
dave = at 4
erin = at 5

people :: [(SocketAddress, ByteString)]
people = [(alice, "Alice"), (bob, "Bob"), (carol, "Carol"), (dave, "Dave"), (erin, "Erin")]

-- | Create Alice and Bob and connect them.
friends :: Link -> Sim
friends link = meeting link (NoiseAndLegacy, True) (NoiseAndLegacy, True)

-- | Connect Alice and Bob using these handshake modes. A node only starts a
-- session if it knows the other address.
meeting :: Link -> (HandshakeMode, Bool) -> (HandshakeMode, Bool) -> Sim
meeting link (modeA, knowsB) (modeB, knowsA) =
  acquainted 1 link [(alice, modeA), (bob, modeB)] [(alice, bob, knowsB), (bob, alice, knowsA)]

-- | Create nodes and add friends. The flag tells whether the first node knows
-- the address of the second.
acquainted :: Int -> Link -> [(SocketAddress, HandshakeMode)] -> [(SocketAddress, SocketAddress, Bool)] -> Sim
acquainted seed link nodes known = runFor (Time.seconds 10) $ foldl' meet (foldr (\(a, mode) -> addNode (Setup True False False mode) a) (newSim seed link) nodes) known
  where
    meet sim (a, b, True)  = introduce sim (a, b)
    meet sim (a, b, False) = command a (Messenger.addFriend (realKey b sim)) sim

-- | Add the second node as a friend of the first, with a known address.
introduce :: Sim -> (SocketAddress, SocketAddress) -> Sim
introduce sim (a, b) = command a (do
  Messenger.addFriend (realKey b sim)
  void $ Connection.setFriendDhtPk (realKey b sim) (publicKey (dhtNode UDP b sim))
  Connection.setFriendIpPort (realKey b sim) (dhtNode UDP b sim)) sim

-- | Create a private group in which Alice is the founder and invites these
-- friends. The seed picks the keys.
room :: Int -> Link -> [SocketAddress] -> Sim
room seed link guests = answering join (Time.seconds 20) (command alice create world)
  where
    world = acquainted seed link [ (a, NoiseAndLegacy) | (a, _) <- people ]
      (concat [ [(alice, a, True), (a, alice, True)] | (a, _) <- drop 1 people ])
    create = Group.createGroup True "room" "Alice" >>= mapM_ (\g -> mapM_ (Group.inviteFriend g . (`realKey` world)) guests)

-- | Let a client accept group invites.
join :: SocketAddress -> Event -> App ()
join a (GroupInvite pk invite _) = void $ Group.acceptInvite pk invite (fromJust (lookup a people)) ""
join _ _                         = pure ()

groupOf :: SocketAddress -> Sim -> Maybe Group.Group
groupOf a = peekAt a (gets (Map.lookup 0 . Group.groups . groupChats))

-- | Get the peer number of the first node in the group of the second.
numberOf :: SocketAddress -> SocketAddress -> Sim -> Group.PeerId
numberOf b a sim = maybe maxBound Group.peerId $ do
  key <- Group.selfEncPk <$> groupOf b sim
  groupOf a sim >>= Map.lookup key . Group.grPeers

-- | Run for some time and let the clients handle events.
answering :: (SocketAddress -> Event -> App ()) -> TimeDiff -> Sim -> Sim
answering client time start = go (Map.fromList [ (a, length (eventsOf a start)) | a <- addresses start ]) start
  where
    end = Time.addTime (simTime start) time
    go heard sim = case stepUntil end sim of
      Nothing -> runUntil end sim
      Just (Nothing, sim') -> go heard sim'
      Just (Just a, sim') ->
        let events = map snd (eventsOf a sim')
            new = drop (heard Map.! a) events
        in go (Map.insert a (length events) heard) (foldl' (\s e -> command a (client a e) s) sim' new)

-- | Queue an API call for the next step. Also returns the result.
doing :: SocketAddress -> App a -> Sim -> (a, Sim)
doing a act sim = (peekAt a act sim, command a (void act) sim)

-- | Send raw friend packets, including ones our API refuses to send.
packets :: SocketAddress -> SocketAddress -> [ByteString] -> Sim -> Sim
packets from to raw sim = command from (mapM_ (Connection.sendFriendData (realKey to sim)) raw) sim

-- | Get the events of a node since an earlier simulation state.
said :: SocketAddress -> Sim -> Sim -> [Event]
said a before = map snd . drop (length (eventsOf a before)) . eventsOf a

-- | Change the password of the first group. If a member is missing, the founder has
-- to be online for this. We don't use the onion here, so pretend that it is
-- connected.
changePassword :: ByteString -> App ()
changePassword password = do
  connected <- Onion.getsOnion Onion.onionConnected
  Onion.modifyOnion $ \s -> s { Onion.onionConnected = maxBound }
  Group.setPassword 0 password >>= either (error . show) return
  Onion.modifyOnion $ \s -> s { Onion.onionConnected = connected }
