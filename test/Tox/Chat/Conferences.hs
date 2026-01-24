{-# LANGUAGE OverloadedStrings #-}
-- | Test setup for conferences on a simulated network.
module Tox.Chat.Conferences
  ( crowd
  , nameOf
  , setName
  , clear
  , known
  , findable
  , conference
  , inConference
  , invite
  , accept
  , cut
  , conferencesOf
  , conferenceOf
  , members
  , titleOf
  ) where

import           Control.Monad                      (void)
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString.Char8              as BC
import           Data.List                          (foldl', nub, sort)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromMaybe, listToMaybe)

import           Tox.Application.Friends
import           Tox.Application.Node               (Event (..))
import           Tox.Application.State              (App, GlobalState (..),
                                                     gets)
import qualified Tox.Chat.Conference                as Conference
import qualified Tox.Core.Time                      as Time
import qualified Tox.DHT.Node                       as DHT
import qualified Tox.Messenger                      as Messenger
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Simulator
import           Tox.Transport.SecureSession        (HandshakeMode (..))

crowd :: [SocketAddress]
crowd = map at [1 .. 6]

nameOf :: SocketAddress -> ByteString
nameOf a = BC.pack ("Member " ++ show (fromMaybe 0 (lookup a (zip crowd [1 :: Int ..]))))

setName :: ByteString -> App ()
setName name = Messenger.setSelfName name >> Conference.nameChanged

clear :: Link
clear = Link (Time.milliseconds 20) (Time.milliseconds 30) 0

-- | Create nodes and make these pairs friends. They know the addresses of their
-- friends.
known :: Link -> [(SocketAddress, SocketAddress)] -> Sim
known link pairs = foldl' (\sim a -> command a (setName (nameOf a)) sim) world nodes
  where
    nodes = nub (concat [ [a, b] | (a, b) <- pairs ])
    world = acquainted 1 link [ (a, NoiseAndLegacy) | a <- nodes ] (concat [ [(a, b, True), (b, a, True)] | (a, b) <- pairs ])

-- | Let these nodes find all others in the DHT. Without this, only friends find
-- each other.
findable :: [SocketAddress] -> Sim -> Sim
findable nodes sim = foldl' (\s a -> command a (mapM_ (bootstrap s) (filter (/= a) (addresses s))) s) sim nodes
  where bootstrap s = DHT.handleBootstrap . flip (dhtNode UDP) s

-- | Create a conference with the title "old". Then each of these nodes invites
-- the other one.
conference :: SocketAddress -> [(SocketAddress, SocketAddress)] -> Sim -> Sim
conference creator invites sim = foldl' invite (runFor (Time.seconds 5) (command creator create sim)) invites
  where create = Conference.newConference >>= mapM_ (`Conference.changeTitle` "old")

-- | Do this in the conference of a node.
inConference :: (Conference.ConferenceNumber -> App a) -> App ()
inConference act = mapM_ act . Map.keys . Conference.conferences =<< Conference.getConferences

-- | Invite the second node from the first and accept.
invite :: Sim -> (SocketAddress, SocketAddress) -> Sim
invite sim (a, b) = answering accept (Time.seconds 2) (command a (inConference (Conference.invite (realKey b sim))) sim)

accept :: SocketAddress -> Event -> App ()
accept _ (ConferenceInvite pk _ cookie) = void (Conference.join pk cookie)
accept _ _                              = pure ()

-- | Cut the network in two parts. With 'False', repair it.
cut :: Bool -> [SocketAddress] -> [SocketAddress] -> Sim -> Sim
cut gone some others sim = foldl' (\s (a, b) -> setUdpCut a b gone s) sim [ (a, b) | a <- some, b <- others ]

conferencesOf :: Sim -> SocketAddress -> Map.Map Conference.ConferenceNumber Conference.Conference
conferencesOf sim a = peekAt a (gets (Conference.conferences . conferences)) sim

conferenceOf :: Sim -> SocketAddress -> Maybe Conference.Conference
conferenceOf sim = listToMaybe . Map.elems . conferencesOf sim

-- | Get the names of all members known to a node.
members :: Sim -> SocketAddress -> [ByteString]
members sim = maybe [] (sort . map Conference.peerName . Map.elems . Conference.cfPeers) . conferenceOf sim

titleOf :: Sim -> SocketAddress -> Maybe ByteString
titleOf sim = fmap Conference.cfTitle . conferenceOf sim
