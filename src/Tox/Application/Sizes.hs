{-# LANGUAGE OverloadedStrings #-}
-- | Report externally growable state sizes alongside configured limits.
module Tox.Application.Sizes
  ( Size (..)
  , stateSizes
  , evaluated
  , overLimit
  ) where

import           Tox.Application.State       (GlobalState (..))
import qualified Tox.Chat.Conference         as Conference
import qualified Tox.Chat.GroupChat          as Group
import           Tox.Core.Size               (Size (..), evaluated, overLimit)
import           Tox.Crypto.Core.Keyed       (keyRingGeneration, keyRingSize)
import qualified Tox.DHT.Operation           as DHT
import qualified Tox.Messenger               as Messenger
import qualified Tox.Network.TCP.Connections as Tcp
import qualified Tox.Network.TCP.Pools       as Pools
import qualified Tox.Network.TCP.Server      as Server
import qualified Tox.Onion.Operation         as Onion
import qualified Tox.Session.Connection      as Connection

stateSizes :: GlobalState -> [Size]
stateSizes gs = concat
  [ [Size "Shared keys" (keyRingSize $ keyRing gs) (Just $ 2 * keyRingGeneration)]
  , DHT.sizes (dhtState gs)
  , Onion.sizes (onionState gs)
  , Tcp.sizes (tcpState gs)
  , Pools.sizes (relayPools gs)
  , Server.sizes (tcpServer gs)
  , Connection.sizes (connManager gs)
  , Messenger.sizes (messenger gs)
  , Conference.sizes (conferences gs)
  , Group.sizes (groupChats gs)
  ]
