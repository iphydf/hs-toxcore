\begin{code}
{-# LANGUAGE StrictData #-}
module Tox.Network.Discovery.LAN
    ( portFrom
    , portTo
    , interval
    , announce
    , handlePacket
    ) where

import           Control.Monad                      (forM_, when)
import qualified Crypto.Saltine.Class               as Sodium
import           Data.ByteString                    (ByteString)
import           Data.Word                          (Word16)

import qualified Tox.Core.Time                      as Time
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Operation                  as DHT
import qualified Tox.Network.Core.HostAddress       as HostAddress
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.Networked         (Networked (..))
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
\end{code}

\chapter{LAN discovery}

LAN discovery is a way to discover Tox peers that are on a local network.  If
two Tox friends are on a local network, the most efficient way for them to
communicate together is to use the local network.  If a Tox client is opened on
a local network in which another Tox client exists then good behavior would be
to bootstrap to the network using the Tox client on the local network.  This is
what LAN discovery aims to accomplish.

LAN discovery works by sending a UDP packet through the toxcore UDP socket to
the interface broadcast address on IPv4, the global broadcast address
(255.255.255.255) and the multicast address on IPv6 (FF02::1) on the default
Tox UDP port (33445).

\begin{code}
-- | Default toxcore port range. LAN discovery probes the first port plus a
-- small batch per cycle.
portFrom, portTo, portsPerDiscovery :: Word16
portFrom = 33445
portTo = 33545
portsPerDiscovery = 10

-- | Announce us on the first port and the few from the given one, over IPv6 too
-- if we can. This returns the port where the next announcement starts.
announce :: DHT.DhtNodeMonad m => Bool -> Word16 -> m Word16
announce ipv6 start = do
  dhtPk <- DHT.getsDht (KeyPair.publicKey . DhtState.dhtKeyPair)
  let lastPort = min portTo (start + portsPerDiscovery)
      broadcast = IPv4 $ HostAddress.tupleToHostAddress (255, 255, 255, 255)
      allNodes = IPv6 (0xff020000, 0, 0, 1)
      packet = Packet PacketKind.LanDiscovery (RawPayload $ Sodium.encode dhtPk)
  forM_ (portFrom : [start .. lastPort - 1]) $ \port ->
    forM_ (broadcast : [allNodes | ipv6]) $ \host ->
      sendPacket (NodeInfo UDP (SocketAddress host (fromIntegral port)) dhtPk) packet
  return $ if lastPort == portTo then portFrom + 1 else lastPort
\end{code}

The LAN Discovery packet:

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (33) \\
  \texttt{32}        & DHT public key \\
\end{tabular}

LAN Discovery packets contain the DHT public key of the sender.  When a LAN
Discovery packet is received, a DHT get nodes packet will be sent to the sender
of the packet.  This means that the DHT instance will bootstrap itself to every
peer from which it receives one of these packets.  Through this mechanism, Tox
clients will bootstrap themselves automatically from other Tox clients running
on the local network.

\begin{code}
handlePacket :: DHT.DhtNodeMonad m => SocketAddress -> ByteString -> m ()
handlePacket sa@(SocketAddress host _) payload = do
  ourPk <- DHT.getsDht (KeyPair.publicKey . DhtState.dhtKeyPair)
  case Sodium.decode payload of
    -- Do not save LAN peers for bootstrapping because they announce
    -- continuously. Storing them would let a single peer evict configured
    -- bootstrap nodes.
    Just pk | HostAddress.isLan host, pk /= ourPk -> do
      pinged <- DHT.getsDht DhtState.dhtPinged
      when (pinged < DHT.maxToPing) $ do
        DHT.modifyDht $ \s -> s { DhtState.dhtPinged = pinged + 1 }
        DHT.askCloseNodes (NodeInfo UDP sa pk)
    _ -> return ()
\end{code}

When enabled, toxcore sends these packets every 10 seconds to keep delays low.
The packets could be sent up to every 60 seconds but this would make peer
finding over the network 6 times slower.

\begin{code}
interval :: Time.TimeDiff
interval = Time.seconds 10
\end{code}

LAN discovery enables two friends on a local network to find each other as the
DHT prioritizes LAN addresses over non LAN addresses for DHT peers.  Sending a
get node request/bootstrapping from a peer successfully should also add them to
the list of DHT peers if we are searching for them.  The peer must not be
immediately added if a LAN discovery packet with a DHT public key that we are
searching for is received as there is no cryptographic proof that this packet
is legitimate and not maliciously crafted.  This means that a DHT get node or
ping packet must be sent, and a valid response must be received, before we can
say that this peer has been found.

LAN discovery is how Tox handles and makes everything work well on LAN.
