{-# LANGUAGE LambdaCase          #-}
{-# LANGUAGE OverloadedStrings   #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StrictData          #-}
-- | High-level security property and regression tests. Most checks drive a
-- 'Node' or 'Tox' instance over its wire inputs and observe emitted outputs,
-- events, and state bounds rather than calling internal helpers.
module Tox.Application.SecuritySpec (spec) where

import           Control.Concurrent                 (threadDelay)
import           Control.Exception                  (IOException, SomeException,
                                                     bracket, evaluate, try)
import           Control.Monad                      (forM, forM_, replicateM_,
                                                     unless, void, when, (<=<))
import           Control.Monad.Random               (evalRand, evalRandT,
                                                     mkStdGen)
import           Control.Monad.Validate             (runValidate)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Crypto.Saltine.Core.Box            as SaltineBox
import qualified Data.Binary                        as Binary
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import           Data.Bits                          (finiteBitSize, shiftL, xor)
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Internal           as BSI
import qualified Data.ByteString.Lazy               as LBS
import           Data.Either                        (isLeft)
import           Data.Functor.Identity              (runIdentity)
import           Data.Int                           (Int64)
import           Data.List                          (foldl', mapAccumL)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust, isJust,
                                                     isNothing)
import qualified Data.Set                           as Set
import           Data.Tuple                         (swap)
import           Data.Word                          (Word16, Word32, Word64,
                                                     Word8)
import           Foreign.ForeignPtr                 (withForeignPtr)
import           Foreign.Marshal.Alloc              (free, mallocBytes)
import           Foreign.Marshal.Utils              (fillBytes)
import           Foreign.Ptr                        (Ptr, plusPtr)
import qualified Network.Socket                     as Socket
import qualified Network.Socket.ByteString          as SocketBS
import           System.Timeout                     (timeout)
import           Test.Hspec
import           Test.QuickCheck

import qualified Tox.Application.Node               as Node
import           Tox.Application.Node               (Event (..), Input (..),
                                                     Node, Setup (..),
                                                     Stepped (..))
import qualified Tox.Application.Proxy              as Proxy
import qualified Tox.Application.Save               as Save
import qualified Tox.Application.Sizes              as Sizes
import           Tox.Application.State              (App, Context (..),
                                                     GlobalState (..),
                                                     Output (..), gets,
                                                     initState)
import qualified Tox.Application.Tox                as Tox
import qualified Tox.Chat.Conference                as Conference
import qualified Tox.Chat.GroupChat                 as Group
import qualified Tox.Chat.GroupChatPackets          as GP
import qualified Tox.Core.Bits.Get                  as Bits
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (Timestamp (..))
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Box                (CipherText, PlainText (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Generator          as Generator
import qualified Tox.Crypto.Core.Key                as Key
import           Tox.Crypto.Core.Key                (CombinedKey, Nonce,
                                                     PublicKey, SecretKey)
import qualified Tox.Crypto.Core.Keyed              as Keyed
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair, randomInt)
import qualified Tox.Crypto.Core.Nonce              as Nonce
import qualified Tox.Crypto.Core.Sign               as Sign
import qualified Tox.DHT.DhtPacket                  as DhtPacket
import           Tox.DHT.DhtRequestPacket           (DhtRequestPacket (..))
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Nat                        as Nat
import           Tox.DHT.NodesRequest               (NodesRequest (..))
import           Tox.DHT.NodesResponse              (NodesResponse (..))
import qualified Tox.DHT.Operation                  as DHT
import qualified Tox.DHT.PendingReplies             as PendingReplies
import           Tox.DHT.PingPacket                 (PingPacket (..))
import           Tox.DHT.RpcPacket                  (RequestId (..),
                                                     RpcPacket (..))
import qualified Tox.Messenger                      as Messenger
import qualified Tox.Network.Core.HostAddress       as HostAddress
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo (NodeInfo))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Client             as Client
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Network.TCP.Server             as Server
import           Tox.Onion.GroupAnnounce            (Announce (..),
                                                     packAnnounce,
                                                     unpackAnnounce)
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Onion.PingArray                as PingArray
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Onion.Tunnel                   as Tunnel
import qualified Tox.Persistence                    as P
import           Tox.Persistence.Bytes              (Bytes (..))
import qualified Tox.Persistence.Conferences        as PC
import qualified Tox.Persistence.Friend             as PF
import qualified Tox.Persistence.Groups             as PG
import qualified Tox.Session.Connection             as Connection
import qualified Tox.Transport.Reliability          as Reliability
import qualified Tox.Transport.SecureSession        as SS


{-------------------------------------------------------------------------------
 -
 - :: Helpers.
 -
 ------------------------------------------------------------------------------}

t0 :: Timestamp
t0 = Time.fromSeconds 1000

ctxAt :: Timestamp -> Context
ctxAt t = Context t 1700000000 1024

pubAddr :: Word8 -> SocketAddress
pubAddr n = SocketAddress (IPv4 (tupleToHostAddress (198, 51, 100, n))) 33445

lanAddr :: Word8 -> SocketAddress
lanAddr n = SocketAddress (IPv4 (tupleToHostAddress (192, 168, 1, n))) 33445

udpSetup, tcpOnlySetup, lanSetup, legacySetup :: Setup
udpSetup = Setup True False False SS.NoiseAndLegacy
tcpOnlySetup = Setup False False False SS.NoiseAndLegacy
lanSetup = Setup True False True SS.NoiseAndLegacy
legacySetup = Setup True False False SS.LegacyOnly

mkNode :: Int -> Setup -> Node
mkNode seed setup = runIdentity . (`evalRandT` mkStdGen seed) $ do
  dht <- newKeyPair
  real <- newKeyPair
  Node.newNode setup t0 <$> initState t0 dht real

mkKeyPair :: Int -> KeyPair
mkKeyPair seed = KeyPair.fromSecretKey . fromJust . Sodium.decode . Sign.sha256 . w64 $ fromIntegral seed

mkExtKeys :: Word8 -> GP.ExtKeys
mkExtKeys b = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 b) >>= GP.extKeysFromSign

mkNonce :: Word8 -> Nonce
mkNonce b = fromJust . Sodium.decode $ BS.replicate 24 b

-- | Compute a shared key for valid test key pairs without depending on the
-- return type of 'CombinedKey.precompute'.
testShared :: SecretKey -> PublicKey -> CombinedKey
testShared sk pk = Key.fromSodium $ SaltineBox.beforeNM (Key.toSodium sk) (Key.toSodium pk)

enc :: Binary.Binary a => a -> ByteString
enc = LBS.toStrict . Binary.encode

w16 :: Word16 -> ByteString
w16 = LBS.toStrict . Put.runPut . Put.putWord16be

w32 :: Word32 -> ByteString
w32 = LBS.toStrict . Put.runPut . Put.putWord32be

w64 :: Word64 -> ByteString
w64 = LBS.toStrict . Put.runPut . Put.putWord64be

mustRight :: Show e => Either e a -> a
mustRight = either (error . show) id

firstOf :: [a] -> a
firstOf (x : _) = x
firstOf []      = error "SecuritySpec: expected a non-empty list"

mustCipher :: ByteString -> CipherText
mustCipher = either (error . show) id . runValidate . Box.cipherText

seal :: CombinedKey -> Nonce -> ByteString -> ByteString
seal ck nonce = Box.unCipherText . Box.encrypt ck nonce . PlainText

open :: CombinedKey -> Nonce -> ByteString -> Maybe ByteString
open ck nonce bs = case runValidate (Box.cipherText bs) of
  Right ct -> unPlainText <$> Box.decrypt ck nonce ct
  Left _   -> Nothing

-- | Canonical RFC 7748 small-order X25519 points (0, 1, p - 1, p, p + 1).
lowOrderKeys :: [PublicKey]
lowOrderKeys = map (fromJust . Sodium.decode . BS.pack)
  [ replicate 32 0
  , 1 : replicate 31 0
  , 0xec : replicate 30 0xff ++ [0x7f]
  , 0xed : replicate 30 0xff ++ [0x7f]
  , 0xee : replicate 30 0xff ++ [0x7f]
  ]

zeroPk :: PublicKey
zeroPk = firstOf lowOrderKeys

nodeDhtPk :: Node -> PublicKey
nodeDhtPk = Node.peek (gets (KeyPair.publicKey . DhtState.dhtKeyPair . dhtState))

nodeRealPk :: Node -> PublicKey
nodeRealPk = Node.peek (gets (KeyPair.publicKey . Connection.ourRealKeys . connManager))

nodeDataPk :: Node -> PublicKey
nodeDataPk = Node.peek (gets (KeyPair.publicKey . Onion.ourDataKeys . onionState))

feed :: Context -> Input -> Node -> (Node, [Output], [Event])
feed ctx inp n = let Stepped n' outs evs = Node.handleInput ctx inp n in (n', outs, evs)

feedAll :: Context -> [Input] -> Node -> (Node, [Output], [Event])
feedAll ctx = flip $ \n0 -> foldl' go (n0, [], [])
  where
    go (n, os, es) inp =
      let Stepped n' o e = Node.handleInput ctx inp n
      in (n', os ++ o, es ++ e)

cmd :: Timestamp -> App () -> Node -> (Node, [Output], [Event])
cmd t act = feed (ctxAt t) (Command act)

-- | Drain due work up to a step cap, returning whether the node went to sleep.
drainDue :: Int -> Timestamp -> Node -> (Bool, Node, [Output], [Event])
drainDue limit t = go limit [] []
  where
    go 0 os es n = (maybe True (> t) (Node.nextDeadline n), n, os, es)
    go k os es n
      | maybe True (> t) (Node.nextDeadline n) = (True, n, os, es)
      | otherwise =
          let Stepped n' o e = Node.handleDue (ctxAt t) n
          in go (k - 1) (os ++ o) (es ++ e) n'

-- | Build a framed encrypted TCP packet.
tcpFrame :: CombinedKey -> Nonce -> ByteString -> (ByteString, Nonce)
tcpFrame ck nonce plain =
  let ct = seal ck nonce plain
  in (w16 (fromIntegral (BS.length ct)) <> ct, Nonce.increment nonce)

-- | Connect a node to a simulated TCP relay and complete the handshake and
-- initial ping/pong. Returns the updated node, socket number, session key,
-- relay send nonce, and client send nonce.
connectSimRelay :: Timestamp -> KeyPair -> SocketAddress -> Node
                -> (Node, Int, CombinedKey, Nonce, Nonce)
connectSimRelay t relayKp addr =
  connectSimRelayWith t relayKp (Tcp.addRelay (NodeInfo TCP addr (publicKey relayKp)))

connectSimRelayWith :: Timestamp -> KeyPair -> App () -> Node
                    -> (Node, Int, CombinedKey, Nonce, Nonce)
connectSimRelayWith t relayKp start n0 =
  let (n1, outs1, _) = cmd t start n0
      (sock, hello) = firstOf [ (s, bs) | RelaySend Nothing pk s bs <- outs1, pk == publicKey relayKp ]
      hsKey = testShared (secretKey relayKp) (nodeDhtPk n0)
      cNonce = fromJust . Sodium.decode $ BS.take 24 (BS.drop 32 hello)
      cPlain = fromJust $ open hsKey cNonce (BS.drop 56 hello)
      cTempPk = fromJust . Sodium.decode $ BS.take 32 cPlain
      cSentNonce = fromJust . Sodium.decode $ BS.drop 32 cPlain
      rTemp = mkKeyPair 777
      rHsNonce = mkNonce 0x41
      rSentNonce = mkNonce 0x42
      rHello = Sodium.encode rHsNonce <> seal hsKey rHsNonce (Sodium.encode (publicKey rTemp) <> Sodium.encode rSentNonce)
      sessKey = testShared (secretKey rTemp) cTempPk
      (n2, outs2, _) = feed (ctxAt t) (RelayBytes Nothing (publicKey relayKp) sock rHello) n1
      frames = [ bs | RelaySend Nothing pk s bs <- outs2, pk == publicKey relayKp, s == sock ]
      nonces = iterate Nonce.increment cSentNonce
      packets = [ fromJust $ open sessKey nonce (BS.drop 2 bs) | (nonce, bs) <- zip nonces frames ]
      -- The routing requests come before the ping.
      pingPlain = firstOf (filter ((== Client.packetPing) . BS.head) packets)
      pongPlain = BS.cons Client.packetPong (BS.drop 1 pingPlain)
      (pongFrame, rNext) = tcpFrame sessKey rSentNonce pongPlain
      (n3, _, _) = feed (ctxAt t) (RelayBytes Nothing (publicKey relayKp) sock pongFrame) n2
  in (n3, sock, sessKey, rNext, nonces !! length frames)

-- | Build a sealed group handshake datagram (including kind byte).
mkGroupHandshake :: GP.ExtKeys -> PublicKey -> Nonce -> GP.Handshake -> ByteString
mkGroupHandshake sender receiverPk nonce h =
  BS.singleton (PacketKind.kindToByte PacketKind.GroupHandshake)
    <> Sodium.encode (GP.extEncPk sender)
    <> Sodium.encode receiverPk
    <> Sodium.encode nonce
    <> seal (testShared (GP.extEncSk sender) receiverPk) nonce (GP.packHandshake h)

-- | Establish a direct legacy net_crypto session between two nodes by
-- exchanging their UDP packets until both report the friend online.
exchangeUdp :: Timestamp -> SocketAddress -> SocketAddress -> [ByteString] -> [ByteString] -> Node -> Node -> (Node, Node, [Event], [Event])
exchangeUdp t addrA addrB initA initB a0 b0 = go (40 :: Int) a0 b0 initA initB [] []
  where
    go 0 a b _ _ ea eb = (a, b, ea, eb)
    go k a b toA toB ea eb =
      let (a1, oa1, ea1) = feedAll (ctxAt t) [ Datagram addrB p | p <- toA ] a
          (b1, ob1, eb1) = feedAll (ctxAt t) [ Datagram addrA p | p <- toB ] b
          (_, a2, oa2, ea2) = drainDue 10 t a1
          (_, b2, ob2, eb2) = drainDue 10 t b1
          nextB = [ p | SendUdp dst p <- oa1 ++ oa2, dst == addrB ]
          nextA = [ p | SendUdp dst p <- ob1 ++ ob2, dst == addrA ]
          ea' = ea ++ ea1 ++ ea2
          eb' = eb ++ eb1 ++ eb2
      in if null nextA && null nextB
           then (a2, b2, ea', eb')
           else go (k - 1) a2 b2 nextA nextB ea' eb'

-- | Create two online legacy-mode friend nodes at 'pubAddr 1' and 'pubAddr 2'.
onlineLegacyPair :: Int -> Int -> (Node, Node)
onlineLegacyPair seedA seedB =
  let a0 = mkNode seedA legacySetup
      b0 = mkNode seedB legacySetup
      addrA = pubAddr 1
      addrB = pubAddr 2
      (a1, oa, _) = cmd t0 (do
        Messenger.addFriend (nodeRealPk b0)
        void $ Connection.setFriendDhtPk (nodeRealPk b0) (nodeDhtPk b0)
        Connection.setFriendIpPort (nodeRealPk b0) (NodeInfo UDP addrB (nodeDhtPk b0))) a0
      (b1, ob, _) = cmd t0 (do
        Messenger.addFriend (nodeRealPk a0)
        void $ Connection.setFriendDhtPk (nodeRealPk a0) (nodeDhtPk a0)
        Connection.setFriendIpPort (nodeRealPk a0) (NodeInfo UDP addrA (nodeDhtPk a0))) b0
      toA = [ p | SendUdp dst p <- ob, dst == addrA ]
      toB = [ p | SendUdp dst p <- oa, dst == addrB ]
      (a3, b3, _, _) = exchangeUdp t0 addrA addrB toA toB a1 b1
  in (a3, b3)

-- | Wrap an onion data response directed at a node's data key.
mkOnionDataResponse :: PublicKey -> KeyPair -> Nonce -> PublicKey -> ByteString -> ByteString
mkOnionDataResponse targetDataPk tempKp nonce senderRealPk innerCipher =
  let inner = RPC.DataRouteInner senderRealPk (mustCipher innerCipher)
      outer = Box.encrypt (testShared (secretKey tempKp) targetDataPk) nonce (Box.encode inner)
      res = RPC.DataRouteResponse nonce (publicKey tempKp) outer
  in BS.cons (PacketKind.kindToByte PacketKind.OnionDataResponse) (enc res)

-- | Seal a DHT packet with kind byte.
mkDhtDatagram :: Binary.Binary a => PacketKind.PacketKind -> KeyPair -> PublicKey -> Nonce -> a -> ByteString
mkDhtDatagram kind sender receiverPk nonce payload =
  let ct = Box.encrypt (testShared (secretKey sender) receiverPk) nonce (Box.encode payload)
  in BS.cons (PacketKind.kindToByte kind) (enc (DhtPacket.DhtPacket (publicKey sender) nonce ct))

-- | Build a 1-hop-unwrappable OnionRequest0 targeting @nextHop@.
mkOnionReq0 :: KeyPair -> PublicKey -> Nonce -> SocketAddress -> ByteString -> ByteString
mkOnionReq0 sender relayPk nonce nextHop inner =
  let plain = enc (Tunnel.OnionIPPort nextHop) <> inner
      ct = Box.encrypt (testShared (secretKey sender) relayPk) nonce (PlainText plain)
  in BS.cons (PacketKind.kindToByte PacketKind.OnionRequest0)
       (enc (Tunnel.OnionRequest0 nonce (publicKey sender) ct))

-- | Create a node holding a public or private group (number 0) with a
-- handshaked peer (optionally confirmed). Returns node, group self enc key,
-- peer session shared key, and the original handshake request datagram.
groupWithPeer :: Bool -> Bool -> GP.ExtKeys -> KeyPair -> SocketAddress
              -> (Node, PublicKey, CombinedKey, ByteString, ByteString)
groupWithPeer isPriv confirmed peerExt peerSess addr =
  let n0 = mkNode 11 udpSetup
      (n1, _, _) = cmd t0 (do
        g <- fromJust <$> Group.createGroup isPriv "room" "founder"
        when isPriv $ void $ Group.addPeer g (GP.extEncPk peerExt) (Just addr) Nothing) n0
      selfPk = Node.peek (gets (Group.selfEncPk . (Map.! 0) . Group.groups . groupChats)) n1
      req = GP.Handshake GP.handshakeRequest (publicKey peerSess) (GP.extSigPk peerExt)
              GP.requestInvite (if isPriv then GP.joinPrivate else GP.joinPublic) Nothing
      reqPkt = mkGroupHandshake peerExt selfPk (mkNonce 1) req
      (n2, _, _) = feed (ctxAt t0) (Datagram addr reqPkt) n1
      (_, n3, outs3, _) = drainDue 10 t0 n2
      respPkt = firstOf [ p | SendUdp dst p <- outs3, dst == addr
                         , BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.GroupHandshake) ]
      resp = fromJust $ GP.openHandshake (GP.extEncSk peerExt) (BS.drop 1 respPkt)
      shared = testShared (secretKey peerSess) (GP.hsSessionPk resp)
      ackPkt = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 2) GP.gpHsResponseAck (Just 2) BS.empty
      (n4, _, _) = feed (ctxAt t0) (Datagram addr ackPkt) n3
      n5 = if not confirmed then n4 else
        let infoPkt = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 3)
                        GP.gpPeerInfoResponse (Just 3) (GP.packPeerInfo "peer" 0)
            (n', _, _) = feed (ctxAt t0) (Datagram addr infoPkt) n4
        in n'
  in (n5, selfPk, shared, reqPkt, respPkt)

-- | Build a client handshake and first ping to a node's TCP relay server.
confirmServerClient :: Timestamp -> Server.ClientId -> KeyPair -> Node -> Node
confirmServerClient t cid clientKp n0 =
  let srvPk = nodeDhtPk n0
      hsKey = testShared (secretKey clientKp) srvPk
      cTemp = mkKeyPair (10000 + fromIntegral cid)
      cSent = mkNonce 0x11
      cHs = mkNonce 0x12
      hello = Sodium.encode (publicKey clientKp) <> Sodium.encode cHs
        <> seal hsKey cHs (Sodium.encode (publicKey cTemp) <> Sodium.encode cSent)
      (n1, _, _) = feed (ctxAt t) (ClientAccepted cid) n0
      (n2, outs2, _) = feed (ctxAt t) (ClientBytes cid hello) n1
  in case [ bs | ClientSend c bs <- outs2, c == cid ] of
       rHello : _ ->
         let rNonce = fromJust . Sodium.decode $ BS.take 24 rHello
             rPlain = fromJust $ open hsKey rNonce (BS.drop 24 rHello)
             rTempPk = fromJust . Sodium.decode $ BS.take 32 rPlain
             sessKey = testShared (secretKey cTemp) rTempPk
             (ping, _) = tcpFrame sessKey cSent (Client.pingPacket Client.packetPing 1)
             (n3, _, _) = feed (ctxAt t) (ClientBytes cid ping) n2
         in n3
       [] -> n2

-- | Pick a free local port by binding port 0 and closing immediately.
freePort :: Socket.SocketType -> IO Word16
freePort ty = bracket (Socket.socket Socket.AF_INET ty Socket.defaultProtocol) Socket.close $ \s -> do
  Socket.bind s (Socket.SockAddrInet 0 0)
  fromIntegral <$> Socket.socketPort s

-- | Allocate, fill, and free a 32-byte C heap chunk to poison freed memory.
poison32 :: Word8 -> IO ()
poison32 byte = do
  p <- mallocBytes 32 :: IO (Ptr Word8)
  fillBytes p byte 32
  free p

{-# NOINLINE computeWith #-}
computeWith :: SecretKey -> PublicKey -> IO String
computeWith sk pk = evaluate (show (CombinedKey.precompute sk pk))


{-------------------------------------------------------------------------------
 -
 - :: Spec.
 -
 ------------------------------------------------------------------------------}

spec :: Spec
spec = do
  describe "crypto and core invariants" $ do
    it "never sends DHT packets or connects to TCP relays with low-order keys" $
      forM_ lowOrderKeys $ \bad -> do
        let n0 = mkNode 1 udpSetup
            (n1, outs1, _) = cmd t0 (Node.bootstrapNode (NodeInfo UDP (pubAddr 9) bad)) n0
            (_, outs2, _) = cmd t0 (Tcp.addRelay (NodeInfo TCP (pubAddr 10) bad)) n1
        [ () | SendUdp _ _ <- outs1 ] `shouldBe` []
        [ () | RelayConnect {} <- outs2 ] `shouldBe` []

    it "computes the same result for a low-order key regardless of prior C heap bytes" $ do
      KeyPair sk _ <- KeyPair.newKeyPair
      results <- forM [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88] $ \b -> do
        poison32 b
        computeWith sk zeroPk
      Set.size (Set.fromList results) `shouldBe` 1

    it "rejects a TCP server client handshake carrying a low-order temporary key" $ do
      let n0 = mkNode 2 udpSetup
          clientKp = mkKeyPair 3
          hsKey = testShared (secretKey clientKp) (nodeDhtPk n0)
          hello = Sodium.encode (publicKey clientKp) <> Sodium.encode (mkNonce 1)
            <> seal hsKey (mkNonce 1) (Sodium.encode zeroPk <> Sodium.encode (mkNonce 2))
          (n1, _, _) = feed (ctxAt t0) (ClientAccepted 1) n0
          (_, outs, _) = feed (ctxAt t0) (ClientBytes 1 hello) n1
      [ () | ClientSend 1 _ <- outs ] `shouldBe` []
      [ () | ClientClose 1 <- outs ] `shouldNotBe` []

    it "rejects a group key rotation with a low-order key and keeps the active session" $ do
      let peerExt = mkExtKeys 5
          peerSess = mkKeyPair 6
          addr = pubAddr 7
          (n0, _, shared, _, _) = groupWithPeer False True peerExt peerSess addr
          tLater = Time.addTime t0 (Time.seconds 200)
          rotPkt = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 10)
                     GP.gpKeyRotation (Just 4) (BS.singleton 0 <> Sodium.encode zeroPk)
          (n1, _, _) = feed (ctxAt tLater) (Datagram addr rotPkt) n0
          msgPkt = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 11)
                     GP.gpBroadcast (Just 5) (BS.singleton GP.bcPlainMessage <> w32 99 <> "still here")
          (_, _, evs) = feed (ctxAt tLater) (Datagram addr msgPkt) n1
      [ txt | GroupMessage 0 _ _ txt 99 <- evs ] `shouldBe` ["still here"]

    it "rejects an Ed25519 secret key whose public half does not match its seed" $ do
      let kp = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 9)
          sk = Sign.signSecretKey kp
          bad = BS.take 63 sk <> BS.singleton (BS.last sk `xor` 1)
      Sign.signKeyPair bad `shouldBe` Nothing

    it "keeps randomInt within [0, bound) for bounds near maxBound" $ property $
      \(seed :: Int) ->
        let bound = maxBound :: Int
            r = evalRand (randomInt bound) (mkStdGen seed)
        in r >= 0 && r < bound

    it "rejects BitGet byte counts that overflow bit lengths and widths past word size" $ do
      let huge = 1 `shiftL` (finiteBitSize (0 :: Int) - 3)
          res = Get.runGetOrFail (Bits.runBitGet (Bits.getByteString huge)) "ab"
      isLeft res `shouldBe` True
      wide16 <- try (evaluate $ Get.runGet (Bits.runBitGet (Bits.getWord16be 17)) "abcd")
      wide32 <- try (evaluate $ Get.runGet (Bits.runBitGet (Bits.getWord32be 33)) "abcdefgh")
      wide64 <- try (evaluate $ Get.runGet (Bits.runBitGet (Bits.getWord64be 65)) "0123456789abcdef")
      isLeft (wide16 :: Either SomeException Word16) `shouldBe` True
      isLeft (wide32 :: Either SomeException Word32) `shouldBe` True
      isLeft (wide64 :: Either SomeException Word64) `shouldBe` True

    it "does not share the backing buffer between consecutive Generator slices" $ do
      let g0 = fromJust $ Generator.newGenerator (BS.replicate 32 3)
          (a, g1) = Generator.takeBytes 16 g0
          (b, _) = Generator.takeBytes 16 g1
          (fpA, offA, _) = BSI.toForeignPtr a
          (fpB, offB, _) = BSI.toForeignPtr b
      adjacent <- withForeignPtr fpA $ \pA -> withForeignPtr fpB $ \pB ->
        pure (pB `plusPtr` offB == pA `plusPtr` (offA + 16))
      adjacent `shouldBe` False

  describe "TCP relays and server" $ do
    it "rejects a reflected TCP relay handshake" $ do
      let n0 = mkNode 10 tcpOnlySetup
          relayKp = mkKeyPair 20
          relay = NodeInfo TCP (pubAddr 20) (publicKey relayKp)
          (n1, outs1, _) = cmd t0 (Tcp.addRelay relay) n0
          (sock, hello) = firstOf [ (s, bs) | RelaySend Nothing _ s bs <- outs1 ]
          reflected = BS.drop 32 hello
          (n2, outs2, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock reflected) n1
      Node.peek (gets (Tcp.confirmedRelays . tcpState)) n2 `shouldBe` []
      [ () | RelayClose Nothing pk <- outs2, pk == publicKey relayKp ] `shouldNotBe` []

    it "does not confirm a TCP relay on its handshake alone, while still sending a ping" $ do
      let n0 = mkNode 11 tcpOnlySetup
          relayKp = mkKeyPair 21
          rTemp = mkKeyPair 22
          relay = NodeInfo TCP (pubAddr 21) (publicKey relayKp)
          (n1, outs1, _) = cmd t0 (Tcp.addRelay relay) n0
          sock = firstOf [ s | RelayConnect Nothing _ s <- outs1 ]
          hsKey = testShared (secretKey relayKp) (nodeDhtPk n0)
          rHello = Sodium.encode (mkNonce 0x55)
            <> seal hsKey (mkNonce 0x55) (Sodium.encode (publicKey rTemp) <> Sodium.encode (mkNonce 0x56))
          (n2, outs2, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock rHello) n1
      Node.peek (gets (Tcp.confirmedRelays . tcpState)) n2 `shouldBe` []
      [ () | RelaySend Nothing pk s _ <- outs2, pk == publicKey relayKp, s == sock ] `shouldNotBe` []

    it "throttles reconnects when a confirmed TCP relay closes right away" $ do
      let relayKp = mkKeyPair 23
          (n1, sock, _, _, _) = connectSimRelay t0 relayKp (pubAddr 23) (mkNode 12 tcpOnlySetup)
          (_, outs, _) = feed (ctxAt t0) (RelayClosed Nothing (publicKey relayKp) sock) n1
      [ () | RelayConnect Nothing _ _ <- outs ] `shouldBe` []

    it "refuses peer-supplied non-public and port-0 TCP relays when local discovery is off" $ do
      let badHosts =
            [ "0.0.0.0", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1"
            , "100.64.0.1", "169.254.169.254", "169.254.0.1", "169.254.255.1"
            , "192.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"
            , "::", "::1", "fd00::1", "fe80::1", "fec0::1", "ff02::1"
            , "64:ff9b::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:0:127.0.0.1"
            ]
          badAddrs = [ SocketAddress (fromJust (HostAddress.readAddress h)) 33445 | h <- badHosts ]
            ++ [ SocketAddress (fromJust (HostAddress.readAddress "198.51.100.99")) 0 ]
          friendKp = mkKeyPair 30
          friendDht = mkKeyPair 31
          n0 = mkNode 13 udpSetup
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey friendKp)
            void $ Connection.setFriendDhtPk (publicKey friendKp) (publicKey friendDht)
            void $ Group.createGroup False "room" "founder") n0
          selfGroupPk = Node.peek (gets (Group.selfEncPk . (Map.! 0) . Group.groups . groupChats)) n1
      forM_ (zip [100 ..] badAddrs) $ \(i, addr) -> do
        let relay = NodeInfo TCP addr (publicKey (mkKeyPair i))
            (_, outsF, _) = cmd t0 (Connection.addFriendRelay (publicKey friendKp) relay) n1
            peerExt = mkExtKeys (fromIntegral (i `mod` 200 + 1))
            hs = GP.Handshake GP.handshakeRequest (publicKey (mkKeyPair (i + 500))) (GP.extSigPk peerExt)
                   GP.requestInvite GP.joinPublic (Just relay)
            (_, outsG, _) = feed (ctxAt t0) (Datagram (pubAddr 50) (mkGroupHandshake peerExt selfGroupPk (mkNonce 7) hs)) n1
        [ NodeInfo.address r | RelayConnect _ r _ <- outsF ++ outsG ] `shouldBe` []
      -- Our own relay on loopback must still be allowed.
      let ownAddr = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) 33445
          (_, outsOwn, _) = cmd t0 (Node.useOwnRelay ownAddr) n1
      [ NodeInfo.address r | RelayConnect Nothing r _ <- outsOwn ] `shouldBe` [ownAddr]

    it "takes relays from friends in the local network, but not on loopback or link-local addresses" $ do
      let friendKp = mkKeyPair 32
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey friendKp)
            void $ Connection.setFriendDhtPk (publicKey friendKp) (publicKey (mkKeyPair 33))) (mkNode 13 lanSetup)
          takes h =
            let addr = SocketAddress (fromJust (HostAddress.readAddress h)) 33445
                (_, outs, _) = cmd t0 (Connection.addFriendRelay (publicKey friendKp) (NodeInfo TCP addr (publicKey (mkKeyPair 34)))) n1
            in not (null [ () | RelayConnect _ r _ <- outs, NodeInfo.address r == addr ])
      map takes ["192.168.1.7", "10.0.0.7", "fd00::7", "198.51.100.7"] `shouldBe` replicate 4 True
      map takes ["127.0.0.1", "::1", "169.254.169.254", "fe80::7", "::ffff:127.0.0.1", "::ffff:169.254.1.1"] `shouldBe` replicate 6 False

    it "keeps a known TCP relay's address when a peer advertises it on a non-public address" $ do
      let spoofAddr = SocketAddress (IPv4 (tupleToHostAddress (127, 0, 0, 1))) 22
          friendKp = mkKeyPair 32
          friendDht = mkKeyPair 33
          peerRelayKp = mkKeyPair 34
          mainRelayKp = mkKeyPair 35
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey friendKp)
            void $ Connection.setFriendDhtPk (publicKey friendKp) (publicKey friendDht)
            void $ Group.createGroup False "room" "founder") (mkNode 13 udpSetup)
          -- A peer-only relay is in tsRelays, not tsWanted, so reconnect reads tsPeers.
          (n2, sock, _, _, _) = connectSimRelayWith t0 peerRelayKp
            (Connection.addFriendRelay (publicKey friendKp) (NodeInfo TCP (pubAddr 40) (publicKey peerRelayKp))) n1
          (n3, _, _) = cmd t0
            (Connection.addFriendRelay (publicKey friendKp) (NodeInfo TCP spoofAddr (publicKey peerRelayKp))) n2
          t1 = Time.addTime t0 Tcp.connectTimeout
          (_, outsF, _) = feed (ctxAt t1) (RelayClosed Nothing (publicKey peerRelayKp) sock) n3
          -- A main relay named by a group peer must keep our address in the group pool.
          (n4, _, _, _, _) = connectSimRelay t0 mainRelayKp (pubAddr 41) n1
          selfGroupPk = Node.peek (gets (Group.selfEncPk . (Map.! 0) . Group.groups . groupChats)) n4
          peerExt = mkExtKeys 77
          hs = GP.Handshake GP.handshakeRequest (publicKey (mkKeyPair 677)) (GP.extSigPk peerExt)
                 GP.requestInvite GP.joinPublic (Just (NodeInfo TCP spoofAddr (publicKey mainRelayKp)))
          (_, outsG, _) = feed (ctxAt t0) (Datagram (pubAddr 50) (mkGroupHandshake peerExt selfGroupPk (mkNonce 8) hs)) n4
          friendAddrs = [ NodeInfo.address r | RelayConnect Nothing r _ <- outsF, NodeInfo.publicKey r == publicKey peerRelayKp ]
          groupAddrs = [ NodeInfo.address r | RelayConnect (Just _) r _ <- outsG, NodeInfo.publicKey r == publicKey mainRelayKp ]
      (friendAddrs, groupAddrs) `shouldBe` ([pubAddr 40], [pubAddr 41])

    it "connects to six new relays of a peer in a second, however many it names" $ do
      let friendKp = mkKeyPair 36
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey friendKp)
            void $ Connection.setFriendDhtPk (publicKey friendKp) (publicKey (mkKeyPair 37))) (mkNode 13 udpSetup)
          name i = Connection.addFriendRelay (publicKey friendKp) (NodeInfo TCP (pubAddr i) (publicKey (mkKeyPair (4000 + fromIntegral i))))
          (n2, outs2, _) = cmd t0 (mapM_ name [1 .. 50]) n1
          (_, outs3, _) = cmd (Time.addTime t0 Tcp.newRelaysInterval) (mapM_ name [51 .. 100]) n2
      [ length [ () | RelayConnect Nothing _ _ <- outs ] | outs <- [outs2, outs3] ] `shouldBe` [6, 6]

    it "caps total open TCP relay connections across many peers" $ do
      let n0 = mkNode 14 udpSetup
          addMany = forM_ [1 .. 200 :: Int] $ \i -> do
            let peer = publicKey (mkKeyPair (1000 + i))
                relay = NodeInfo TCP (SocketAddress (IPv4 (tupleToHostAddress (203, 0, 113, fromIntegral (i `mod` 250 + 1)))) 33445)
                          (publicKey (mkKeyPair (2000 + i)))
            Tcp.addPeerRelay peer relay
          (n1, _, _) = cmd t0 addMany n0
          openCount = Node.peek (gets (Map.size . Tcp.tsRelays . tcpState)) n1
          over = Node.peek (gets (filter Sizes.overLimit . Sizes.stateSizes)) n1
      openCount `shouldSatisfy` (<= 64)
      over `shouldBe` []

    it "caps confirmed clients on the TCP relay server" $ do
      let n0 = mkNode 15 udpSetup
          n1 = foldl' (\n i -> confirmServerClient t0 i (mkKeyPair (3000 + fromIntegral i)) n) n0 [1 .. 1050]
          confirmed = Node.peek (gets (length . filter Server.clConfirmed . Map.elems . Server.tsClients . tcpServer)) n1
          over = Node.peek (gets (filter Sizes.overLimit . Sizes.stateSizes)) n1
      confirmed `shouldSatisfy` (<= 1024)
      over `shouldBe` []

    it "closes a blocked TCP relay writer on kill instead of keeping queued bytes alive" $ do
      tcpPort <- freePort Socket.Stream
      let opts = Tox.defaultOptions { Tox.optLocalDiscovery = False, Tox.optTcpPort = Just tcpPort, Tox.optIpv6Enabled = False }
      tox <- Tox.new opts >>= either (fail . show) pure
      clientKp <- KeyPair.newKeyPair
      cTemp <- KeyPair.newKeyPair
      let cSent0 = mkNonce 0x21
          cHs = mkNonce 0x22
          hsKey = testShared (secretKey clientKp) (Tox.selfDhtId tox)
          hello = Sodium.encode (publicKey clientKp) <> Sodium.encode cHs
            <> seal hsKey cHs (Sodium.encode (publicKey cTemp) <> Sodium.encode cSent0)
          recvExact s n acc
            | BS.length acc >= n = pure acc
            | otherwise = do
                chunk <- SocketBS.recv s (n - BS.length acc)
                if BS.null chunk then fail "unexpected EOF" else recvExact s n (acc <> chunk)
          queuedNow = sum . map Tox.sizeCount . filter ((== "Bytes waiting on our relay's clients") . Tox.sizeName)
            <$> Tox.sizes tox
          -- Frames start with a 16 bit length.
          frameLengths bytes
            | BS.length bytes < 2 = []
            | otherwise = let n = fromIntegral (BS.index bytes 0) * 256 + fromIntegral (BS.index bytes 1) in n : frameLengths (BS.drop (2 + n) bytes)
      bracket (Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol) Socket.close $ \sock -> do
        Socket.setSocketOption sock Socket.RecvBuffer 4096
        Socket.connect sock (Socket.SockAddrInet (fromIntegral tcpPort) (Socket.tupleToHostAddress (127, 0, 0, 1)))
        SocketBS.sendAll sock hello
        rHello <- recvExact sock Client.serverHandshakeLength BS.empty
        let rNonce = fromJust . Sodium.decode $ BS.take 24 rHello
            rPlain = fromJust $ open hsKey rNonce (BS.drop 24 rHello)
            rTempPk = fromJust . Sodium.decode $ BS.take 32 rPlain
            sessKey = testShared (secretKey cTemp) rTempPk
            send nonce plains = nonce' <$ SocketBS.sendAll sock (BS.concat frames)
              where (nonce', frames) = mapAccumL (\n -> swap . tcpFrame sessKey n) nonce plains
            large = fromJust $ Client.oobSend (publicKey clientKp) (BS.replicate Client.maxOobDataLength 0)
            -- Wait until the queue is empty or has been the same for 100 ms.
            settle :: Int -> Int -> IO Int
            settle n queued
              | n == 0 || queued == 0 = pure queued
              | otherwise = threadDelay 10000 >> queuedNow >>= \now -> settle (if now == queued then n - 1 else 10) now
            -- Send data to ourselves until the socket is full. Then the rest stays in the queue.
            fill nonce = do
              nonce' <- send nonce (replicate 100 large)
              threadDelay 10000
              queued <- queuedNow >>= settle 10
              if queued > 0 then pure nonce' else fill nonce'
        nonce <- timeout 5000000 (fill cSent0) >>= maybe (fail "the system takes everything") pure
        _ <- send nonce (replicate 1000 (Client.routingRequest (publicKey clientKp)))
        timeout 5000000 (queuedNow >>= settle 10) >>= (`shouldSatisfy` maybe False (> 0))
        Tox.kill tox
        let drain seen = try (SocketBS.recv sock 65536) >>= \case
              Right chunk | not (BS.null chunk) -> drain (chunk : seen)
              Right _                           -> pure seen
              Left (_ :: IOException)           -> pure seen
        got <- timeout 5000000 (drain [])
        case frameLengths . BS.concat . reverse <$> got of
          Nothing   -> expectationFailure "socket stayed open after Tox.kill"
          Just seen -> length (filter (== 16 + 34) seen) `shouldBe` 0

    it "ignores unsolicited routing responses, data on unready routes, zero pings, and huge OOB" $ do
      let relayKp = mkKeyPair 24
          victim = publicKey (mkKeyPair 25)
          asked = publicKey (mkKeyPair 26)
          (n1, sock, sessKey, rN0, _) = connectSimRelay t0 relayKp (pubAddr 24) (mkNode 16 tcpOnlySetup)
          (f1, rN1) = tcpFrame sessKey rN0 (BS.pack [Client.packetRoutingResponse, 16] <> Sodium.encode victim)
          (f2, rN2) = tcpFrame sessKey rN1 (BS.pack [Client.packetConnectNotification, 16])
          (n2, _, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock (f1 <> f2)) n1
          routes2 = Node.peek (gets (maybe Map.empty Client.rcRoutes . Map.lookup (publicKey relayKp) . Tcp.tsRelays . tcpState)) n2
      routes2 `shouldBe` Map.empty
      -- Request a route for 'asked', register it without connecting, and ensure data is dropped.
      let (n3, _, _) = cmd t0 (Tcp.addPeerRelay asked (NodeInfo TCP (pubAddr 24) (publicKey relayKp))) n2
          (f3, rN3) = tcpFrame sessKey rN2 (BS.pack [Client.packetRoutingResponse, 17] <> Sodium.encode asked)
          (f4, rN4) = tcpFrame sessKey rN3 (BS.cons 17 (BS.singleton 0x1a <> "ignored"))
          (n4, _, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock (f3 <> f4)) n3
          rc4 = Node.peek (gets ((Map.! publicKey relayKp) . Tcp.tsRelays . tcpState)) n4
          (f5, _) = tcpFrame sessKey rN4 (BS.cons 17 "still-not-online")
      case Client.receiveBytes f5 rc4 of
        Right (_, evs, _) -> evs `shouldBe` []
        Left ()           -> expectationFailure "unexpected protocol error"
      -- Zero ping ID and oversized OOB must be rejected.
      let (zeroPing, _) = tcpFrame sessKey rN4 (Client.pingPacket Client.packetPing 0)
          (hugeOob, _) = tcpFrame sessKey rN4 (BS.cons Client.packetOobRecv (Sodium.encode victim <> BS.replicate (Client.maxOobDataLength + 1) 0))
      isLeft (Client.receiveBytes zeroPing rc4) `shouldBe` True
      isLeft (Client.receiveBytes hugeOob rc4) `shouldBe` True

    it "drops relay routes and notifies the relay when removing a peer" $ do
      let relayKp = mkKeyPair 27
          peer = publicKey (mkKeyPair 28)
          (n1, sock, sessKey, rN0, cN0) = connectSimRelay t0 relayKp (pubAddr 27) (mkNode 17 tcpOnlySetup)
          (n2, _, _) = cmd t0 (Tcp.addPeerRelay peer (NodeInfo TCP (pubAddr 27) (publicKey relayKp))) n1
          (f1, _) = tcpFrame sessKey rN0 (BS.pack [Client.packetRoutingResponse, 16] <> Sodium.encode peer)
          (n3, _, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock f1) n2
          (n4, outs4, _) = cmd t0 (Tcp.removePeer peer) n3
          routes4 = Node.peek (gets (maybe Map.empty Client.rcRoutes . Map.lookup (publicKey relayKp) . Tcp.tsRelays . tcpState)) n4
          sent = [ open sessKey (Nonce.increment cN0) (BS.drop 2 bs) | RelaySend Nothing _ s bs <- outs4, s == sock ]
      routes4 `shouldBe` Map.empty
      sent `shouldBe` [Just (BS.pack [Client.packetDisconnectNotification, 16])]

    it "rejects a zero ping ID on the TCP relay server" $ do
      let n0 = mkNode 18 udpSetup
          clientKp = mkKeyPair 29
          cTemp = mkKeyPair 10001
          hsKey = testShared (secretKey clientKp) (nodeDhtPk n0)
          hello = Sodium.encode (publicKey clientKp) <> Sodium.encode (mkNonce 1)
            <> seal hsKey (mkNonce 1) (Sodium.encode (publicKey cTemp) <> Sodium.encode (mkNonce 2))
          (n1, _, _) = feed (ctxAt t0) (ClientAccepted 1) n0
          (n2, outs2, _) = feed (ctxAt t0) (ClientBytes 1 hello) n1
          rHello = firstOf [ bs | ClientSend 1 bs <- outs2 ]
          rNonce = fromJust . Sodium.decode $ BS.take 24 rHello
          rPlain = fromJust $ open hsKey rNonce (BS.drop 24 rHello)
          rTempPk = fromJust . Sodium.decode $ BS.take 32 rPlain
          sessKey = testShared (secretKey cTemp) rTempPk
          (badPing, _) = tcpFrame sessKey (mkNonce 2) (Client.pingPacket Client.packetPing 0)
          (_, outs3, _) = feed (ctxAt t0) (ClientBytes 1 badPing) n2
      [ () | ClientClose 1 <- outs3 ] `shouldNotBe` []

    it "does not retain ClientWritten for a closed or unknown client" $ do
      let n0 = mkNode 19 udpSetup
          (n1, _, _) = feed (ctxAt t0) (ClientWritten 999 1) n0
      Node.peek (gets clientQueued) n1 `shouldBe` Map.empty

  describe "DHT, LAN discovery, and NAT" $ do
    it "ignores a reflected PingRequest disguised as a NodesResponse" $ do
      let n0 = mkNode 30 udpSetup
          victim = publicKey (mkKeyPair 31)
          attackerAddr = pubAddr 31
          (n1, outs1, _) = cmd t0 (DHT.sendPingRequest (NodeInfo UDP attackerAddr victim)) n0
          ping = firstOf [ p | SendUdp dst p <- outs1, dst == attackerAddr ]
          -- Flip outer kind from PingRequest (0x00) to NodesResponse (0x04) and swap sender key.
          reflected = BS.singleton (PacketKind.kindToByte PacketKind.NodesResponse)
            <> Sodium.encode victim <> BS.drop 33 ping
          (n2, _, _) = feed (ctxAt t0) (Datagram attackerAddr reflected) n1
      Node.peek (gets (DhtState.containsNode victim . dhtState)) n2 `shouldBe` False

    it "does not let LAN discovery evict onion bootstrap nodes or flood requests" $ do
      let n0 = mkNode 32 lanSetup
          configured = NodeInfo UDP (pubAddr 1) (publicKey (mkKeyPair 33))
          (n1, _, _) = cmd t0 (Onion.addBootstrapNodes [configured]) n0
          flood = [ Datagram (lanAddr 2) (BS.cons (PacketKind.kindToByte PacketKind.LanDiscovery)
                      (Sodium.encode (publicKey (mkKeyPair (400 + i)))))
                  | i <- [1 .. 200] ]
          (n2, outs, _) = feedAll (ctxAt t0) flood n1
          boots = Node.peek (gets (Onion.bootstrapNodes . onionState)) n2
      boots `shouldContain` [configured]
      length [ () | SendUdp _ _ <- outs ] `shouldSatisfy` (<= DHT.maxToPing)

    it "rate-limits pings to a searched node under a request flood" $ do
      let n0 = mkNode 34 udpSetup
          searched = mkKeyPair 35
          (n1, _, _) = cmd t0 (DHT.modifyDht (DhtState.addSearchKey t0 (publicKey searched))) n0
          req = mkDhtDatagram PacketKind.NodesRequest searched (nodeDhtPk n1) (mkNonce 1)
                  (RpcPacket (NodesRequest (publicKey searched)) (RequestId 7))
          (_, outs, _) = feedAll (ctxAt t0) (replicate 100 (Datagram (pubAddr 35) req)) n1
          pings = [ () | SendUdp _ p <- outs, BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.PingRequest) ]
      length pings `shouldSatisfy` (<= DHT.maxToPing)

    it "bounds pending DHT replies under a burst of outgoing requests" $ do
      let n0 = mkNode 36 udpSetup
          target = NodeInfo UDP (pubAddr 36) (publicKey (mkKeyPair 37))
          (n1, _, _) = cmd t0 (replicateM_ 5000 (DHT.sendPingRequest target)) n0
          waiting = Node.peek (gets (PendingReplies.size . DhtState.dhtPendingReplies . dhtState)) n1
      waiting `shouldSatisfy` (<= 4096)

    it "filters NodesResponse to at most 4 public UDP non-self nodes from a public sender" $ do
      let n0 = mkNode 38 udpSetup
          sender = mkKeyPair 39
          senderAddr = pubAddr 39
          (n1, outs1, _) = cmd t0 (DHT.askCloseNodes (NodeInfo UDP senderAddr (publicKey sender))) n0
          reqPkt = firstOf [ p | SendUdp dst p <- outs1, dst == senderAddr ]
          dhtPkt = Binary.decode (LBS.fromStrict (BS.drop 1 reqPkt)) :: DhtPacket.DhtPacket
          RpcPacket (_ :: NodesRequest) rid = fromJust $ DhtPacket.decode sender dhtPkt
          tcpNode = NodeInfo TCP (pubAddr 40) (publicKey (mkKeyPair 40))
          lanNode = NodeInfo UDP (lanAddr 41) (publicKey (mkKeyPair 41))
          selfNode = NodeInfo UDP (pubAddr 42) (nodeDhtPk n1)
          goodNodes = [ NodeInfo UDP (pubAddr (50 + fromIntegral i)) (publicKey (mkKeyPair (50 + i))) | i <- [1 .. 6 :: Int] ]
          resp = mkDhtDatagram PacketKind.NodesResponse sender (nodeDhtPk n1) (mkNonce 2)
                   (RpcPacket (NodesResponse ([tcpNode, lanNode, selfNode] ++ goodNodes)) rid)
          (n2, _, _) = feed (ctxAt t0) (Datagram senderAddr resp) n1
          queued = Node.peek (gets (Map.elems . DhtState.dhtToBootstrap . dhtState)) n2
          queuedKeys = map NodeInfo.publicKey (concat queued)
      queuedKeys `shouldNotContain` [NodeInfo.publicKey tcpNode]
      queuedKeys `shouldNotContain` [NodeInfo.publicKey lanNode]
      queuedKeys `shouldNotContain` [nodeDhtPk n1]
      map length queued `shouldSatisfy` all (<= 1)

    it "ignores a DHT PingRequest claiming our own DHT public key" $ do
      let n0 = mkNode 40 udpSetup
          ourDht = Node.peek (gets (DhtState.dhtKeyPair . dhtState)) n0
          pkt = mkDhtDatagram PacketKind.PingRequest ourDht (publicKey ourDht) (mkNonce 3)
                  (RpcPacket PingRequest (RequestId 1))
          (_, outs, _) = feed (ctxAt t0) (Datagram (pubAddr 40) pkt) n0
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "ignores an unsolicited NAT ping response with ping ID 1" $ do
      let n0 = mkNode 41 udpSetup
          peer = mkKeyPair 42
          (n1, _, _) = cmd t0 (DHT.modifyDht (DhtState.addSearchKey t0 (publicKey peer))) n0
          plain = BS.pack [Nat.packetIdNatPing, 1, 1, 0, 0, 0, 0, 0, 0, 0]
          ct = Box.encrypt (testShared (secretKey peer) (nodeDhtPk n1)) (mkNonce 4) (PlainText plain)
          req = DhtRequestPacket (nodeDhtPk n1) (DhtPacket.DhtPacket (publicKey peer) (mkNonce 4) ct)
          pkt = BS.cons (PacketKind.kindToByte PacketKind.Crypto) (enc req)
          (n2, _, _) = feed (ctxAt t0) (Datagram (pubAddr 42) pkt) n1
          punching = Node.peek (gets (fmap (DhtState.natPunching . DhtState.searchNat) . Map.lookup (publicKey peer) . DhtState.dhtSearchList . dhtState)) n2
      punching `shouldBe` Just False

  describe "onion routing and announcements" $ do
    it "rejects a reflected DHTPublicKeyPacket without advancing no_replay" $ do
      let n0 = mkNode 50 udpSetup
          friendReal = mkKeyPair 51
          friendDht = mkKeyPair 52
          temp = mkKeyPair 53
          (n1, _, _) = cmd t0 (Messenger.addFriend (publicKey friendReal)) n0
          realShared = testShared (secretKey friendReal) (nodeRealPk n1)
          -- Same ciphertext our node would produce with our own DHT key and a high timestamp.
          reflectedInner = seal realShared (mkNonce 1)
            (BS.singleton Onion.packetIdDhtPk <> w64 9999 <> enc (nodeDhtPk n1))
          reflected = mkOnionDataResponse (nodeDataPk n1) temp (mkNonce 1) (publicKey friendReal) reflectedInner
          (n2, _, _) = feed (ctxAt t0) (Datagram (pubAddr 51) reflected) n1
          realInner = seal realShared (mkNonce 2)
            (BS.singleton Onion.packetIdDhtPk <> w64 10 <> enc (publicKey friendDht))
          realPkt = mkOnionDataResponse (nodeDataPk n1) temp (mkNonce 2) (publicKey friendReal) realInner
          (n3, _, _) = feed (ctxAt t0) (Datagram (pubAddr 51) realPkt) n2
          gotDht = Node.peek (gets (Connection.fcDhtPk <=< Map.lookup (publicKey friendReal) . Connection.friends . connManager)) n3
      gotDht `shouldBe` Just (publicKey friendDht)

    it "rejects OnionDataResponse from our own real key and caps DHTPublicKeyPacket nodes to 4" $ do
      let n0 = mkNode 54 udpSetup
          ourReal = Node.peek (gets (Connection.ourRealKeys . connManager)) n0
          nospam = Node.peek (gets (Messenger.nospamBytes . messenger)) n0
          temp = mkKeyPair 55
          selfInner = seal (testShared (secretKey ourReal) (publicKey ourReal)) (mkNonce 1)
            (BS.singleton Onion.packetIdFriendRequest <> nospam <> "hi")
          selfPkt = mkOnionDataResponse (nodeDataPk n0) temp (mkNonce 1) (publicKey ourReal) selfInner
          (_, _, evs) = feed (ctxAt t0) (Datagram (pubAddr 55) selfPkt) n0
      [ () | FriendRequest {} <- evs ] `shouldBe` []
      let friendReal = mkKeyPair 56
          friendDht = mkKeyPair 57
          (n1, _, _) = cmd t0 (Messenger.addFriend (publicKey friendReal)) n0
          many = [ NodeInfo UDP (pubAddr (100 + fromIntegral i)) (publicKey (mkKeyPair (600 + i))) | i <- [1 .. 10 :: Int] ]
          raw = BS.singleton Onion.packetIdDhtPk <> w64 5 <> enc (publicKey friendDht) <> BS.concat (map enc many)
          inner = seal (testShared (secretKey friendReal) (nodeRealPk n1)) (mkNonce 2) raw
          pkt = mkOnionDataResponse (nodeDataPk n1) temp (mkNonce 2) (publicKey friendReal) inner
          (_, outs, _) = feed (ctxAt t0) (Datagram (pubAddr 55) pkt) n1
      length [ () | SendUdp _ _ <- outs ] `shouldSatisfy` (<= 4)

    it "does not let unverified offered nodes evict live StoresUs nodes" $ do
      let n0 = mkNode 58 udpSetup
          ourPkBytes = Sodium.encode (nodeRealPk n0)
          -- Construct keys strictly closer to ourRealPk than any random key.
          nearKey i = fromJust . Sodium.decode $ BS.take 31 ourPkBytes <> BS.singleton (BS.last ourPkBytes `xor` i)
          liveKeys = [ publicKey (mkKeyPair (700 + i)) | i <- [1 .. 12] ]
          liveMap = Map.fromList
            [ (k, (Onion.newOnionNode (NodeInfo UDP (pubAddr (fromIntegral i)) k))
                    { Onion.onStatus = Onion.StoresUs, Onion.onAnswered = True, Onion.onLastSent = Just t0 })
            | (i, k) <- zip [1 :: Int ..] liveKeys ]
          holder = NodeInfo UDP (pubAddr 1) (firstOf liveKeys)
          offered = [ NodeInfo UDP (pubAddr (50 + i)) (nearKey i) | i <- [1 .. 8] ]
          (n1, _, _) = cmd t0 (do
            Onion.modifyOnion $ \o -> o { Onion.selfNodes = liveMap }
            Onion.handleAnnounceResult Onion.Self holder 1 (RPC.AnnounceResponsePayload 2 Onion.zeroKey offered)) n0
          kept = Node.peek (gets (Map.keysSet . Onion.selfNodes . onionState)) n1
      kept `shouldBe` Set.fromList liveKeys

    it "bounds ofAsked and ignores invalid isStored values on Self" $ do
      let n0 = mkNode 59 udpSetup
          friend = publicKey (mkKeyPair 60)
          hops = [ NodeInfo UDP (pubAddr (fromIntegral i)) (publicKey (mkKeyPair (800 + i))) | i <- [1 .. 3 :: Int] ]
          holder = NodeInfo UDP (pubAddr 10) (publicKey (mkKeyPair 61))
          pingId = publicKey (mkKeyPair 62)
          (n1, _, _) = cmd t0 (do
            path <- Path.createPath hops 1 (Time.addTime t0 (Time.seconds 600))
            Onion.modifyOnion $ \o -> o { Onion.onionPaths = Path.withPaths [] [path] }
            Onion.startFriendSearch friend
            forM_ [1 .. 200 :: Int] $ \i ->
              void $ Onion.askOther friend (NodeInfo UDP (pubAddr 20) (publicKey (mkKeyPair (900 + i))))
            Onion.handleAnnounceResult Onion.Self holder 1 (RPC.AnnounceResponsePayload 0 pingId [])
            Onion.handleAnnounceResult Onion.Self holder 1 (RPC.AnnounceResponsePayload 1 Onion.zeroKey [])
            Onion.handleAnnounceResult Onion.Self holder 1 (RPC.AnnounceResponsePayload 9 Onion.zeroKey [])) n0
          askedCount = Node.peek (gets (maybe 0 (Map.size . Onion.ofAsked) . Map.lookup friend . Onion.onionFriends . onionState)) n1
          keptPing = Node.peek (gets (Onion.onPingId <=< Map.lookup (NodeInfo.publicKey holder) . Onion.selfNodes . onionState)) n1
      askedCount `shouldSatisfy` (<= 128)
      keptPing `shouldBe` Just pingId

    it "never sends an onion announce request for an absent friend or group" $ do
      let n0 = mkNode 63 udpSetup
          absent = publicKey (mkKeyPair 64)
          target = Onion.newOnionNode (NodeInfo UDP (pubAddr 64) (publicKey (mkKeyPair 65)))
          hops = [ NodeInfo UDP (pubAddr (fromIntegral i)) (publicKey (mkKeyPair (810 + i))) | i <- [1 .. 3 :: Int] ]
          (_, outs, _) = cmd t0 (do
            path <- Path.createPath hops 1 (Time.addTime t0 (Time.seconds 600))
            Onion.modifyOnion $ \o -> o { Onion.onionPaths = Path.withPaths [path] [path] }
            void $ Onion.askNode (Onion.Friend absent) target
            void $ Onion.askNode (Onion.GroupSearch absent) target) n0
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "ignores non-response onion packets arriving via TcpOnionResponse" $ do
      let relayKp = mkKeyPair 66
          sender = mkKeyPair 67
          (n1, sock, sessKey, rN0, _) = connectSimRelay t0 relayKp (pubAddr 66) (mkNode 66 udpSetup)
          req0 = mkOnionReq0 sender (nodeDhtPk n1) (mkNonce 1) (pubAddr 99) (BS.replicate 80 1)
          (frame, _) = tcpFrame sessKey rN0 (BS.cons Client.packetOnionResponse req0)
          (_, outs, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock frame) n1
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "refuses to relay onion requests from a public sender to non-public or broadcast addresses" $ do
      let n0 = mkNode 68 udpSetup
          sender = mkKeyPair 69
          bad = [ SocketAddress (fromJust (HostAddress.readAddress h)) 33445
                | h <- ["127.0.0.1", "10.0.0.1", "255.255.255.255", "0.0.0.0", "169.254.169.254", "fd00::1"] ]
             ++ [ SocketAddress (fromJust (HostAddress.readAddress "198.51.100.99")) 0 ]
      forM_ bad $ \dest -> do
        let req0 = mkOnionReq0 sender (nodeDhtPk n0) (mkNonce 1) dest (BS.replicate 80 2)
            (_, outs, _) = feed (ctxAt t0) (Datagram (pubAddr 69) req0) n0
        [ dst | SendUdp dst _ <- outs ] `shouldBe` []

    -- Somebody could own all nodes close to us. They would know our address and our public key.
    it "builds onion paths from nodes all over the DHT, not from those close to us" $ do
      let n0 = mkNode 74 udpSetup
          closeKeys = [ fromJust . Sodium.decode $ BS.snoc (BS.init (Sodium.encode (nodeDhtPk n0))) n
                      | n <- [0 .. 40], n /= BS.last (Sodium.encode (nodeDhtPk n0)) ]
          keys = closeKeys ++ map (publicKey . mkKeyPair) [7400 .. 7599]
          nodes = [ NodeInfo UDP (SocketAddress (IPv4 (tupleToHostAddress (198, 18, 0, host))) 33445) pk | (host, pk) <- zip [1 ..] keys ]
          (n1, _, _) = cmd t0 (DHT.modifyDht $ \s -> foldl' (flip (DhtState.addNode t0)) s nodes) n0
          candidates = map NodeInfo.publicKey (Node.peek (snd <$> Onion.hops) n1)
      filter (`elem` closeKeys) candidates `shouldBe` []
      length candidates `shouldSatisfy` (>= 24)

    it "drops oversized onion data requests and TCP onion requests" $ do
      let n0 = mkNode 70 udpSetup
          announcer = publicKey (mkKeyPair 71)
          ret = BS.replicate (Tunnel.returnSize 3) 3
          entry = Onion.AnnounceEntry (publicKey (mkKeyPair 72)) (pubAddr 72) ret t0
          bigData = enc announcer <> BS.replicate 1600 5 <> ret
          bigTcp = Sodium.encode (mkNonce 1) <> enc (Tunnel.OnionIPPort (pubAddr 73)) <> BS.replicate 1500 6
          (_, outs, _) = cmd t0 (do
            Onion.modifyOnion $ \o -> o { Onion.announceEntries = Map.singleton announcer entry }
            Onion.handleDataRequest bigData
            Onion.handleTcpOnionRequest 1 bigTcp) n0
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "keeps an onion sendback entry when a response fails to decrypt" $ do
      let n0 = mkNode 73 udpSetup
          hop = mkKeyPair 74
          target = mkKeyPair 75
          targetNode = NodeInfo UDP (pubAddr 75) (publicKey target)
          hops = [ NodeInfo UDP (pubAddr 74) (publicKey hop)
                 , NodeInfo UDP (pubAddr 76) (publicKey (mkKeyPair 76))
                 , NodeInfo UDP (pubAddr 77) (publicKey (mkKeyPair 77)) ]
          (n1, _, _) = cmd t0 (do
            path <- Path.createPath hops 1 (Time.addTime t0 (Time.seconds 600))
            Onion.modifyOnion $ \o -> o { Onion.onionPaths = Path.withPaths [path] [path] }
            void $ Onion.askNode Onion.Self (Onion.newOnionNode targetNode)) n0
          sbId = Node.peek (gets ((\(x, _, _) -> x) . firstOf . Map.elems . PingArray.paEntries . Onion.sendbacks . onionState)) n1
          forged = RPC.AnnounceResponse sbId (mkNonce 1) (mustCipher (BS.replicate 60 0))
          forgedPkt = BS.cons (PacketKind.kindToByte PacketKind.AnnounceResponse) (enc forged)
          (n2, _, _) = feed (ctxAt t0) (Datagram (pubAddr 74) forgedPkt) n1
          shared = testShared (secretKey target) (nodeRealPk n0)
          realPayload = RPC.AnnounceResponsePayload 2 Onion.zeroKey []
          real = RPC.AnnounceResponse sbId (mkNonce 2) (Box.encrypt shared (mkNonce 2) (Box.encode realPayload))
          realPkt = BS.cons (PacketKind.kindToByte PacketKind.AnnounceResponse) (enc real)
          (n3, _, _) = feed (ctxAt t0) (Datagram (pubAddr 74) realPkt) n2
          stored = Node.peek (gets (fmap Onion.onStatus . Map.lookup (publicKey target) . Onion.selfNodes . onionState)) n3
      stored `shouldBe` Just Onion.StoresUs

    it "deduplicates stored group announcements and rejects empty or trailing-byte ones" $ do
      let n0 = mkNode 78 udpSetup
          chatId = BS.replicate 32 0xaa
          alice = publicKey (mkKeyPair 79)
          bob = publicKey (mkKeyPair 80)
          aliceAnn = packAnnounce (Announce alice (Just (pubAddr 79)) Nothing)
          bobAnn = packAnnounce (Announce bob (Just (pubAddr 80)) Nothing)
          emptyAnn = packAnnounce (Announce (publicKey (mkKeyPair 81)) Nothing Nothing)
          (n1, _, _) = cmd t0 (do
            void $ Onion.storeGroupAnnounce (chatId <> aliceAnn)
            replicateM_ 20 $ void $ Onion.storeGroupAnnounce (chatId <> bobAnn)
            void $ Onion.storeGroupAnnounce (chatId <> emptyAnn)) n0
          pks = Node.peek (gets (maybe [] (map fst . Onion.sgAnnounces) . Map.lookup chatId . Onion.storedGroups . onionState)) n1
      Set.fromList pks `shouldBe` Set.fromList [alice, bob]
      unpackAnnounce (aliceAnn <> "x") `shouldBe` Nothing

  describe "sessions, DHT key squatting, and UDP-off mode" $ do
    it "protects an online friend from DHT key squatting, relay eviction, and removal" $ do
      let (us0, alice0) = onlineLegacyPair 101 102
          aliceReal = nodeRealPk alice0
          aliceDht = nodeDhtPk alice0
          -- Pick a Mallory key strictly smaller than Alice's to exercise route ordering.
          mallory = firstOf [ publicKey (mkKeyPair i) | i <- [1 .. 500], publicKey (mkKeyPair i) < aliceReal ]
          aliceRelay = NodeInfo TCP (pubAddr 90) (publicKey (mkKeyPair 90))
          (us1, _, _) = cmd t0 (do
            Connection.addFriendRelay aliceReal aliceRelay
            Messenger.addFriend mallory
            void $ Connection.setFriendDhtPk mallory aliceDht
            forM_ [1 .. 10 :: Int] $ \i ->
              Connection.addFriendRelay mallory (NodeInfo TCP (pubAddr (110 + fromIntegral i)) (publicKey (mkKeyPair (110 + i))))
            Connection.removeFriend mallory) us0
          searched = Node.peek (gets (DhtState.containsSearchKey aliceDht . dhtState)) us1
          relays = Node.peek (gets (map NodeInfo.publicKey . Map.findWithDefault [] aliceDht . Tcp.tsPeers . tcpState)) us1
      searched `shouldBe` True
      relays `shouldContain` [NodeInfo.publicKey aliceRelay]

    it "lets Alice connect even when a smaller-key peer claimed her DHT key first" $ do
      let us0 = mkNode 103 legacySetup
          alice0 = mkNode 104 legacySetup
          aliceReal = nodeRealPk alice0
          aliceDht = nodeDhtPk alice0
          mallory = firstOf [ publicKey (mkKeyPair i) | i <- [1 .. 500], publicKey (mkKeyPair i) < aliceReal ]
          (us1, oUs, _) = cmd t0 (do
            Messenger.addFriend mallory
            void $ Connection.setFriendDhtPk mallory aliceDht
            Connection.setFriendIpPort mallory (NodeInfo UDP (pubAddr 2) aliceDht)
            Messenger.addFriend aliceReal
            void $ Connection.setFriendDhtPk aliceReal aliceDht
            Connection.setFriendIpPort aliceReal (NodeInfo UDP (pubAddr 2) aliceDht)) us0
          (alice1, oAlice, _) = cmd t0 (do
            Messenger.addFriend (nodeRealPk us0)
            void $ Connection.setFriendDhtPk (nodeRealPk us0) (nodeDhtPk us0)
            Connection.setFriendIpPort (nodeRealPk us0) (NodeInfo UDP (pubAddr 1) (nodeDhtPk us0))) alice0
          toUs = [ p | SendUdp dst p <- oAlice, dst == pubAddr 1 ]
          toAlice = [ p | SendUdp dst p <- oUs, dst == pubAddr 2 ]
          (us2, _, _, _) = exchangeUdp t0 (pubAddr 1) (pubAddr 2) toUs toAlice us1 alice1
      Node.peek (Messenger.isFriendOnline aliceReal) us2 `shouldBe` True

    it "refuses to add our own real key as a friend or set our own DHT key on a friend" $ do
      let n0 = mkNode 105 udpSetup
          friend = publicKey (mkKeyPair 106)
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (nodeRealPk n0)
            Connection.addFriend (nodeRealPk n0)
            Messenger.addFriend friend
            void $ Connection.setFriendDhtPk friend (nodeDhtPk n0)) n0
      Node.peek (gets (Map.member (nodeRealPk n0) . Connection.friends . connManager)) n1 `shouldBe` False
      Node.peek (gets (Map.member (nodeRealPk n0) . Messenger.messengerFriends . messenger)) n1 `shouldBe` False
      Node.peek (gets (Connection.fcDhtPk <=< Map.lookup friend . Connection.friends . connManager)) n1 `shouldBe` Nothing

    it "does not leak a mismatched TCP sender key into tsPeers on an incoming handshake" $ do
      let relayKp = mkKeyPair 107
          bobReal = mkKeyPair 108
          bobDht = mkKeyPair 109
          spoofDht = publicKey (mkKeyPair 110)
          (n0, sock, sessKey, rN0, _) = connectSimRelay t0 relayKp (pubAddr 80) (mkNode 107 legacySetup)
          (n1, _, _) = cmd t0 (Messenger.addFriend (publicKey bobReal)) n0
          cKey = Node.peek (gets (Connection.cookieKey . connManager)) n1
          cookie = evalRand (SS.createCookie cKey (SS.cookieTime t0) (publicKey bobReal) (publicKey bobDht)) (mkStdGen 1)
          bobCookie = evalRand (SS.createCookie (testShared (secretKey bobDht) (publicKey bobDht)) 1 (nodeRealPk n1) (nodeDhtPk n1)) (mkStdGen 2)
          hi = SS.HandshakeInner (mkNonce 7) (publicKey (mkKeyPair 111)) (SS.cookieHash cookie) bobCookie
          hs = SS.Handshake cookie (mkNonce 8) (Box.encrypt (testShared (secretKey bobReal) (nodeRealPk n1)) (mkNonce 8) (Box.encode hi))
          hsPkt = BS.cons (PacketKind.kindToByte PacketKind.CryptoHandshake) (enc hs)
          (oob, _) = tcpFrame sessKey rN0 (BS.cons Client.packetOobRecv (Sodium.encode spoofDht <> hsPkt))
          (n2, _, _) = feed (ctxAt t0) (RelayBytes Nothing (publicKey relayKp) sock oob) n1
          (_, n3, _, _) = drainDue 10 t0 n2
      Node.peek (gets (Map.member spoofDht . Tcp.tsPeers . tcpState)) n3 `shouldBe` False

    it "ignores a reflected CookieRequest" $ do
      let n0 = mkNode 112 legacySetup
          bobReal = mkKeyPair 113
          bobDht = mkKeyPair 114
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey bobReal)
            void $ Connection.setFriendDhtPk (publicKey bobReal) (publicKey bobDht)
            Connection.setFriendIpPort (publicKey bobReal) (NodeInfo UDP (pubAddr 2) (publicKey bobDht))) n0
          (_, n2, outs2, _) = drainDue 10 t0 n1
          req = firstOf [ p | SendUdp dst p <- outs2, dst == pubAddr 2
                         , BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CookieRequest) ]
          reflected = BS.take 1 req <> Sodium.encode (publicKey bobDht) <> BS.drop 33 req
          (_, outs3, _) = feed (ctxAt t0) (Datagram (pubAddr 2) reflected) n2
      [ () | SendUdp _ p <- outs3, BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CookieResponse) ]
        `shouldBe` []

    it "rejects a CookieResponse carrying a cookie we minted ourselves" $ do
      let n0 = mkNode 115 legacySetup
          bobReal = mkKeyPair 116
          bobDht = mkKeyPair 117
          (n1, _, _) = cmd t0 (do
            Messenger.addFriend (publicKey bobReal)
            void $ Connection.setFriendDhtPk (publicKey bobReal) (publicKey bobDht)
            Connection.setFriendIpPort (publicKey bobReal) (NodeInfo UDP (pubAddr 2) (publicKey bobDht))) n0
          (_, n2, outs2, _) = drainDue 10 t0 n1
          req = firstOf [ p | SendUdp dst p <- outs2, dst == pubAddr 2
                         , BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CookieRequest) ]
          dhtShared = testShared (secretKey bobDht) (nodeDhtPk n0)
          cr = Binary.decode (LBS.fromStrict (BS.drop 1 req)) :: SS.CookieRequest
          cri = fromJust (Box.decrypt dhtShared (SS.crNonce cr) (SS.crEncryptedMessage cr) >>= Box.decode) :: SS.CookieRequestInner
          -- Obtain a cookie minted by Alice for Bob using Bob's DHT key only.
          askInner = SS.CookieRequestInner (publicKey bobReal) (BS.replicate 32 0) 42
          ask = SS.CookieRequest (publicKey bobDht) (mkNonce 5) (Box.encrypt dhtShared (mkNonce 5) (Box.encode askInner))
          (n3, outs3, _) = feed (ctxAt t0) (Datagram (pubAddr 2) (BS.cons (PacketKind.kindToByte PacketKind.CookieRequest) (enc ask))) n2
          respPkt = firstOf [ p | SendUdp _ p <- outs3, BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CookieResponse) ]
          rs = Binary.decode (LBS.fromStrict (BS.drop 1 respPkt)) :: SS.CookieResponse
          rsi = fromJust (Box.decrypt dhtShared (SS.rsNonce rs) (SS.rsEncryptedMessage rs) >>= Box.decode) :: SS.CookieResponseInner
          forgedInner = SS.CookieResponseInner (SS.rsiCookie rsi) (SS.criEchoId cri)
          forged = SS.CookieResponse (mkNonce 6) (Box.encrypt dhtShared (mkNonce 6) (Box.encode forgedInner))
          (_, outs4, _) = feed (ctxAt t0) (Datagram (pubAddr 2) (BS.cons (PacketKind.kindToByte PacketKind.CookieResponse) (enc forged))) n3
      [ () | SendUdp _ p <- outs4, BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CryptoHandshake) ]
        `shouldBe` []

    it "answers a CookieRequest during a flood of useless ones" $ do
      let n0 = mkNode 118 legacySetup
          peer = mkKeyPair 119
          dhtShared = testShared (secretKey peer) (nodeDhtPk n0)
          cri = SS.CookieRequestInner (publicKey peer) (BS.replicate 32 0) 1
          cr = SS.CookieRequest (publicKey peer) (mkNonce 1) (Box.encrypt dhtShared (mkNonce 1) (Box.encode cri))
          request = Datagram (pubAddr 3) . BS.cons (PacketKind.kindToByte PacketKind.CookieRequest)
          useless = [ request (BS.replicate size 7) | size <- [2, SS.cookieRequestLength], _ <- [1 .. 50 :: Int] ]
          (_, outs, _) = feedAll (ctxAt t0) (useless ++ [request (enc cr)]) n0
          replies = [ to | SendUdp to p <- outs, BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CookieResponse) ]
      length replies `shouldBe` 1

    it "does not compute X25519 for a handshake whose cookie names a non-friend" $ do
      let n0 = mkNode 120 legacySetup
          stranger = mkKeyPair 121
          cKey = Node.peek (gets (Connection.cookieKey . connManager)) n0
          cookie = evalRand (SS.createCookie cKey (SS.cookieTime t0) (publicKey stranger) (publicKey stranger)) (mkStdGen 3)
          hs = SS.Handshake cookie (mkNonce 1) (mustCipher (BS.replicate (SS.handshakeLength - SS.cookieLength - 24) 0))
          pkt = BS.cons (PacketKind.kindToByte PacketKind.CryptoHandshake) (enc hs)
          (n1, _, _) = feed (ctxAt t0) (Datagram (pubAddr 4) pkt) n0
      Node.peek (gets (Keyed.keyRingSize . keyRing)) n1 `shouldBe` 0

    it "binds no UDP port and ignores incoming datagrams when UDP is disabled" $ do
      port <- freePort Socket.Datagram
      let opts = Tox.defaultOptions { Tox.optUdpEnabled = False, Tox.optLocalDiscovery = False, Tox.optUdpPorts = (port, port) }
      bracket (Tox.new opts >>= either (fail . show) pure) Tox.kill $ \tox -> do
        Tox.selfUdpPort tox `shouldBe` 0
        bracket (Socket.socket Socket.AF_INET Socket.Datagram Socket.defaultProtocol) Socket.close $ \probe ->
          Socket.bind probe (Socket.SockAddrInet (fromIntegral port) 0)
      let n0 = mkNode 122 tcpOnlySetup
          peer = mkKeyPair 123
          ping = mkDhtDatagram PacketKind.PingRequest peer (nodeDhtPk n0) (mkNonce 1) (RpcPacket PingRequest (RequestId 1))
          (n1, _, _) = feed (ctxAt t0) (Datagram (pubAddr 5) ping) n0
      Node.peek (gets (Keyed.keyRingSize . keyRing)) n1 `shouldBe` 0

    it "doesn't use UDP with a proxy" $ do
      port <- freePort Socket.Datagram
      let opts = Tox.defaultOptions { Tox.optLocalDiscovery = False, Tox.optUdpPorts = (port, port)
                                    , Tox.optProxy = Just (Proxy.Proxy Proxy.Socks5Proxy "127.0.0.1" 1) }
      bracket (Tox.new opts >>= either (fail . show) pure) Tox.kill $ \tox -> Tox.selfUdpPort tox `shouldBe` 0

    it "does not refresh session liveness on replayed CryptoData" $ do
      let (a0, b0) = onlineLegacyPair 124 125
          (b1, outsB, _) = cmd t0 (void $ Messenger.sendMessage (nodeRealPk a0) Tox.MessageNormal "hi") b0
          dataPkt = firstOf [ p | SendUdp dst p <- outsB, dst == pubAddr 1
                             , BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.CryptoData) ]
          (a1, _, _) = feed (ctxAt t0) (Datagram (pubAddr 2) dataPkt) a0
          tLater = Time.addTime t0 (Time.seconds 20)
          (a2, _, _) = feed (ctxAt tLater) (Datagram (pubAddr 2) dataPkt) a1
          lastRecv n = Node.peek (gets (SS.ssLastRecv <=< Connection.fcSession <=< Map.lookup (nodeRealPk b1) . Connection.friends . connManager)) n
      lastRecv a2 `shouldBe` lastRecv a1

    it "handles cookie timestamps near Word64 maxBound without overflow" $ do
      let kp = mkKeyPair 126
          cKey = testShared (secretKey kp) (publicKey kp)
          -- Seconds are Int64; -5 converts to maxBound - 4 as Word64.
          nearMax = Time.fromSeconds (-5)
          cookie = evalRand (SS.createCookie cKey (SS.cookieTime nearMax) (publicKey kp) (publicKey kp)) (mkStdGen 4)
      isJust (SS.openCookie cKey nearMax cookie) `shouldBe` True

    it "rejects lossless friend packets larger than maxCryptoDataSize" $ do
      let (a0, b0) = onlineLegacyPair 127 128
          oversized = BS.cons 160 (BS.replicate Reliability.maxCryptoDataSize 0)
          (_, outs, _) = cmd t0 (void $ Connection.sendFriendData (nodeRealPk b0) oversized) a0
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "keeps only as many packets of all friends that come too early as there is room" $ do
      let (a0, b0) = onlineLegacyPair 129 130
          friendOf n = Node.peek (gets (Connection.friends . connManager)) n
          next = maybe 0 (Reliability.paStart . Reliability.rsRecv . SS.ssReliability) (Connection.fcSession =<< Map.lookup (nodeRealPk b0) (friendOf a0))
          -- The first of these packets is missing.
          early count = [ p | SendUdp _ p <- outs ]
            where (_, outs, _) = cmd t0 (void . Connection.withSession (nodeRealPk a0) $ mapM_ (\n -> SS.sendDataPacket (next + n) "\x40hello") [1 .. count]) b0
          -- Another friend with a full buffer, who can't get anything else.
          full n pk f = (fromJust f)
            { Connection.fcRealPk = pk, Connection.fcDhtPk = Nothing, Connection.fcIpPort = Nothing
            , Connection.fcSession = (\ss -> ss
                { SS.ssPeerNodeInfo = NodeInfo UDP (pubAddr n) pk
                , SS.ssReliability = foldl' (\rel i -> fromJust $ Reliability.addReceived Reliability.bufferSize i "x" rel) Reliability.initState [1 .. 32767] }) <$> (Connection.fcSession =<< f) }
          with others = a
            where (a, _, _) = cmd t0 (forM_ (take others [3 ..]) $ \n ->
                    let pk = publicKey (mkKeyPair (1000 + fromIntegral n))
                    in Connection.modifyConn (\s -> Connection.setFriend t0 pk (Just . full n pk $ Map.lookup (nodeRealPk b0) (Connection.friends s)) s)) a0
          waits n = maybe 0 SS.packetsWaiting . Connection.fcSession <$> friendOf n
          after others count = Map.findWithDefault 0 (nodeRealPk b0) (waits a)
            where (a, _, _) = feedAll (ctxAt t0) (map (Datagram (pubAddr 2)) (early count)) (with others)
      [ after others 200 | others <- [0, 1, 2, 5] ] `shouldBe` [200, 200, 63, 63]

  describe "group chats" $ do
    it "caps group peers, caps peerLimit to 1024, and expires unconfirmed peers that keep sending" $ do
      let n0 = mkNode 130 udpSetup
          (n1, _, _) = cmd t0 (do
            g <- fromJust <$> Group.createGroup False "room" "founder"
            replicateM_ 300 $ newKeyPair >>= \kp -> Group.addPeer g (publicKey kp) (Just (pubAddr 1)) Nothing) n0
      Node.peek (gets (filter Sizes.overLimit . Sizes.stateSizes)) n1 `shouldBe` []
      let (n2, _, _) = cmd t0 (void $ Group.createGroup False "room" "founder") (mkNode 131 udpSetup)
          setZero = Node.peek (Group.setPeerLimit 0 0) n2
          setHuge = Node.peek (Group.setPeerLimit 0 65535) n2
          signedHuge = Node.peek (do
            gr <- fromJust <$> Group.getGroup 0
            let ck = fromJust (Group.grChatKeys gr)
                (st, _) = fromJust (Group.grSharedState gr)
                st' = st { GP.ssVersion = GP.ssVersion st + 1, GP.ssMaxPeers = 65535 }
            void $ Group.handleSharedState 0 (Group.selfEncPk gr) (GP.signSharedState ck st')
            Group.peerLimit . fromJust <$> Group.getGroup 0) n2
      (setZero, setHuge, signedHuge) `shouldBe` (False, False, 1024)
      -- A peer that sends a packet every 5 s must still introduce itself within a
      -- minute.
      let peerExt = mkExtKeys 12
          (u0, _, shared, _, _) = groupWithPeer False False peerExt (mkKeyPair 132) (pubAddr 12)
          tick n s =
            let t = Time.addTime t0 (Time.seconds s)
                pkt = GP.wrapPacket False (GP.extEncPk peerExt) shared (mkNonce (fromIntegral s)) GP.gpPing Nothing BS.empty
                (n', _, _) = feed (ctxAt t) (Datagram (pubAddr 12) pkt) n
                (_, n'', _, _) = drainDue 10 t n'
            in n''
          peers end = Node.peek (gets (Map.size . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) (foldl' tick u0 [5, 10 .. end])
      map peers [30, 60] `shouldBe` [1, 0]

    it "lets somebody into a public group while strangers send many handshakes" $ do
      let (founder, _, _) = cmd t0 (void $ Group.createGroup False "room" "founder") (mkNode 135 udpSetup)
          selfPk = Node.peek (gets (Group.selfEncPk . (Map.! 0) . Group.groups . groupChats)) founder
          keys :: Int -> GP.ExtKeys
          keys i = fromJust $ Sign.signKeyPairFromSeed (BS.pack [fromIntegral (i `div` 256), fromIntegral i] <> BS.replicate 30 9) >>= GP.extKeysFromSign
          knock :: Int -> Input
          knock i = Datagram (pubAddr (fromIntegral (i `mod` 200))) . mkGroupHandshake (keys i) selfPk (mkNonce 1) $
            GP.Handshake GP.handshakeRequest (publicKey (mkKeyPair 5000)) (GP.extSigPk $ keys i) GP.requestInvite GP.joinPublic Nothing
          -- Each second, 40 strangers send one. We soon have no room for more.
          second n s =
            let t = Time.addTime t0 (Time.seconds (fromIntegral s))
                (n', _, _) = feedAll (ctxAt t) (map knock [40 * s + 1 .. 40 * s + 40]) n
                (_, n'', _, _) = drainDue 1000 t n'
            in n''
          busy = scanl second founder [0 .. 10]
          later = Time.addTime t0 (Time.seconds 11)
          (waiting, _, _) = feed (ctxAt later) (knock 1000) (last busy)
          (_, _, outs, _) = drainDue 1000 later waiting
          answered = or [ BS.isInfixOf (Sodium.encode (GP.extEncPk $ keys 1000)) p | SendUdp _ p <- outs ]
          peers = map (Node.peek (gets (Map.size . Group.grPeers . (Map.! 0) . Group.groups . groupChats))) busy
      (peers, answered) `shouldBe` ([0, 30 .. 300] ++ [300], True)

    it "sleeps when a stranger sends the end of its handshake too early" $ do
      let stranger = mkExtKeys 26
          session = mkKeyPair 149
          addr = pubAddr 26
          (n0, _, _) = cmd t0 (void $ Group.createGroup False "room" "founder") (mkNode 150 udpSetup)
          selfPk = Node.peek (gets (Group.selfEncPk . (Map.! 0) . Group.groups . groupChats)) n0
          request = mkGroupHandshake stranger selfPk (mkNonce 1) $
            GP.Handshake GP.handshakeRequest (publicKey session) (GP.extSigPk stranger) GP.requestInvite GP.joinPublic Nothing
          (n1, _, _) = feed (ctxAt t0) (Datagram addr request) n0
          (_, n2, outs, _) = drainDue 10 t0 n1
          response = fromJust . GP.openHandshake (GP.extEncSk stranger) . BS.drop 1 $ firstOf [ p | SendUdp to p <- outs, to == addr ]
          shared = testShared (secretKey session) (GP.hsSessionPk response)
          packet (ty, n) = Datagram addr (GP.wrapPacket True (GP.extEncPk stranger) shared (mkNonce (fromIntegral n)) ty (Just n) BS.empty)
          -- It has to sleep in each of the next 10 seconds, and still take the stranger.
          results packets =
            let (n3, _, _) = feedAll (ctxAt t0) (map packet packets) n2
                second (_, n) s = let (slept, n', _, _) = drainDue 200 (Time.addTime t0 (Time.seconds s)) n in (slept, n')
            in ( map fst (drop 1 $ scanl second (True, n3) [1 .. 10])
               , Node.peek (gets (map Group.peerHandshaked . Map.elems . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) n3 )
          (invite, end) = (GP.gpInviteRequest, GP.gpHsResponseAck)
      map results [[(end, 4), (invite, 2), (invite, 3), (invite, 4), (end, 5)], [(end, 3), (invite, 2)]] `shouldBe` replicate 2 (replicate 10 True, [True])

    it "sleeps when a group peer has no usable address or relay" $ do
      let n0 = mkNode 133 tcpOnlySetup
          peerExt = mkExtKeys 13
          (n1, _, _) = cmd t0 (do
            g <- fromJust <$> Group.createGroup False "room" "founder"
            void $ Group.addPeer g (GP.extEncPk peerExt) (Just (pubAddr 13)) Nothing) n0
          (slept, _, _, _) = drainDue 20 t0 n1
      slept `shouldBe` True

    -- We would keep all messages for it, and repeat them again and again.
    it "leaves a member that doesn't confirm our messages for a minute" $ do
      let peerExt = mkExtKeys 25
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 148) (pubAddr 25)
          -- It's still there, but only sends packets that we don't have to answer.
          alive n s =
            let t = Time.addTime t0 (Time.seconds s)
                packet = GP.wrapPacket False (GP.extEncPk peerExt) shared (mkNonce (fromIntegral (100 + s))) GP.gpCustomPacket Nothing "x"
                (n1, _, _) = feed (ctxAt t) (Datagram (pubAddr 25) packet) n
                (_, n2, _, _) = drainDue 100 t n1
            in n2
          members s = Node.peek (gets (Map.size . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) (foldl' alive n0 [1 .. s])
      map members [50, 70] `shouldBe` [1, 0]

    it "keeps only a few messages that come too early, unless we know the peer" $ do
      let peerExt = mkExtKeys 24
          keeps known =
            let (n0, _, shared, _, _) = groupWithPeer False known peerExt (mkKeyPair 147) (pubAddr 24)
                message n = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce (fromIntegral n)) GP.gpCustomPacket (Just n) (BS.replicate 1000 1)
                early = [ Datagram (pubAddr 24) (message n) | n <- [10 .. 200] ]
                (n1, _, _) = feedAll (ctxAt t0) early n0
            in Node.peek (gets (maximum . map (Map.size . Group.peerRecvArray) . Map.elems . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) n1
      (keeps False <= 16, keeps True) `shouldBe` (True, 191)

    it "keeps only a few messages that come too early if many members send them" $ do
      let peerExt = mkExtKeys 24
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 147) (pubAddr 24)
          members = GP.extEncPk peerExt : [ publicKey (mkKeyPair k) | k <- [201 .. 205] ]
          -- They can share the session, so we only need one handshake.
          (n1, _, _) = cmd t0 (Group.modifyGroup 0 $ \gr ->
            gr { Group.grPeers = Map.fromList [ (pk, p { Group.peerEncPk = pk }) | p <- Map.elems (Group.grPeers gr), pk <- members ] }) n0
          message pk n = Datagram (pubAddr 24) (GP.wrapPacket True pk shared (mkNonce (fromIntegral n)) GP.gpCustomPacket (Just n) "a")
          (n2, _, _) = feedAll (ctxAt t0) [ message pk n | pk <- members, n <- [5 .. 2051] ] n1
          kept = Node.peek (gets (sum . map (Map.size . Group.peerRecvArray) . Map.elems . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) n2
          -- Messages of the last one still arrive.
          (_, _, evs) = feedAll (ctxAt t0) (map (message (last members)) [4 .. 1000]) n2
      (kept <= 8192 + 16 * length members, length [ () | GroupCustomPacket {} <- evs ]) `shouldBe` (True, 997)

    it "rejects excessive group packet padding and 1-byte fragment floods" $ do
      let peerExt = mkExtKeys 14
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 134) (pubAddr 14)
          paddedPlain = BS.replicate 9 0 <> BS.singleton GP.gpCustomPacket <> "hi"
          padded = Sodium.encode (GP.extEncPk peerExt) <> Sodium.encode (mkNonce 9) <> seal shared (mkNonce 9) paddedPlain
      GP.unwrapPacket False shared padded `shouldBe` Nothing
      let frags = [ Datagram (pubAddr 14) (GP.wrapPacket True (GP.extEncPk peerExt) shared
                      (Nonce.integerToNonce (1000 + fromIntegral i)) GP.gpFragment (Just (3 + i))
                      (if i == 1 then BS.singleton GP.gpCustomPacket else "a"))
                  | i <- [1 .. 600 :: Word64] ]
          endFrag = Datagram (pubAddr 14) (GP.wrapPacket True (GP.extEncPk peerExt) shared
                      (Nonce.integerToNonce 2000) GP.gpFragment (Just 604) BS.empty)
          (_, _, evs) = feedAll (ctxAt t0) (frags ++ [endFrag]) n0
      [ () | GroupCustomPacket {} <- evs ] `shouldBe` []

    it "keeps no copies of a member's messages that also came too early" $ do
      let peerExt = mkExtKeys 14
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 134) (pubAddr 14)
          ask f = Node.peek (gets (f . (Map.! GP.extEncPk peerExt) . Group.grPeers . (Map.! 0) . Group.groups . groupChats))
          packet :: Int -> Word8 -> Word64 -> ByteString -> Input
          packet n ty msgId = Datagram (pubAddr 14) . GP.wrapPacket True (GP.extEncPk peerExt) shared (Nonce.integerToNonce (1000 + fromIntegral n)) ty (Just msgId)
          first = ask Group.peerRecvId n0 + 1
          -- The second of two messages arrives before the first one and again after it.
          swapped = concat [ [packet (3 * k) GP.gpCustomPacket (n + 1) "b", packet (3 * k + 1) GP.gpCustomPacket n "a", packet (3 * k + 2) GP.gpCustomPacket (n + 1) "b"]
                           | k <- [1 .. 100], let n = first - 1 + 2 * fromIntegral k ]
          (n1, _, _) = feedAll (ctxAt t0) (packet 0 GP.gpFragment first "never ends" : swapped) n0
      (ask (Map.size . Group.peerRecvArray) n1, ask Group.peerRecvId n1) `shouldBe` (0, first + 200)

    it "prevents cross-group senderPk squatting" $ do
      let peerExt = mkExtKeys 15
          peerSess = mkKeyPair 135
          n0 = mkNode 136 udpSetup
          (n1, _, _) = cmd t0 (do
            g0 <- fromJust <$> Group.createGroup False "g0" "me"
            void $ Group.createGroup False "g1" "me"
            void $ Group.addPeer g0 (GP.extEncPk peerExt) (Just (pubAddr 1)) Nothing) n0
          self1 = Node.peek (gets (Group.selfEncPk . (Map.! 1) . Group.groups . groupChats)) n1
          req = GP.Handshake GP.handshakeRequest (publicKey peerSess) (GP.extSigPk peerExt) GP.requestInvite GP.joinPublic Nothing
          (n2, _, _) = feed (ctxAt t0) (Datagram (pubAddr 2) (mkGroupHandshake peerExt self1 (mkNonce 1) req)) n1
          (_, n3, outs3, _) = drainDue 10 t0 n2
          respPkt = firstOf [ p | SendUdp dst p <- outs3, dst == pubAddr 2 ]
          resp = fromJust $ GP.openHandshake (GP.extEncSk peerExt) (BS.drop 1 respPkt)
          shared = testShared (secretKey peerSess) (GP.hsSessionPk resp)
          ack = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 2) GP.gpHsResponseAck (Just 2) BS.empty
          info = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 3) GP.gpPeerInfoResponse (Just 3) (GP.packPeerInfo "bob" 0)
          (_, _, evs) = feedAll (ctxAt t0) [Datagram (pubAddr 2) ack, Datagram (pubAddr 2) info] n3
      [ g | GroupPeerJoin g _ _ <- evs ] `shouldBe` [1]

    it "ignores replayed group handshakes while still allowing a real peer restart" $ do
      let peerExt = mkExtKeys 16
          peerSess = mkKeyPair 137
          oldSess = mkKeyPair 138
          newSess = mkKeyPair 139
          addr = pubAddr 16
          (n0, selfPk, shared, reqPkt, _) = groupWithPeer False True peerExt peerSess addr
          oldReq = mkGroupHandshake peerExt selfPk (mkNonce 20)
            (GP.Handshake GP.handshakeRequest (publicKey oldSess) (GP.extSigPk peerExt) GP.requestInvite GP.joinPublic Nothing)
          fakeResp = mkGroupHandshake peerExt selfPk (mkNonce 21)
            (GP.Handshake GP.handshakeResponse (publicKey oldSess) (GP.extSigPk peerExt) GP.requestInvite 0 Nothing)
          (n1, _, _) = feedAll (ctxAt t0) [Datagram addr reqPkt, Datagram addr oldReq, Datagram addr fakeResp] n0
          msg = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 22)
                  GP.gpBroadcast (Just 4) (BS.singleton GP.bcPlainMessage <> w32 1 <> "alive")
          (n2, _, evs) = feed (ctxAt t0) (Datagram addr msg) n1
      [ txt | GroupMessage 0 _ _ txt 1 <- evs ] `shouldBe` ["alive"]
      -- A real restart after the handshake cooldown completes with a fresh key.
      let t2 = Time.addTime t0 (Time.seconds 5)
          newReq = mkGroupHandshake peerExt selfPk (mkNonce 23)
            (GP.Handshake GP.handshakeRequest (publicKey newSess) (GP.extSigPk peerExt) GP.requestInvite GP.joinPublic Nothing)
          (n3, outs3, _) = feed (ctxAt t2) (Datagram addr newReq) n2
          (_, n4, outs4, _) = drainDue 10 t2 n3
          respPkt = firstOf [ p | SendUdp dst p <- outs3 ++ outs4, dst == addr
                             , BS.take 1 p == BS.singleton (PacketKind.kindToByte PacketKind.GroupHandshake) ]
          resp = fromJust $ GP.openHandshake (GP.extEncSk peerExt) (BS.drop 1 respPkt)
          newShared = testShared (secretKey newSess) (GP.hsSessionPk resp)
          ack n = GP.wrapPacket True (GP.extEncPk peerExt) newShared (mkNonce 24) GP.gpHsResponseAck (Just n) BS.empty
          msg2 n = GP.wrapPacket True (GP.extEncPk peerExt) newShared (mkNonce 25)
                   GP.gpBroadcast (Just n) (BS.singleton GP.bcPlainMessage <> w32 2 <> "back")
      -- This is the third message if the peer also answered an old request.
      forM_ [2, 3] $ \n -> do
        let (_, _, evs2) = feedAll (ctxAt t2) [Datagram addr (ack n), Datagram addr (msg2 (n + 1))] n4
        [ txt | GroupMessage 0 _ _ txt 2 <- evs2 ] `shouldBe` ["back"]

    it "keeps confirmed peers when a joinPublic handshake is replayed to a private group and rejects strangers" $ do
      let peerExt = mkExtKeys 17
          stranger = mkExtKeys 18
          (n0, selfPk, _, reqPkt, _) = groupWithPeer False True peerExt (mkKeyPair 140) (pubAddr 17)
          (n1, _, _) = cmd t0 (void $ Group.setPrivacy 0 True) n0
          (n2, _, _) = feed (ctxAt t0) (Datagram (pubAddr 17) reqPkt) n1
          strangerPriv = mkGroupHandshake stranger selfPk (mkNonce 30)
            (GP.Handshake GP.handshakeRequest (publicKey (mkKeyPair 141)) (GP.extSigPk stranger) GP.requestInvite GP.joinPrivate Nothing)
          strangerBad = mkGroupHandshake stranger selfPk (mkNonce 31)
            (GP.Handshake GP.handshakeRequest (publicKey (mkKeyPair 142)) (GP.extSigPk stranger) GP.requestInvite 2 Nothing)
          (n3, _, _) = feedAll (ctxAt t0) [Datagram (pubAddr 18) strangerPriv, Datagram (pubAddr 18) strangerBad] n2
          peers = Node.peek (gets (Map.keysSet . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) n3
      peers `shouldBe` Set.singleton (GP.extEncPk peerExt)

    it "blocks custom packets and gpTcpRelays from unconfirmed group peers" $ do
      let peerExt = mkExtKeys 19
          (n0, _, shared, _, _) = groupWithPeer False False peerExt (mkKeyPair 143) (pubAddr 19)
          relay = NodeInfo TCP (pubAddr 99) (publicKey (mkKeyPair 144))
          cLossy = GP.wrapPacket False (GP.extEncPk peerExt) shared (mkNonce 40) GP.gpCustomPacket Nothing "x"
          cLossless = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 41) GP.gpCustomPrivatePacket (Just 3) "y"
          relaysPkt = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 42) GP.gpTcpRelays (Just 4) (enc relay)
          (_, outs, evs) = feedAll (ctxAt t0) (map (Datagram (pubAddr 19)) [cLossy, cLossless, relaysPkt]) n0
      [ () | GroupCustomPacket {} <- evs ] `shouldBe` []
      [ () | GroupCustomPrivatePacket {} <- evs ] `shouldBe` []
      [ () | RelayConnect {} <- outs ] `shouldBe` []

    it "ignores unknown ack types and rate-limits group ackReq resends" $ do
      let peerExt = mkExtKeys 20
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 145) (pubAddr 20)
          (n1, _, _) = cmd t0 (void $ Group.sendMessage 0 Tox.MessageNormal (BS.replicate 400 0x61)) n0
          msgId = Node.peek (gets (fst . Map.findMax . Group.peerSendArray . (Map.! GP.extEncPk peerExt) . Group.grPeers . (Map.! 0) . Group.groups . groupChats)) n1
          t1 = Time.addTime t0 (Time.seconds 2)
          badAck = GP.wrapPacket False (GP.extEncPk peerExt) shared (mkNonce 50) GP.gpMessageAck Nothing (BS.singleton 99 <> w64 msgId)
          (_, outsBad, _) = feed (ctxAt t1) (Datagram (pubAddr 20) badAck) n1
          reqs = [ Datagram (pubAddr 20) (GP.wrapPacket False (GP.extEncPk peerExt) shared
                     (Nonce.integerToNonce (500 + i)) GP.gpMessageAck Nothing (BS.singleton GP.ackReq <> w64 msgId))
                 | i <- [1 .. 50] ]
          (_, outsReq, _) = feedAll (ctxAt t1) reqs n1
      length [ () | SendUdp _ _ <- outsBad ] `shouldBe` 0
      length [ () | SendUdp _ _ <- outsReq ] `shouldSatisfy` (<= 1)

    it "rejects unlocked topics from observers, offline observers, and maxBound versions, and equal-version lower-checksum locked topics" $ do
      let peerExt = mkExtKeys 21
          offlineObs = mkExtKeys 22
          (n0, _, shared, _, _) = groupWithPeer False True peerExt (mkKeyPair 146) (pubAddr 21)
          (n1, _, _) = cmd t0 (do
            void $ Group.setTopicLock 0 False
            Group.modifyGroup 0 $ \gr ->
              let sn = GP.makeSanction (GP.extSign (Group.grSelf gr)) GP.sanctionTimeSet (GP.extEncPk offlineObs)
                  creds = GP.makeCreds (GP.extSign (Group.grSelf gr)) [sn] 1
              in gr { Group.grSanctions = ([sn], Just creds), Group.grConnectedAt = Just t0 }) n0
          lockVer = Node.peek (gets (GP.ssTopicLock . fst . fromJust . Group.grSharedState . (Map.! 0) . Group.groups . groupChats)) n1
          fromOffline = GP.signTopic (GP.extSign offlineObs) (GP.TopicInfo lockVer "bad1" (GP.extSigPk offlineObs))
          maxVer = GP.signTopic (GP.extSign peerExt) (GP.TopicInfo maxBound "bad2" (GP.extSigPk peerExt))
          -- The peer is an observer now. It says that it answers a sync request, and signs with a new key.
          observer = GP.makeSanction (GP.extSign (Node.peek founderKeys n1)) GP.sanctionTimeSet (GP.extEncPk peerExt)
          founderKeys = gets (Group.grSelf . (Map.! 0) . Group.groups . groupChats)
          (muted, _, _) = cmd t0 (Group.modifyGroup 0 $ \gr ->
            gr { Group.grSanctions = ([observer], Just (GP.makeCreds (GP.extSign (Group.grSelf gr)) [observer] 2)) }) n1
          newKey = mkExtKeys 23
          fromNewKey = GP.signTopic (GP.extSign newKey) (GP.TopicInfo lockVer "bad3" (GP.extSigPk newKey))
          (n2c, _, _) = feedAll (ctxAt t0)
            [ Datagram (pubAddr 21) (GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce nonce) ty (Just number) body)
            | (nonce, ty, number, body) <- [(63, GP.gpSyncResponse, 4, BS.empty), (64, GP.gpTopic, 5, fromNewKey)] ] muted
          p1 = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 60) GP.gpTopic (Just 4) fromOffline
          p2 = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 61) GP.gpTopic (Just 4) maxVer
          (n2a, _, _) = feed (ctxAt t0) (Datagram (pubAddr 21) p1) n1
          (n2b, _, _) = feed (ctxAt t0) (Datagram (pubAddr 21) p2) n1
          topicOf = Node.peek (gets (fmap (GP.tiTopic . fst) . Group.grTopic . (Map.! 0) . Group.groups . groupChats))
      -- Locked topic with equal version and lower checksum must not replace ours.
      let (n3, _, _) = cmd t0 (do
            void $ Group.setTopicLock 0 True
            void $ Group.setTopic 0 "\xff\xff") n0
          (curVer, founderSign) = Node.peek (gets (\gs ->
            let gr = Group.groups (groupChats gs) Map.! 0
            in (GP.tiVersion (fst (fromJust (Group.grTopic gr))), GP.extSign (Group.grSelf gr)))) n3
          lower = GP.signTopic founderSign (GP.TopicInfo curVer "\x01\x01" (Sign.signPublicKey founderSign))
          p3 = GP.wrapPacket True (GP.extEncPk peerExt) shared (mkNonce 62) GP.gpTopic (Just 4) lower
          (n4, _, _) = feed (ctxAt t0) (Datagram (pubAddr 21) p3) n3
      (topicOf n2a == Just "bad1", topicOf n2b == Just "bad2", topicOf n2c == Just "bad3", topicOf n4)
        `shouldBe` (False, False, False, Just "\xff\xff")

    it "stops onion search on rejection, kick, and private state, and ignores duplicate rejections" $ do
      let chat = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 77)
          founder = mkExtKeys 76
          peer = GP.extEncPk founder
          n0 = mkNode 148 udpSetup
          (n1, _, _) = cmd t0 (do
            g <- mustRight <$> Group.joinPublicGroup (Sign.signPublicKey chat) "me" ""
            void $ Group.addPeer g peer (Just (pubAddr 1)) Nothing
            Group.modifyPeer g peer $ \p -> p { Group.peerHandshaked = True, Group.peerSigPk = Just (GP.extSigPk founder) }) n0
          (evs1, evs2, searches) = Node.peek (do
            e1 <- Group.handleLossy 0 peer GP.gpInviteResponseReject (BS.singleton 1)
            e2 <- Group.handleLossy 0 peer GP.gpInviteResponseReject (BS.singleton 1)
            s <- gets (Map.size . Onion.onionGroups . onionState)
            pure (e1, e2, s)) n1
          mkState priv = GP.signSharedState chat $ GP.SharedState 1 peer (GP.extSigPk founder) 100 "room" priv "" (GP.modListHash []) 0 0
          privSearches = Node.peek (do
            void $ Group.handleSharedState 0 peer (mkState 1)
            gets (Map.size . Onion.onionGroups . onionState)) n1
          kickSearches = Node.peek (do
            void $ Group.handleSharedState 0 peer (mkState 0)
            gr <- fromJust <$> Group.getGroup 0
            setter <- fromJust <$> Group.getPeer 0 peer
            void $ Group.handleKick 0 gr setter (Group.selfEncPk gr)
            gets (Map.size . Onion.onionGroups . onionState)) n1
      (length evs1, length evs2, searches, privSearches, kickSearches) `shouldBe` (1, 0, 0, 0, 0)

    it "does not mark a group Connected on sync response before shared state arrives" $ do
      let chat = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 78)
          peer = publicKey (mkKeyPair 149)
          n0 = mkNode 150 udpSetup
          (st, evs) = Node.peek (do
            g <- mustRight <$> Group.joinPublicGroup (Sign.signPublicKey chat) "me" ""
            void $ Group.addPeer g peer (Just (pubAddr 1)) Nothing
            void $ Group.sendSyncRequest g peer 0
            es <- Group.handleSyncResponse g peer BS.empty
            s <- fmap Group.grState <$> Group.getGroup g
            pure (s, es)) n0
      (st, evs) `shouldBe` (Just Group.Connecting, [])

    it "does not probe non-friend conference peers for group membership" $ do
      let (us0, peer0) = onlineLegacyPair 151 152
          chat = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 79)
          -- Remove peer from Messenger while keeping the underlying Connection online.
          (us1, _, _) = cmd t0 (do
            void $ Messenger.deleteFriend (nodeRealPk peer0)
            void $ Group.joinPublicGroup (Sign.signPublicKey chat) "me" "") us0
          (_, outs, _) = cmd t0 (do
            Group.probeFriend (nodeRealPk peer0)
            fs <- Group.onlineFriends
            when (nodeRealPk peer0 `elem` fs) $ Group.probeFriend (nodeRealPk peer0)) us1
      Node.peek Group.onlineFriends us1 `shouldBe` []
      [ () | SendUdp _ _ <- outs ] `shouldBe` []

    it "validates group invite marker, name length, inviteConfirmation sender, mod cap, and resendDue" $ do
      let n0 = mkNode 153 udpSetup
          f1 = publicKey (mkKeyPair 154)
          f2 = publicKey (mkKeyPair 155)
          chatId = BS.replicate 32 0x33
          peerPk = publicKey (mkKeyPair 156)
          (n1, _, _) = cmd t0 (Messenger.addFriend f1 >> Messenger.addFriend f2) n0
          badMarker = BS.pack [GP.packetIdGroupInvite, 0x00, GP.inviteGroup] <> chatId <> Sodium.encode peerPk <> "ok"
          longName = BS.pack [GP.packetIdGroupInvite, GP.friendInviteMarker, GP.inviteGroup]
            <> chatId <> Sodium.encode peerPk <> BS.replicate (GP.maxGroupNameSize + 1) 0x61
          (e1, e2) = Node.peek ((,) <$> Group.handleFriendPacket f1 badMarker <*> Group.handleFriendPacket f1 longName) n1
          (confFriend, modCount) = Node.peek (do
            let chat = fromJust $ Sign.signKeyPairFromSeed (BS.replicate 32 0x34)
                founder = mkExtKeys 81
                mods = [ BS.replicate 32 (fromIntegral i) | i <- [1 .. fromIntegral GP.maxModerators :: Int] ]
                st = GP.SharedState 1 (GP.extEncPk founder) (GP.extSigPk founder) 100 "room" 0 "" (GP.modListHash mods) 0 0
            g <- mustRight <$> Group.joinPublicGroup (Sign.signPublicKey chat) "me" ""
            void $ Group.addPeer g (GP.extEncPk founder) Nothing (Just f1)
            let confirm = BS.pack [GP.packetIdGroupInvite, GP.friendInviteMarker, GP.inviteConfirmation]
                  <> Sign.signPublicKey chat <> Sodium.encode (GP.extEncPk founder)
            void $ Group.handleFriendPacket f2 confirm
            pf <- Group.peerFriend . fromJust <$> Group.getPeer g (GP.extEncPk founder)
            void $ Group.handleSharedState g (GP.extEncPk founder) (GP.signSharedState chat st)
            Group.modifyGroup g $ \gr -> gr { Group.grModList = mods }
            gr <- fromJust <$> Group.getGroup g
            setter <- fromJust <$> Group.getPeer g (GP.extEncPk founder)
            void $ Group.handleSetMod g gr setter True (GP.extSigPk (Group.grSelf gr))
            mc <- length . Group.grModList . fromJust <$> Group.getGroup g
            pure (pf, mc)) n1
      (e1, e2, confFriend, modCount) `shouldBe` ([], [], Just f1, fromIntegral GP.maxModerators)
      -- resendDue must terminate on an extreme timestamp gap.
      let s = Group.Sent GP.gpPing BS.empty (Timestamp 0) (Timestamp (maxBound `div` 2))
      done <- timeout 1000000 (evaluate (Group.resendDue s))
      isJust done `shouldBe` True

    it "rejects invalid saved group fields and caps saved peers" $ do
      let n0 = mkNode 157 udpSetup
          (n1, _, _) = cmd t0 (void $ Group.createGroup True "room" "founder") n0
          (base, memory) = fromJust $ Node.peek (gets (Group.saveGroup . (Map.! 0) . Group.groups . groupChats)) n1
          load = (`Group.loadGroup` memory)
          otherChat = mkExtKeys 99
          otherSk = Sodium.encode (GP.extEncSk otherChat) <> Sign.signSecretKey (GP.extSign otherChat)
          badStatus = base { PG.groupSelfInfo = (PG.groupSelfInfo base) { PG.selfStatus = 9 } }
          badTopic = base { PG.groupTopicInfo = (PG.groupTopicInfo base) { PG.topic = "tampered", PG.topicVersion = 1 } }
          badChatSk = base { PG.groupKeys = (PG.groupKeys base) { PG.chatSecretKey = otherSk } }
          badMax = base { PG.groupStateValues = (PG.groupStateValues base) { PG.maxPeers = 0 } }
          badPriv = base { PG.groupStateValues = (PG.groupStateValues base) { PG.privacyState = 9 } }
          badVoice = base { PG.groupStateValues = (PG.groupStateValues base) { PG.voiceState = 9 } }
          manyPeers = base { PG.groupSavedPeers = PG.SavedPeers
            [ PG.SavedPeer (Just (pubAddr 1)) Nothing (publicKey (mkKeyPair (2000 + i))) | i <- [1 .. 150] ] }
      isNothing (load badStatus) `shouldBe` True
      isNothing (load badTopic) `shouldBe` True
      isNothing (load badChatSk) `shouldBe` True
      isNothing (load badMax) `shouldBe` True
      isNothing (load badPriv) `shouldBe` True
      isNothing (load badVoice) `shouldBe` True
      fmap (length . Group.grSavedPeers) (load manyPeers) `shouldBe` Just Group.maxSavedPeers

  describe "conferences, messenger, savedata, and parsing" $ do
    it "caps conference peers at 1024 including thaw and rate-limits peer queries" $ do
      let (us0, peer0) = onlineLegacyPair 160 161
          peerPk = nodeRealPk peer0
          (us1, _, _) = cmd t0 (do
            g <- fromJust <$> Conference.newConference
            void $ Conference.addPeer g peerPk (nodeDhtPk peer0) 1 True
            Conference.addConn g peerPk (nodeDhtPk peer0) Conference.Introducer
            Conference.setOnline g peerPk 0
            forM_ [2 .. 1050 :: Word16] $ \i -> do
              let pk = publicKey (mkKeyPair (5000 + fromIntegral i))
              void $ Conference.addPeer g pk pk i True
            let frozenPk = publicKey (mkKeyPair 6999)
            Conference.modifyConference g $ \c ->
              c { Conference.cfFrozen = Map.insert 2000 (Conference.newPeer frozenPk frozenPk "f" t0) (Conference.cfFrozen c) }
            void $ Conference.notePeerActive g 2000) us0
          count = Node.peek (gets (Map.size . Conference.cfPeers . snd . Map.findMin . Conference.conferences . conferences)) us1
      let number = Node.peek (gets (fst . Map.findMin . Conference.conferences . conferences)) us1
          query = BS.singleton Conference.packetIdDirect <> w16 number <> BS.singleton Conference.peerQueryId
          (_, outs1, _) = cmd t0 (void $ Node.connectionEvents [Connection.FriendData peerPk query]) us1
          (_, outs10, _) = cmd t0 (replicateM_ 10 $ void $ Node.connectionEvents [Connection.FriendData peerPk query]) us1
          sent1 = length [ () | SendUdp _ _ <- outs1 ]
          sent10 = length [ () | SendUdp _ _ <- outs10 ]
      (count <= 1024, sent10 == sent1) `shouldBe` (True, True)

    it "prevents conference peers from deleting, freezing, renaming, or overwriting self" $ do
      let n0 = mkNode 162 udpSetup
          friend = publicKey (mkKeyPair 163)
          friendDht = publicKey (mkKeyPair 164)
          ours = nodeRealPk n0
          ourDht = nodeDhtPk n0
          (n1, _, _) = cmd t0 (do
            void $ Messenger.setSelfName "me"
            Messenger.addFriend friend
            g <- fromJust <$> Conference.newConference
            void $ Conference.addPeer g friend friendDht 1 True
            Conference.addConn g friend friendDht Conference.Introducer
            Conference.setOnline g friend 0
            let msg num ident body = Connection.FriendData friend $
                  BS.singleton Conference.packetIdMessage <> w16 g <> w16 0 <> w32 num <> BS.singleton ident <> body
            void $ Node.connectionEvents
              [ msg 1 Conference.messageName "pwned"
              , msg 2 Conference.messageFreezePeer (w16 0)
              , msg 3 Conference.messageKillPeer (w16 0)
              ]
            void $ Conference.addPeer g ours friendDht 9 True
            void $ Conference.addPeer g ours friendDht 0 True
            let fp = publicKey (mkKeyPair 165)
            Conference.modifyConference g $ \c ->
              c { Conference.cfFrozen = Map.insert 7 (Conference.newPeer fp fp "fp" t0) (Conference.cfFrozen c) }
            void $ Conference.addPeer g friend friendDht 7 True) n0
          selfPeer = Node.peek (gets (Map.lookup 0 . Conference.cfPeers . snd . Map.findMin . Conference.conferences . conferences)) n1
          thawed7 = Node.peek (gets (Map.member 7 . Conference.cfPeers . snd . Map.findMin . Conference.conferences . conferences)) n1
      (fmap (\p -> (Conference.peerRealPk p, Conference.peerDhtPk p, Conference.peerName p)) selfPeer, thawed7)
        `shouldBe` (Just (ours, ourDht, "me"), False)

    it "does not wrap file chunk requests when seeking near Word64 maxBound" $ do
      let (a0, b0) = onlineLegacyPair 165 166
          bPk = nodeRealPk b0
          pos = maxBound - 100 :: Word64
          (a1, _, _) = cmd t0 (do
            n <- mustRight <$> Messenger.sendFile bPk Messenger.fileKindData (maxBound - 1) (BS.replicate 32 1) "big"
            void $ Node.connectionEvents
              [ Connection.FriendData bPk (BS.pack [Messenger.packetIdFileControl, 1, n, Messenger.fileControlSeek] <> w64 pos)
              , Connection.FriendData bPk (BS.pack [Messenger.packetIdFileControl, 1, n, 0])
              ]) a0
          (_, a2, _, _) = drainDue 10 (Time.addTime t0 (Time.seconds 1)) a1
          tf = Node.peek (Messenger.getTransfer bPk (Messenger.Outgoing 0)) a2
      fmap Messenger.tfRequested tf `shouldBe` Just (maxBound - 1)

    it "validates restored conferences and caps frozen peers" $ do
      let n0 = mkNode 167 udpSetup
          cid1 = publicKey (mkKeyPair 168)
          cid2 = publicKey (mkKeyPair 1168)
          cid3 = publicKey (mkKeyPair 2168)
          ours = nodeRealPk n0
          peers = PC.Peer ours ours 5 0 "self"
            : PC.Peer (publicKey (mkKeyPair 169)) ours 0 0 "dup"
            : [ PC.Peer (publicKey (mkKeyPair (7000 + i))) (publicKey (mkKeyPair (7000 + i))) (fromIntegral i) 0 "p"
              | i <- [10 .. 200 :: Int] ]
          badType = PC.Conference 9 cid1 0 0 0 "ok" []
          badTitle = PC.Conference 0 cid2 0 0 0 (BS.replicate 200 0x61) []
          good = PC.Conference 0 cid3 0 0 0 "ok" peers
          (r1, r2, frozen) = Node.peek (do
            a <- Conference.restoreConference badType
            b <- Conference.restoreConference badTitle
            g <- fromJust <$> Conference.restoreConference good
            fs <- gets (Conference.cfFrozen . (Map.! g) . Conference.conferences . conferences)
            pure (a, b, fs)) n0
      (r1, r2) `shouldBe` (Nothing, Nothing)
      Map.size frozen `shouldSatisfy` (<= Conference.maxFrozen)
      Map.member 0 frozen `shouldBe` False
      any ((== ours) . Conference.peerRealPk) (Map.elems frozen) `shouldBe` False

    it "handles short saved nospam, skips status-0 friends, and caps restored profile fields" $ do
      let kp = mkKeyPair 170
          fPk = publicKey (mkKeyPair 171)
          shortFriend = Save.SavedFriend fPk (Just ("ab", "hi")) "" "" Messenger.Online 0
          prof = Save.Profile kp 0 (BS.replicate 300 0x61) (BS.replicate 2000 0x62) Messenger.Online
            [shortFriend, Save.SavedFriend (publicKey kp) Nothing "" "" Messenger.Online 0]
            [ NodeInfo UDP (pubAddr 1) (publicKey (mkKeyPair (8000 + i))) | i <- [1 .. 100] ]
            (NodeInfo UDP (pubAddr 2) (publicKey (mkKeyPair 8200))
              : [ NodeInfo TCP (pubAddr 3) (publicKey (mkKeyPair (8300 + i))) | i <- [1 .. 100] ])
            [] [] []
      saved <- try (evaluate (LBS.length (Binary.encode (Save.toSaveData prof))))
      isLeft (saved :: Either SomeException Int64) `shouldBe` False
      let emptyFriend = PF.Friend 0 fPk "" "" "" 0 0 0
          -- Older toxcore versions allowed longer requests, but could never send them.
          requested = PF.Friend 1 (publicKey (mkKeyPair 176)) (BS.replicate 1016 0x63) "" "" 0 0 0
          sd = P.SaveData
            [ P.SectionNospamKeys (P.NospamKeys 0 (publicKey kp) (secretKey kp))
            , P.SectionFriends (P.Friends [emptyFriend, requested])
            , P.SectionName (Bytes (LBS.replicate 300 0x61))
            , P.SectionStatusMessage (Bytes (LBS.replicate 2000 0x62))
            ]
          loaded = fromJust (Save.fromSaveData sd)
      [ BS.length . snd <$> Save.sfRequest f | f <- Save.profileFriends loaded ] `shouldBe` [Just Messenger.maxFriendRequestLength]
      BS.length (Save.profileName loaded) `shouldSatisfy` (<= Messenger.maxNameLength)
      BS.length (Save.profileStatusMessage loaded) `shouldSatisfy` (<= Messenger.maxStatusMessageLength)
      let n0 = mkNode 172 udpSetup
          (n1, outs, _) = cmd t0 (Node.restore (Just prof)) n0
          udpRelays = [ r | RelayConnect Nothing r _ <- outs, NodeInfo.publicKey r == publicKey (mkKeyPair 8200) ]
      udpRelays `shouldBe` []
      Node.peek (gets (Map.size . Tcp.tsRelays . tcpState)) n1 `shouldSatisfy` (<= 64)

    it "drops friend requests when clientRoom is 0 and rejects oversized or self requests and bad file/offline packets" $ do
      let n0 = mkNode 173 udpSetup
          nospam = Node.peek (gets (Messenger.nospamBytes . messenger)) n0
          sender = mkKeyPair 174
          temp = mkKeyPair 175
          inner = seal (testShared (secretKey sender) (nodeRealPk n0)) (mkNonce 1)
            (BS.singleton Onion.packetIdFriendRequest <> nospam <> "hello")
          pkt = mkOnionDataResponse (nodeDataPk n0) temp (mkNonce 1) (publicKey sender) inner
          (_, _, evsFull) = feed (Context t0 1700000000 0) (Datagram (pubAddr 1) pkt) n0
      [ () | FriendRequest {} <- evsFull ] `shouldBe` []
      let longReq = nospam <> BS.replicate (Messenger.maxFriendRequestLength + 1) 0x61
          (eLong, eSelf, eOff, eDir) = Node.peek (do
            a <- Messenger.handleFriendRequest (publicKey sender) longReq
            b <- Messenger.handleFriendRequest (nodeRealPk n0) (nospam <> "hi")
            Messenger.addFriend (publicKey sender)
            void $ Messenger.setOnline (publicKey sender) True
            void $ Messenger.handleFriendPacket (publicKey sender) (BS.pack [Messenger.packetIdOffline, 1])
            stillOn <- Messenger.isFriendOnline (publicKey sender)
            Messenger.setTransfer (publicKey sender) (Messenger.Incoming 0) (Just (Messenger.newTransfer 0 100))
            void $ Messenger.handleFileControl (publicKey sender) (BS.pack [2, 0, 2])
            stillTf <- isJust <$> Messenger.getTransfer (publicKey sender) (Messenger.Incoming 0)
            pure (a, b, stillOn, stillTf)) n0
      (eLong, eSelf, eOff, eDir) `shouldBe` ([], [], True, True)

    it "keeps newer frozen conference peers over timestamp 0, rejects IPv4 before ::, and stops httpAccepted at LF" $ do
      let n0 = mkNode 176 udpSetup
          (n1, _, _) = cmd t0 (do
            g <- fromJust <$> Conference.newConference
            let mkP i ts = (Conference.newPeer (publicKey (mkKeyPair (9000 + fromIntegral i)))
                              (publicKey (mkKeyPair (9000 + fromIntegral i))) "" (Time.fromSeconds ts))
                frozen = Map.fromList $ (1, mkP (1 :: Word16) 0) : [ (i, mkP i 500) | i <- [2 .. fromIntegral Conference.maxFrozen] ]
            Conference.modifyConference g $ \c -> c { Conference.cfFrozen = frozen }
            void $ Conference.addPeer g (publicKey (mkKeyPair 9500)) (publicKey (mkKeyPair 9500)) 500 True
            void $ Conference.freezePeer g 500) n0
      Node.peek (gets (Map.member 1 . Conference.cfFrozen . snd . Map.findMin . Conference.conferences . conferences)) n1
        `shouldBe` False
      HostAddress.readAddress "1.2.3.4::1" `shouldBe` Nothing
      Proxy.httpAccepted "HTTP/1.1\n200 OK\r\n" `shouldBe` False
