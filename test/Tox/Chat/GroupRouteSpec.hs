{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
-- | Check the routes to group members and their addresses.
module Tox.Chat.GroupRouteSpec (spec) where

import           Control.Monad                      (forM, forM_, void)
import           Control.Monad.State.Class          (modify)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.Binary                        as Binary
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import qualified Data.Map.Strict                    as Map
import           Data.Maybe                         (fromJust, isJust)
import           Data.Word                          (Word64, Word8)
import           Test.Hspec

import           Tox.Application.AppTest            (runApp)
import           Tox.Application.State              (App, GlobalState (..),
                                                     Output (..), takeOutbox)
import           Tox.Chat.GroupChat
import           Tox.Chat.GroupChatPackets
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (askTime)
import qualified Tox.Crypto.Core.Box                as Box
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Key                as Key
import           Tox.Crypto.Core.Key                (CombinedKey, PublicKey)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.MonadRandomBytes   (newKeyPair, randomNonce)
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Operation                  as DHT
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Onion.GroupAnnounce            (Announce (..),
                                                     packAnnounce,
                                                     unpackAnnounces)
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Onion.Tunnel                   as Tunnel

host :: Word8 -> SocketAddress
host n = SocketAddress (IPv4 $ tupleToHostAddress (198, 51, 100, n)) 33445

session :: CombinedKey
session = fromJust $ do
  secret <- Sodium.decode (BS.replicate keyLength 1)
  CombinedKey.precompute secret (KeyPair.publicKey (KeyPair.fromSecretKey secret))

-- | Create a group with a member at host 1. We just got a packet from there.
meet :: Bool -> App (GroupNumber, PublicKey)
meet hasRelay = do
  now <- askTime
  g <- fromJust <$> createGroup True "group" "nick"
  (pk, relay) <- (,) <$> (KeyPair.publicKey <$> newKeyPair) <*> (KeyPair.publicKey <$> newKeyPair)
  _ <- addPeer g pk (Just (host 1)) Nothing
  modifyPeer g pk $ \p -> p
    { peerHandshaked = True, peerConfirmed = True, peerInformed = True, peerShared = Just session, peerLastDirect = Just now
    , peerRelays = [ NodeInfo TCP (host 9) relay | hasRelay ]
    }
  (g, pk) <$ takeOutbox

-- | Do something this many seconds after the start.
secondsAfter :: Time.Timestamp -> Int -> App a -> App a
secondsAfter start seconds app = modify (\gs -> gs { stepTime = Time.addTime start (Time.seconds (fromIntegral seconds)) }) >> app

-- | A packet that we sent directly.
data Direct = Knock Word64 | Ping (Maybe SocketAddress) | Other Word8
  deriving (Eq, Show)

-- | Get the packets that we sent directly since the last call.
direct :: App [Direct]
direct = do
  packets <- takeOutbox
  return [ sort' ty body | SendUdp _ bytes <- packets, Just (kind, rest) <- [BS.uncons bytes]
                         , Just (ty, _, body) <- [unwrapPacket (kind == PacketKind.kindToByte PacketKind.GroupLossless) session rest] ]
  where
    sort' ty body
      | ty == gpPing, Just number <- unpackKnock body = Knock number
      | ty == gpPing, Just (_, told) <- unpackPing body = Ping told
      | otherwise = Other ty

-- | Get a packet from the member, directly or through a relay.
receive :: GroupNumber -> PublicKey -> Maybe SocketAddress -> Word8 -> Maybe Word64 -> ByteString -> App ()
receive _ pk from ty msgId body = do
  nonce <- randomNonce
  void . handlePacket from (if isJust msgId then PacketKind.GroupLossless else PacketKind.GroupLossy) . BS.drop 1 $
    wrapPacket (isJust msgId) pk session nonce ty msgId body

say :: GroupNumber -> App ()
say g = void $ sendMessage g MessageNormal "hello"

spec :: Spec
spec = describe "The way to a member" $ do
  -- toxcore sends everything to our old address if it gets other packets directly.
  it "is only direct as long as packets come from there, if there is a relay" $ do
    let sent hasRelay = runApp $ do
          start <- askTime
          (g, _) <- meet hasRelay
          forM [0, 15, 16, 16, 17] $ \n -> secondsAfter start n (say g >> direct)
    sent True `shouldReturn` [[Other gpBroadcast], [Other gpBroadcast], [Knock 1], [], [Knock 2]]
    sent False `shouldReturn` [ Other gpBroadcast : knocks | knocks <- [[], [], [Knock 1], [], [Knock 2]] ]

  -- One packet can get lost.
  it "stays direct for the second attempt, but not for the third" $ do
    let retried heard = runApp $ do
          start <- askTime
          (g, pk) <- meet True
          say g
          forM_ (heard :: Maybe Int) $ \n -> secondsAfter start n $ modifyPeer g pk (\p -> p { peerLastDirect = Just (Time.addTime start (Time.seconds (fromIntegral n))) })
          _ <- direct
          forM [3, 5, 9] $ \n -> secondsAfter start n $ do
            now <- askTime
            getPeer g pk >>= mapM_ (\p -> resend g p now)
            direct
    retried Nothing `shouldReturn` [[Other gpBroadcast], [Knock 1], [Knock 2]]
    retried (Just 4) `shouldReturn` [[Other gpBroadcast], [Other gpBroadcast], [Knock 1]]

  -- Anybody can repeat a packet from another address.
  it "leads to the address of the newest packet" $ do
    found <- runApp $ do
      (g, pk) <- meet True
      ping' <- (\gr -> packPing (pingInfo gr) Nothing) . fromJust <$> getGroup g
      let custom = "\160hello"
      forM [ (2, gpPing, Nothing, ping'), (3, gpPing, Nothing, packKnock 5), (4, gpPing, Nothing, packKnock 5), (5, gpPing, Nothing, packKnock 4)
           , (6, gpCustomPacket, Just 1, custom), (7, gpCustomPacket, Just 1, custom), (8, gpPing, Nothing, packKnock 6) ] $ \(n, ty, msgId, body) -> do
        receive g pk (Just (host n)) ty msgId body
        (>>= peerAddr) <$> getPeer g pk
    found `shouldBe` map (Just . host) [1, 3, 3, 3, 6, 6, 8]

  -- Our last packets went to the old address.
  it "gets a ping and a knock at once when a member knocks from a new address" $ do
    pinged <- runApp $ do
      (g, pk) <- meet True
      now <- askTime
      modifyPeer g pk $ \p -> p { peerLastPing = now }
      forM [(1, 1), (2, 2), (3, 2)] $ \(n, number) -> do
        receive g pk (Just (host n)) gpPing Nothing (packKnock number)
        getPeer g pk >>= mapM_ (\p -> getGroup g >>= mapM_ (\gr -> ping g gr p now))
        direct
    pinged `shouldBe` [[], [Ping Nothing, Knock 1], []]

  it "opens again when a ping or a knock comes from the known address" $ do
    let opens n body = runApp $ do
          (g, pk) <- meet True
          modifyPeer g pk $ \p -> p { peerLastDirect = Nothing }
          info <- pingInfo . fromJust <$> getGroup g
          receive g pk (Just (host n)) gpPing Nothing (body info)
          maybe False (isJust . peerLastDirect) <$> getPeer g pk
    mapM (uncurry opens) [(1, (`packPing` Nothing)), (1, const (packKnock 1)), (2, (`packPing` Nothing)), (2, const (packKnock 1))]
      `shouldReturn` [True, True, False, True]

  -- toxcore doesn't take an address from other packets.
  it "is told in every ping if it isn't direct" $ do
    let told n = runApp $ do
          start <- askTime
          (g, pk) <- meet False
          DHT.modifyDht $ \s -> s { DhtState.dhtSelfAddress = Just (host 7) }
          secondsAfter start n $ do
            now <- askTime
            (gr, p) <- (,) <$> (fromJust <$> getGroup g) <*> (fromJust <$> getPeer g pk)
            _ <- ping g gr p { peerLastPing = start } now
            direct
    mapM told [12, 20] `shouldReturn` [[Ping Nothing], [Ping (Just (host 7)), Knock 1]]

  -- Every node that gets a knock can read our group key.
  it "can be at any node in our own network if the group is private and the member tells our public address" $ do
    let home = [ SocketAddress (IPv4 $ tupleToHostAddress (192, 168, 1, n)) 33445 | n <- [1 .. 6] ]
        knocks private n = runApp $ do
          start <- askTime
          (g, pk) <- meet True
          void $ setPrivacy g private
          keys <- mapM (const (KeyPair.publicKey <$> newKeyPair)) home
          DHT.modifyDht $ \s -> s
            { DhtState.dhtSelfAddress = Just (host 7)
            , DhtState.dhtNodes = Map.fromList [ (Key.keyToInteger key, (1, NodeInfo UDP addr key)) | (addr, key) <- zip home keys ] }
          modifyPeer g pk $ \p -> p { peerAddr = Just (host n), peerLastDirect = Nothing }
          _ <- takeOutbox
          forM [1, 2] $ \second -> secondsAfter start second $ do
            say g
            packets <- takeOutbox
            return [ to | SendUdp to _ <- packets ]
    (first, second) <- (\case { [a, b] -> (a, b); _ -> ([], []) }) <$> knocks True 7
    map length [first, second] `shouldBe` [4, 4]
    first <> second `shouldContain` [host 7]
    filter (`notElem` first <> second) home `shouldBe` []
    knocks True 8 `shouldReturn` [[host 8], [host 8]]
    knocks False 7 `shouldReturn` [[host 7], [host 7]]

  it "is taken from a ping if it isn't direct" $ do
    let taken heard = runApp $ do
          (g, pk) <- meet True
          modifyPeer g pk $ \p -> if heard then p else p { peerLastDirect = Nothing }
          info <- pingInfo . fromJust <$> getGroup g
          receive g pk Nothing gpPing Nothing (packPing info (Just (host 7)))
          (>>= peerAddr) <$> getPeer g pk
    mapM taken [True, False] `shouldReturn` map (Just . host) [1, 7]

  describe "packet reflection" $ do
    it "rejects reflected 0x5b lossless and 0x5c lossy group packets" $ do
      (pid, losslessEvs, lossyEvs, peerEvs) <- runApp $ do
        (g, pk) <- meet True
        pid <- peerId . fromJust <$> getPeer g pk
        _ <- takeOutbox
        _ <- sendMessage g MessageNormal "from us"
        sentLossless <- takeOutbox
        evs1 <- case [ bytes | SendUdp _ bytes <- sentLossless
                             , BS.take 1 bytes == BS.singleton (PacketKind.kindToByte PacketKind.GroupLossless) ] of
          [losslessWire] -> handlePacket (Just (host 1)) PacketKind.GroupLossless (keyBytes pk <> BS.drop (1 + keyLength) losslessWire)
          _              -> error "expected one lossless group packet"

        _ <- takeOutbox
        _ <- sendCustomPacket g Nothing False "lossy-echo"
        sentLossy <- takeOutbox
        evs2 <- case [ bytes | SendUdp _ bytes <- sentLossy
                             , BS.take 1 bytes == BS.singleton (PacketKind.kindToByte PacketKind.GroupLossy) ] of
          [lossyWire] -> handlePacket (Just (host 1)) PacketKind.GroupLossy (keyBytes pk <> BS.drop (1 + keyLength) lossyWire)
          _           -> error "expected one lossy group packet"

        nonce <- randomNonce
        let fromPeer = BS.drop 1 $ wrapPacket False pk session nonce gpCustomPacket Nothing "from peer"
        evs3 <- handlePacket (Just (host 1)) PacketKind.GroupLossy fromPeer
        return (pid, evs1, evs2, evs3)
      losslessEvs `shouldBe` []
      lossyEvs `shouldBe` []
      peerEvs `shouldBe` [GroupCustomPacket 0 pid "from peer"]

  describe "own group announce" $ do
    it "stays pinned when the store is full and past expiry, and clears on close or leave" $ do
      let extractAnnounces chatId askerPk = do
            sender <- newKeyPair
            ourDht <- DHT.getsDht DhtState.dhtKeyPair
            nonce <- randomNonce
            let shared = fromJust $ CombinedKey.precompute (KeyPair.secretKey sender) (KeyPair.publicKey ourDht)
                ret = BS.replicate (Tunnel.returnSize 3) 9
                extra = chatId <> packAnnounce (Announce askerPk (Just (host 2)) Nothing)
                req = RPC.AnnounceRequestPayload Onion.zeroKey Onion.zeroKey Onion.zeroKey 42
                plain = Box.PlainText (LBS.toStrict (Binary.encode req) <> extra)
                payload = Sodium.encode nonce <> Sodium.encode (KeyPair.publicKey sender)
                  <> Box.unCipherText (Box.encrypt shared nonce plain) <> ret
            _ <- takeOutbox
            Onion.handleGroupAnnounceRequest (host 2) payload
            out <- takeOutbox
            return $ case [ bytes | SendUdp _ bytes <- out ] of
              [bytes]
                | Just (0x8c, rest) <- BS.uncons bytes
                , Just (0x88, body) <- BS.uncons (BS.drop (Tunnel.returnSize 3) rest)
                , Just rNonce <- Sodium.decode (BS.take 24 (BS.drop 8 body))
                , Just ct <- Tunnel.cipherTextMaybe (BS.drop 32 body)
                , Just (Box.PlainText respPlain) <- Box.decrypt shared rNonce ct
                , BS.length respPlain >= 34 ->
                    -- 0 close nodes in test DHT, so announces start at byte 34.
                    map anPk <$> unpackAnnounces (BS.drop 34 respPlain)
              _ -> Nothing
      (whenFull, afterExpiry, selfExcluded, selfNotStored, afterClose, afterReopen, afterDisconnect, afterNoAddr, afterLeave) <- runApp $ do
        start <- askTime
        DHT.modifyDht $ \s -> s { DhtState.dhtSelfAddress = Just (host 7) }
        g <- fromJust <$> createGroup False "open" "alice"
        gr <- fromJust <$> getGroup g
        let chatId = grChatId gr
            selfPk = selfEncPk gr
        -- Fill storedGroups to capacity with unrelated groups.
        let dummy i = (BS.pack (fromIntegral (i `div` 256) : fromIntegral (i `mod` 256) : replicate 30 0xaa), Onion.StoredGroup [] start)
            full = Map.fromList [ dummy i | i <- [1 .. Onion.maxStoredGroups] ]
        modify $ \gs -> gs { onionState = (onionState gs) { Onion.storedGroups = full } }

        p1 <- KeyPair.publicKey <$> newKeyPair
        rFull <- extractAnnounces chatId p1

        -- Advance well past storedGroupTimeout and expire storedGroups.
        rExpiry <- secondsAfter start 1000 $ do
          Onion.doOnion
          p2 <- KeyPair.publicKey <$> newKeyPair
          extractAnnounces chatId p2

        -- Asking with our own member key does not echo our own announce back or store it in storedGroups.
        rSelf <- extractAnnounces chatId selfPk
        storedAfterSelf <- Map.lookup chatId . Onion.storedGroups <$> Onion.getOnionState
        let selfStored = maybe False (any ((== selfPk) . fst) . Onion.sgAnnounces) storedAfterSelf

        -- Switching to private unpins our announce.
        _ <- setPrivacy g True
        p3 <- KeyPair.publicKey <$> newKeyPair
        rClosed <- extractAnnounces chatId p3

        -- Reopening pins it immediately (without manual announceSelf).
        _ <- setPrivacy g False
        p4 <- KeyPair.publicKey <$> newKeyPair
        rReopen <- extractAnnounces chatId p4

        -- Disconnecting clears the pin; rejoining restores it.
        _ <- disconnect g
        p5 <- KeyPair.publicKey <$> newKeyPair
        rDisc <- extractAnnounces chatId p5
        _ <- rejoin g "" ""

        -- Losing all reachable addresses clears the pin.
        DHT.modifyDht $ \s -> s { DhtState.dhtSelfAddress = Nothing }
        now2 <- askTime
        announceSelf g now2
        p6 <- KeyPair.publicKey <$> newKeyPair
        rNoAddr <- extractAnnounces chatId p6

        -- Restoring an address and leaving clears the pin again.
        DHT.modifyDht $ \s -> s { DhtState.dhtSelfAddress = Just (host 7) }
        announceSelf g now2
        _ <- leave g ""
        p7 <- KeyPair.publicKey <$> newKeyPair
        rLeft <- extractAnnounces chatId p7
        return
          ( maybe False (elem selfPk) rFull
          , maybe False (elem selfPk) rExpiry
          , maybe False (notElem selfPk) rSelf
          , not selfStored
          , maybe False (notElem selfPk) rClosed
          , maybe False (elem selfPk) rReopen
          , maybe False (notElem selfPk) rDisc
          , maybe False (notElem selfPk) rNoAddr
          , maybe False (notElem selfPk) rLeft
          )
      (whenFull, afterExpiry, selfExcluded, selfNotStored, afterClose, afterReopen, afterDisconnect, afterNoAddr, afterLeave)
        `shouldBe` (True, True, True, True, True, True, True, True, True)
