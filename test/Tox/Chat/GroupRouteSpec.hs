{-# LANGUAGE OverloadedStrings #-}
-- | Check the routes to group members and their addresses.
module Tox.Chat.GroupRouteSpec (spec) where

import           Control.Monad                      (forM, forM_, void)
import           Control.Monad.State.Class          (modify)
import qualified Crypto.Saltine.Class               as Sodium
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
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
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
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
  it "gets a ping at once when a member moves" $ do
    pinged <- runApp $ do
      (g, pk) <- meet True
      now <- askTime
      modifyPeer g pk $ \p -> p { peerLastPing = now }
      forM [(1, 1), (2, 2), (3, 2)] $ \(n, number) -> do
        receive g pk (Just (host n)) gpPing Nothing (packKnock number)
        getPeer g pk >>= mapM_ (\p -> getGroup g >>= mapM_ (\gr -> ping g gr p now))
        direct
    pinged `shouldBe` [[], [Ping Nothing], []]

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

  it "is taken from a ping if it isn't direct" $ do
    let taken heard = runApp $ do
          (g, pk) <- meet True
          modifyPeer g pk $ \p -> if heard then p else p { peerLastDirect = Nothing }
          info <- pingInfo . fromJust <$> getGroup g
          receive g pk Nothing gpPing Nothing (packPing info (Just (host 7)))
          (>>= peerAddr) <$> getPeer g pk
    mapM taken [True, False] `shouldReturn` map (Just . host) [1, 7]
