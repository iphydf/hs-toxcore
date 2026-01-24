{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections     #-}
module Tox.Application.DrivenSpec (spec) where

import           Control.Exception                  (evaluate)
import           Control.Monad                      (forM, forM_, unless, void,
                                                     when)
import qualified Data.Binary                        as Binary
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.IORef                         (IORef, modifyIORef',
                                                     newIORef, readIORef,
                                                     writeIORef)
import           Data.List                          (sortOn)
import qualified Data.Map.Strict                    as Map
import           Data.Maybe                         (catMaybes)
import           Test.Hspec

import qualified Tox.Application.Node               as Node
import           Tox.Application.Tox
import           Tox.Application.Transport          (Arrival (..),
                                                     Datagrams (..))
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (Timestamp)
import           Tox.Network.Core.HostAddress       (HostAddress (..),
                                                     tupleToHostAddress)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import qualified Tox.Network.Core.Traffic           as Traffic
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Persistence                    as P
import           Tox.Persistence.DHT                (DHT (..), DhtSection (..))
import           Tox.Persistence.Nodes              (Nodes (..))

-- | An address in a range that nothing treats as a local network.
at :: Int -> SocketAddress
at n = SocketAddress (IPv4 $ tupleToHostAddress (198, 51, 100, fromIntegral n)) 33445

-- | A network with a clock of its own: datagrams on their way, and its nodes.
data Net = Net
  { netClock :: IORef Timestamp
  , netWire  :: IORef [(Timestamp, SocketAddress, SocketAddress, BS.ByteString)]
    -- ^ When each datagram arrives, where, and where it came from.
  , netNodes :: IORef (Map.Map SocketAddress Driven)
  }

-- | How long a datagram takes.
delay :: Time.TimeDiff
delay = Time.milliseconds 20

node :: Net -> Int -> IO Tox
node net n = nodeWith net n NoSaveData

nodeWith :: Net -> Int -> SaveData -> IO Tox
nodeWith net n saved = do
  counts <- Traffic.newTraffic
  let send to bytes = do
        now <- readIORef (netClock net)
        modifyIORef' (netWire net) (++ [(Time.addTime now delay, to, at n, bytes)])
      datagrams = Datagrams 33445 send (return Nothing) (Blocking (return ())) (return ())
      shell = Shell (Just datagrams) noTcpIo noTcpServerIo counts (\_ _ -> return ())
      options = defaultOptions { optLocalDiscovery = False, optIpv6Enabled = False, optSeed = Just n, optSaveData = saved }
  newDriven options shell (readIORef (netClock net)) >>= \case
    Left err -> fail (show err)
    Right (tox, driven) -> tox <$ modifyIORef' (netNodes net) (Map.insert (at n) driven)

-- | Let this much time pass: deliver each datagram and wake each node when its
-- time has come, in order.
pass :: Net -> Time.TimeDiff -> IO ()
pass net time = do
  end <- (`Time.addTime` time) <$> readIORef (netClock net)
  let go = do
        wire <- readIORef (netWire net)
        nodes <- readIORef (netNodes net)
        dues <- fmap catMaybes . forM (Map.toList nodes) $ \(addr, driven) -> fmap (, Left addr) <$> drivenDue driven
        let arrivals = [ (t, Right (to, from, bytes)) | (t, to, from, bytes) <- take 1 wire ]
        case sortOn fst (arrivals ++ dues) of
          (t, next) : _ | t <= end -> do
            now <- readIORef (netClock net)
            when (t > now) $ writeIORef (netClock net) t
            case next of
              Left addr -> mapM_ drivenTick (Map.lookup addr nodes)
              Right (to, from, bytes) -> do
                modifyIORef' (netWire net) (drop 1)
                mapM_ (\driven -> drivenInput driven (Node.Datagram from bytes)) (Map.lookup to nodes)
            go
          _ -> writeIORef (netClock net) end
  go

-- | Connect two friends. The network has two more nodes.
friends :: IO (Net, Tox, Tox)
friends = do
  net <- newNet
  alice <- node net 1
  bob <- node net 2
  rest <- mapM (node net) [3, 4]
  let toxes = alice : bob : rest
  forM_ (zip [1 ..] toxes) $ \(n, tox) -> forM_ (zip [1 ..] toxes) $ \(m, other) ->
    unless (n == (m :: Int)) $ bootstrap tox (NodeInfo UDP (at m) (selfDhtId other))
  void (friendAddNoRequest alice (selfPublicKey bob))
  void (friendAddNoRequest bob (selfPublicKey alice))
  pass net (Time.seconds 60)
  return (net, alice, bob)

newNet :: IO Net
newNet = Net <$> newIORef (Time.fromSeconds 1000) <*> newIORef [] <*> newIORef Map.empty

eventsOf :: Net -> Int -> IO [Event]
eventsOf net n = readIORef (netNodes net) >>= maybe (return []) drivenEvents . Map.lookup (at n)

spec :: Spec
spec = describe "a driven instance" $ do
  it "finds a friend and gets its message, in a network and a time that the test makes up" $ do
    (net, alice, bob) <- friends
    sent <- friendSendMessage alice (selfPublicKey bob) MessageNormal "hello"
    pass net (Time.seconds 2)
    got <- eventsOf net 2
    (sent, [ message | FriendMessage _ _ message <- got ]) `shouldBe` (Right 1, ["hello"])

  it "forgets an invite when it deletes the friend" $ do
    (net, alice, bob) <- friends
    let a = selfPublicKey alice
        b = selfPublicKey bob
        members deletes = do
          Just g <- groupNew alice True "group" "Alice"
          _ <- groupInviteFriend alice g b
          pass net (Time.seconds 1)
          invites <- eventsOf net 2
          when deletes $ friendDelete alice b >> void (friendAddNoRequest alice b)
          accepted <- sequence [ groupInviteAccept bob a invite "Bob" "" | GroupInvite _ invite _ <- invites ]
          pass net (Time.seconds 5)
          (,) (length accepted) . length <$> groupPeers alice g
    mapM members [False, True] `shouldReturn` [(1, 1), (1, 0)]

  it "keeps the parts of its save data that it doesn't know" $ do
    net <- newNet
    P.SaveData sections <- LBS.fromStrict <$> (node net 1 >>= saveData) >>= evaluate . Binary.decode
    let later = P.SectionUnknown 99 "from a newer version"
        file = LBS.toStrict (Binary.encode (P.SaveData (later : sections)))
    P.SaveData again <- LBS.fromStrict <$> (nodeWith net 2 (ToxSave file) >>= saveData) >>= evaluate . Binary.decode
    filter (== later) again `shouldBe` [later]

  it "keeps the nodes of its save data while it is offline" $ do
    net <- newNet
    other <- node net 3
    P.SaveData sections <- LBS.fromStrict <$> (node net 1 >>= saveData) >>= evaluate . Binary.decode
    let nodes = P.SectionDHT (DHT [DhtSectionNodes (Nodes [NodeInfo UDP (at 9) (selfDhtId other)])])
        file = LBS.toStrict (Binary.encode (P.SaveData [ case s of { P.SectionDHT _ -> nodes; _ -> s } | s <- sections ]))
    tox <- nodeWith net 2 (ToxSave file)
    pass net (Time.seconds 300)
    P.SaveData again <- LBS.fromStrict <$> saveData tox >>= evaluate . Binary.decode
    [ s | s@(P.SectionDHT _) <- again ] `shouldBe` [nodes]

  -- The first file has no groups. Bob is already in the group when he restores the
  -- last one.
  it "saves a single group as a profile that has nothing else in it" $ do
    net <- newNet
    alice <- node net 1
    bob <- node net 2
    Just g <- groupNew alice True "group" "Alice"
    Just saved <- groupSave alice g
    let P.SaveData sections = Binary.decode (LBS.fromStrict saved)
        file = LBS.toStrict . Binary.encode . P.SaveData
        isGroups = \case { P.SectionGroups _ -> True; _ -> False }
    [ (isGroups s, s == P.SectionEOF) | s <- sections ] `shouldBe` [(True, False), (False, False), (False, True)]
    mapM (groupRestore bob) [file (filter (not . isGroups) sections), saved, saved] `shouldReturn` [Nothing, Just 0, Nothing]
    groupName bob 0 `shouldReturn` Just "group"
