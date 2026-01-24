{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE StrictData                 #-}
module Tox.Onion.OperationSpec (spec) where

import           Test.Hspec

import           Control.Arrow                      ((&&&))
import           Control.Monad                      (replicateM)
import           Control.Monad.State                (MonadState, gets, modify)
import           Data.Binary                        (encode)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromJust)
import           Data.Word                          (Word64)

import           Tox.Core.Log                       (MonadLog)
import qualified Tox.Core.Schedule                  as Schedule
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Timed                     (Timed)
import qualified Tox.Crypto.Core.Box                as Box
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import           Tox.Crypto.Core.Key                (PublicKey)
import           Tox.Crypto.Core.Keyed              (Keyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes)
import qualified Tox.Crypto.Core.Nonce              as Nonce
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import           Tox.Network.Core.Networked         (NetworkAction (..),
                                                     Networked)
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TestStack         (TestStack, runTestStack)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Onion.Operation
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Onion.Tunnel                   as Tunnel

data TestNode = TestNode
  { tnOnion   :: OnionState
  , tnDhtKeys :: KeyPair
  }

newtype TestOnionNodeMonad a = TestOnionNodeMonad
  { unTestOnionNodeMonad :: TestStack TestNode a
  } deriving (Functor, Applicative, Monad, MonadState TestNode, Timed, MonadRandomBytes, Keyed, Networked, MonadLog)

instance OnionNodeMonad TestOnionNodeMonad where
  getOnionState = gets tnOnion
  putOnionState s = modify $ \t -> t { tnOnion = s }
  getDhtKeyPair = gets tnDhtKeys
  getCloseNodes _ _ = return []
  getCloseNodesFor _ _ _ = return []

runNode :: TestNode -> TestOnionNodeMonad a -> (a, TestNode, [(SocketAddress, BS.ByteString)])
runNode = runNodeAt 1000

runNodeAt :: Integer -> TestNode -> TestOnionNodeMonad a -> (a, TestNode, [(SocketAddress, BS.ByteString)])
runNodeAt seconds node m =
  let (a, node', actions) = runTestStack 42 (Time.fromSeconds seconds) node (unTestOnionNodeMonad m)
  in (a, node', [ (address to, LBS.toStrict $ encode pkt) | SendPacket to pkt <- actions ])

newNode :: IO TestNode
newNode = do
  real <- KeyPair.newKeyPair
  dht <- KeyPair.newKeyPair
  onion <- initState real
  return $ TestNode onion dht

-- | Mark the test node as announced and online. An announce node answers
-- queries and has stored the node beyond the online threshold.
connected :: TestNode -> TestNode
connected node = node { tnOnion = onion { onionConnected = connectedRuns, selfNodes = Map.singleton key storing } }
  where
    onion = tnOnion node
    key = KeyPair.publicKey (ourRealKeys onion)
    storing = (newOnionNode (NodeInfo UDP lastRelay key)) { onStatus = StoresUs, onAnswered = True }

lastRelay :: SocketAddress
lastRelay = SocketAddress (IPv4 0x0100007f) 33445

-- | Simulate a client announcement.
announceTo :: TestNode -> KeyPair -> PublicKey -> PublicKey -> PublicKey -> BS.ByteString
           -> IO (RPC.AnnounceResponsePayload, TestNode)
announceTo node sender pingId searchKey dataPk ret = do
  nonce <- Nonce.newNonce
  let shared = fromJust $ CombinedKey.precompute (KeyPair.secretKey sender) (KeyPair.publicKey $ tnDhtKeys node)
      payload = RPC.AnnounceRequestPayload pingId searchKey dataPk 7
      request = RPC.AnnounceRequest nonce (KeyPair.publicKey sender) (Box.encrypt shared nonce (Box.encode payload))
      ((), node', sent) = runNode node $ handleAnnounceRequest lastRelay (LBS.toStrict (encode request) <> ret)
  case sent of
    [(to, bytes)] | to == lastRelay, Just (0x8c, rest) <- BS.uncons bytes
                  , BS.take (Tunnel.returnSize 3) rest == ret
                  , Just (0x84, responseBytes) <- BS.uncons (BS.drop (Tunnel.returnSize 3) rest)
                  , Just response <- Box.decode (Box.PlainText responseBytes)
                  , Just plain <- Box.decrypt shared (RPC.announceResponseNonce response) (RPC.announceResponseEncryptedPayload response)
                  , Just result <- Box.decode plain -> do
      RPC.announceResponseSendbackData response `shouldBe` 7
      return (result, node')
    _ -> expectationFailure ("unexpected response: " ++ show sent) >> fail "unreachable"

-- | Create a friend with one holder and a path to that holder.
heldFriend :: IO (PublicKey, TestNode)
heldFriend = do
  node <- newNode
  [friendPk, holder, dataPk] <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
  hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
  let stored = (newOnionNode (NodeInfo UDP lastRelay holder)) { onStatus = StoresFriend dataPk }
      ((), withFriend, _) = runNode node $ do
        path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
        modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path { Path.pathConfirmed = True }] }
        startFriendSearch friendPk
        modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofNodes = Map.singleton holder stored }) friendPk (onionFriends o) }
  return (friendPk, withFriend)

-- | Send our DHT key to the friend at this time, if it's due.
keySentAt :: PublicKey -> Integer -> TestNode -> TestNode
keySentAt friendPk t node = node'
  where ((), node', _) = runNodeAt t node (zoomOnionPath (Path.markPathConfirmed 1) >> sendDhtPkIfDue friendPk)

lastKeySent :: PublicKey -> TestNode -> Maybe Integer
lastKeySent friendPk node = (`div` 1000000) . fromIntegral . Time.timestampToMicroseconds
  <$> (ofLastDhtPkSent =<< Map.lookup friendPk (onionFriends (tnOnion node)))

groupNodeCount :: Int
groupNodeCount = 2

-- | The requests a group search sends in each second from 1000 to 1600, with
-- 'groupNodeCount' nodes that answer every request.
groupSearchSends :: Bool -> IO [Int]
groupSearchSends searching = do
  node <- newNode
  searchKey <- KeyPair.publicKey <$> KeyPair.newKeyPair
  nodeKeys <- replicateM groupNodeCount (KeyPair.publicKey <$> KeyPair.newKeyPair)
  hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
  let answered k = (newOnionNode (NodeInfo UDP lastRelay k)) { onAnswered = True }
      ((), withGroup, _) = runNodeAt 1000 node $ do
        path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
        modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path { Path.pathConfirmed = True }] }
        addGroupSearch searchKey (BS.replicate 32 1)
        setGroupSearching searchKey searching
        modifyOnion $ \o -> o { onionGroups = Map.adjust (\g -> g { ogNodes = Map.fromList [ (k, answered k) | k <- nodeKeys ] }) searchKey (onionGroups o) }
      step (n, counts) t =
        let ((), n', sent) = runNodeAt t n $ do
              zoomOnionPath $ Path.markPathConfirmed 1
              modifyOnion $ \o -> o { onionGroups = Map.adjust (\g -> g { ogNodes = Map.map (\x -> x { onUnanswered = 0 }) (ogNodes g) }) searchKey (onionGroups o) }
              announce (GroupSearch searchKey)
        in (n', length sent : counts)
  return . reverse . snd $ foldl step (withGroup, []) [1000 .. 1600]

spec :: Spec
spec = do
  describe "DHT public key over the DHT" $
    it "reaches us from a friend in a DHT request packet" $ do
      node <- newNode
      friendReal <- KeyPair.newKeyPair
      friendDht <- KeyPair.newKeyPair
      let ourReal = ourRealKeys (tnOnion node)
          withFriend = node { tnOnion = (tnOnion node) { onionFriends = Map.singleton (KeyPair.publicKey friendReal) friend } }
          friend = initFriend (tnDhtKeys node)
          announcement = BS.singleton 156 <> LBS.toStrict (encode (5 :: Word64)) <> LBS.toStrict (encode $ KeyPair.publicKey friendDht)
      innerNonce <- Nonce.newNonce
      let realShared = fromJust $ CombinedKey.precompute (KeyPair.secretKey friendReal) (KeyPair.publicKey ourReal)
          inner = LBS.toStrict (encode $ KeyPair.publicKey friendReal) <> LBS.toStrict (encode innerNonce)
            <> Box.unCipherText (Box.encrypt realShared innerNonce (Box.PlainText announcement))
          (events, _, _) = runNode withFriend $ handleDhtRequest (KeyPair.publicKey friendDht) inner
      events `shouldBe` [FriendDhtPkFound (KeyPair.publicKey friendReal) (KeyPair.publicKey friendDht) []]

  describe "DHT public key over the onion" $ do
    it "goes out again soon the first few times, in case one is lost" $ do
      (friendPk, withFriend) <- heldFriend
      let times = scanl (flip (keySentAt friendPk)) withFriend [1000, 1006, 1012, 1018, 1030, 1047]
      map (lastKeySent friendPk) (drop 1 times) `shouldBe` map Just [1000, 1006, 1012, 1012, 1012, 1047]

    -- The friend may have forgotten our key while it was offline.
    it "goes out at once when the friend tells its own, but not again and again" $ do
      (friendPk, withFriend) <- heldFriend
      friendDht <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let slow = foldl (flip (keySentAt friendPk)) withFriend [1000, 1006, 1012]
          tellAt t n = keySentAt friendPk t n'
            where (_, n', _) = runNodeAt t n $ handleDhtPk friendPk (LBS.toStrict (encode (fromInteger t :: Word64)) <> LBS.toStrict (encode friendDht))
      map (lastKeySent friendPk) (scanl (flip tellAt) slow [1013, 1018, 1019, 1023]) `shouldBe` map Just [1012, 1012, 1018, 1018, 1023]

    it "does not count a send when no path is available" $ do
      node <- newNode
      friendReal <- KeyPair.newKeyPair
      holder <- KeyPair.newKeyPair
      dataKeys <- KeyPair.newKeyPair
      let friendPk = KeyPair.publicKey friendReal
          stored = (newOnionNode (NodeInfo UDP lastRelay (KeyPair.publicKey holder)))
            { onStatus = StoresFriend (KeyPair.publicKey dataKeys) }
          (res, _, sent) = runNodeAt 1000 node $ do
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofNodes = Map.singleton (KeyPair.publicKey holder) stored }) friendPk (onionFriends o) }
            sendDhtPkIfDue friendPk
            getsOnion $ fmap (\f -> (ofLastDhtPkSent f, ofDhtPkSends f)) . Map.lookup friendPk . onionFriends
      (res, length sent) `shouldBe` (Just (Nothing, 0), 0)

    it "resets for a friend's new data key once per interval, rate-limiting further rotations" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      holder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      data1 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      data2 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      data3 <- KeyPair.publicKey <$> KeyPair.newKeyPair
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let from = NodeInfo UDP lastRelay holder
          ((), afterSend, _) = runNodeAt 1000 node $ do
            path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path] }
            startFriendSearch friendPk
            handleAnnounceResult (Friend friendPk) from 1 (RPC.AnnounceResponsePayload 1 data1 [])
          -- First send at 1001 (past the 200 ms coalesce window).
          ((), sent1, _) = runNodeAt 1001 afterSend $ sendDhtPkIfDue friendPk
          -- Genuinely new data key at 1005 resets the cooldown and enters coalesce.
          (due2, afterData2, _) = runNodeAt 1005 sent1 $ do
            handleAnnounceResult (Friend friendPk) from 1 (RPC.AnnounceResponsePayload 1 data2 [])
            getsOnion $ Schedule.dueBy (FriendDhtKey friendPk) . onionJobs
          -- Send to data2 at 1006, then a third rotation at 1010 must be rate-limited.
          ((), sent2, _) = runNodeAt 1006 afterData2 $ sendDhtPkIfDue friendPk
          (due3, _, _) = runNodeAt 1010 sent2 $ do
            handleAnnounceResult (Friend friendPk) from 1 (RPC.AnnounceResponsePayload 1 data3 [])
            getsOnion $ Schedule.dueBy (FriendDhtKey friendPk) . onionJobs
      due2 `shouldBe` Just (Time.addTime (Time.fromSeconds 1005) dhtPkCoalesce)
      due3 `shouldBe` Just (Time.fromSeconds 1011)

  describe "a friend's turns" $ do
    it "come at their own time, stop while it's online, and come at once when it goes" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let (dues, _, _) = runNodeAt 1000 (connected node) $ do
            startFriendSearch friendPk
            added <- searchDue'
            runDue
            searched <- searchDue'
            setFriendOnline friendPk True
            online <- searchDue'
            setFriendOnline friendPk False
            offline <- searchDue'
            return [added, searched, online, offline]
          searchDue' = getsOnion $ Schedule.dueBy (FriendSearch friendPk) . onionJobs
      dues `shouldBe` map (fmap Time.fromSeconds) [Just 1000, Just 1003, Nothing, Just 1000]

    it "don't count a search that had no path, and wait before trying again" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let near = newOnionNode (NodeInfo UDP lastRelay friendPk)
          ((pings, due), _, _) = runNodeAt 1000 (connected node) $ do
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofNodes = Map.singleton friendPk near }) friendPk (onionFriends o) }
            runDue
            (,) <$> getsOnion (fmap ofPings . Map.lookup friendPk . onionFriends)
                <*> getsOnion (Schedule.dueBy (FriendSearch friendPk) . onionJobs)
      (pings, due) `shouldBe` (Just 0, Just (Time.fromSeconds 1003))

    it "wait until the onion works, then come often again" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let answer = RPC.AnnounceResponsePayload 0 zeroKey []
          state = getsOnion $ \o -> (ofPings <$> Map.lookup friendPk (onionFriends o), Schedule.dueBy (FriendSearch friendPk) (onionJobs o))
          (states, _, _) = runNodeAt 1000 node $ do
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofPings = 40 }) friendPk (onionFriends o) }
            runDue
            away <- state
            handleAnnounceResult Self (NodeInfo UDP lastRelay announceNode) 1 answer
            back <- state
            return (away, back)
      states `shouldBe` ((Just 40, Nothing), (Just 0, Just (Time.fromSeconds 1000)))

    it "come often again once we are announced" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let from = NodeInfo UDP lastRelay announceNode
          pings = getsOnion $ fmap ofPings . Map.lookup friendPk . onionFriends
          slowed = modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofPings = 40 }) friendPk (onionFriends o) }
          (states, _, _) = runNodeAt 1000 node $ do
            startFriendSearch friendPk
            -- The onion works. Nothing stores us yet.
            handleAnnounceResult Self from 1 (RPC.AnnounceResponsePayload 0 zeroKey [])
            slowed
            beforeAnnounce <- pings
            handleAnnounceResult Self from 1 (RPC.AnnounceResponsePayload 2 zeroKey [])
            afterAnnounce <- pings
            return (beforeAnnounce, afterAnnounce)
      states `shouldBe` (Just 40, Just 0)

    it "come often again when the friend sends its DHT key" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      friendDht <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let state = getsOnion $ \o -> (ofPings <$> Map.lookup friendPk (onionFriends o), Schedule.dueBy (FriendSearch friendPk) (onionJobs o))
          (back, _, _) = runNodeAt 1000 (connected node) $ do
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofPings = 40, ofLastPinged = Just (Time.fromSeconds 1000) }) friendPk (onionFriends o) }
            _ <- handleDhtPk friendPk (LBS.toStrict (encode (5 :: Word64)) <> LBS.toStrict (encode friendDht))
            state
      back `shouldBe` (Just 0, Just (Time.fromSeconds 1000))

    it "keep only nodes that answered, and at once ask nearer ones they tell of" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      holder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      told <- replicateM 4 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let answer = RPC.AnnounceResponsePayload 0 zeroKey [ NodeInfo UDP lastRelay k | k <- told ]
          (kept, _, sent) = runNodeAt 1000 node $ do
            path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path] }
            startFriendSearch friendPk
            handleAnnounceResult (Friend friendPk) (NodeInfo UDP lastRelay holder) 1 answer
            getsOnion $ \o -> (Map.keys . ofNodes &&& ofPings) <$> Map.lookup friendPk (onionFriends o)
      (kept, length sent) `shouldBe` (Just ([holder], 0), length told)

    it "coalesces the first DHT key send briefly, then fires at once once enough nodes hold the friend" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      firstHolder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      moreHolders <- replicateM (dhtPkCoalesceNodes - 1) (KeyPair.publicKey <$> KeyPair.newKeyPair)
      dataKeys <- KeyPair.newKeyPair
      let stored = RPC.AnnounceResponsePayload 1 (KeyPair.publicKey dataKeys) []
          dhtKeyDue' = getsOnion $ Schedule.dueBy (FriendDhtKey friendPk) . onionJobs
          (dues, _, _) = runNodeAt 1000 node $ do
            startFriendSearch friendPk
            unstored <- dhtKeyDue'
            handleAnnounceResult (Friend friendPk) (NodeInfo UDP lastRelay firstHolder) 0 stored
            oneHolder <- dhtKeyDue'
            mapM_ (\k -> handleAnnounceResult (Friend friendPk) (NodeInfo UDP lastRelay k) 0 stored) moreHolders
            manyHolders <- dhtKeyDue'
            return (unstored, oneHolder, manyHolders)
      dues `shouldBe` (Nothing, Just (Time.addTime (Time.fromSeconds 1000) dhtPkCoalesce), Just (Time.fromSeconds 1000))

    it "clears stale friend holders when a friend goes offline" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      holder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      dataPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let (res, _, _) = runNodeAt 1000 (connected node) $ do
            startFriendSearch friendPk
            handleAnnounceResult (Friend friendPk) (NodeInfo UDP lastRelay holder) 0 (RPC.AnnounceResponsePayload 1 dataPk [])
            setFriendOnline friendPk True
            setFriendOnline friendPk False
            getsOnion $ fmap (\f -> (friendHolders f, ofLastDhtPkSent f, Map.size (ofNodes f))) . Map.lookup friendPk . onionFriends
      res `shouldBe` Just ([], Nothing, 1)

    it "deduplicates close and pool nodes in withPool" $ do
      ks <- replicateM 4 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let nodes = [ NodeInfo UDP lastRelay k | k <- ks ]
          merged = withPool 12 (take 2 nodes) nodes
      map publicKey merged `shouldBe` ks

    it "counts each initial search burst as one round even with 8 nodes" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      peers <- replicateM maxFriendNodes (KeyPair.publicKey <$> KeyPair.newKeyPair)
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let (pings, _, sent) = runNodeAt 1000 (connected node) $ do
            path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path] }
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust
              (\f -> f { ofNodes = Map.fromList [ (k, (newOnionNode (NodeInfo UDP lastRelay k)) { onAnswered = True }) | k <- peers ] })
              friendPk (onionFriends o) }
            runDue
            getsOnion $ fmap ofPings . Map.lookup friendPk . onionFriends
      (length sent, pings, maybe False newFriend pings) `shouldBe` (maxFriendNodes, Just (maxFriendNodes `div` 2), True)

    it "drops a self-announce node back to the 3 s interval when its path dies" $ do
      node <- newNode
      holder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let t0 = Time.fromSeconds 1000
          stored = (newOnionNode (NodeInfo UDP lastRelay holder))
            { onStatus = StoresUs, onAnswered = True, onPathNum = Just 1, onLastSent = Just t0 }
          (p0, _) = (Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000), ())
          (dues, _, _) = runNodeAt 1000 node $ do
            path <- p0
            let dying = path { Path.pathConfirmed = True, Path.pathTries = 4, Path.pathLastAttempt = Just (Time.fromSeconds 995) }
            modifyOnion $ \o -> o
              { onionPaths = Path.withPaths [dying] []
              , selfNodes = Map.singleton holder stored
              }
            whileAlive <- getsOnion (selfAnnounceDue t0)
            afterDead <- getsOnion (selfAnnounceDue (Time.fromSeconds 1005))
            return (whileAlive, afterDead)
      -- Path dies at 995 + 10 = 1005, before 1000 + 15 = 1015.
      dues `shouldBe` (Just (Time.fromSeconds 1005), Just (Time.fromSeconds 1003))

    it "clears the stale ping ID on path switch and follows up once on the fresh path" $ do
      node <- newNode
      holder <- KeyPair.publicKey <$> KeyPair.newKeyPair
      oldPing <- KeyPair.publicKey <$> KeyPair.newKeyPair
      newPing <- KeyPair.publicKey <$> KeyPair.newKeyPair
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let from = NodeInfo UDP lastRelay holder
          oldNode = (newOnionNode from)
            { onStatus = StoresUs
            , onAnswered = True
            , onPathNum = Just 1
            , onPingId = Just oldPing
            }
          holderInfo = getsOnion $ fmap (\n -> (onPathNum n, onPingId n, onLastSent n, onUnanswered n))
            . Map.lookup holder . selfNodes
          (afterSwitchInfo, switchedNode, sentSwitch) = runNodeAt 1000 node $ do
            -- Path 1 is dead; path 2 is a fresh announce path.
            p2 <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 2 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o
              { onionPaths = Path.withPaths [p2 { Path.pathConfirmed = True }] []
              , selfNodes = Map.singleton holder oldNode
              }
            _ <- sendAnnounceRequest Self oldNode
            holderInfo
          -- First NotStored reply on path 2 triggers one immediate follow-up to holder.
          (afterFirstInfo, afterFirst, _) = runNodeAt 1001 switchedNode $ do
            handleAnnounceResult Self from 2 (RPC.AnnounceResponsePayload 0 newPing [])
            holderInfo
          -- A second NotStored reply on path 2 does not flood.
          (afterSecondInfo, afterSecond, sentSecond) = runNodeAt 1002 afterFirst $ do
            handleAnnounceResult Self from 2 (RPC.AnnounceResponsePayload 0 newPing [])
            holderInfo
          -- A late NotStored reply from old path 1 does not trigger another follow-up either.
          (afterLateInfo, _, sentLate) = runNodeAt 1003 afterSecond $ do
            p1 <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [p1 { Path.pathConfirmed = True }] [] }
            handleAnnounceResult Self from 1 (RPC.AnnounceResponsePayload 0 oldPing [])
            holderInfo
      (afterSwitchInfo, length sentSwitch) `shouldBe` (Just (Just 2, Nothing, Just (Time.fromSeconds 1000), 1), 1)
      afterFirstInfo `shouldBe` Just (Just 2, Just newPing, Just (Time.fromSeconds 1001), 1)
      (afterSecondInfo, length sentSecond) `shouldBe` (Just (Just 2, Just newPing, Just (Time.fromSeconds 1001), 0), 0)
      (afterLateInfo, length sentLate) `shouldBe` (Just (Just 1, Just oldPing, Just (Time.fromSeconds 1001), 0), 0)

    it "wait after a DHT key send that couldn't go, not trying again at once" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      friendDht <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let (due, _, _) = runNodeAt 1000 node $ do
            startFriendSearch friendPk
            modifyOnion $ \o -> o { onionFriends = Map.adjust (\f -> f { ofDhtPk = Just friendDht }) friendPk (onionFriends o) }
            reschedule friendPk
            runDue
            getsOnion $ Schedule.dueBy (FriendDhtKey friendPk) . onionJobs
      due `shouldBe` Just (Time.fromSeconds 1020)

  describe "a group search" $ do
    it "only keeps our announcement stored while the group has peers" $ do
      sends <- groupSearchSends False
      -- Each node at 1000, 1050 and 1100.
      sum (take 101 sends) `shouldBe` 3 * groupNodeCount

    it "asks each node every 3 seconds while the group has no peers" $ do
      sends <- groupSearchSends True
      sum (take 30 sends) `shouldBe` 10 * groupNodeCount

  describe "announce node" $
    it "stores an announcement made with its ping ID and routes data to the announcer" $ do
      node0 <- newNode
      announcer <- KeyPair.newKeyPair
      searcher <- KeyPair.newKeyPair
      dataKeys <- KeyPair.newKeyPair
      let ret = BS.replicate (Tunnel.returnSize 3) 3
          announcerPk = KeyPair.publicKey announcer
          dataPk = KeyPair.publicKey dataKeys

      (first, node1) <- announceTo node0 announcer zeroKey announcerPk dataPk ret
      RPC.announceResponseIsStored first `shouldBe` 0

      (second, node2) <- announceTo node1 announcer (RPC.announceResponsePingId first) announcerPk dataPk ret
      RPC.announceResponseIsStored second `shouldBe` 2

      (search, node3) <- announceTo node2 searcher zeroKey announcerPk zeroKey (BS.replicate (Tunnel.returnSize 3) 4)
      RPC.announceResponseIsStored search `shouldBe` 1
      RPC.announceResponsePingId search `shouldBe` dataPk

      let forwarded = BS.replicate (24 + 32 + 20) 5
          dataRequest = LBS.toStrict (encode announcerPk) <> forwarded <> BS.replicate (Tunnel.returnSize 3) 6
          ((), _, sent) = runNode node3 $ handleDataRequest dataRequest
      sent `shouldBe` [(lastRelay, BS.singleton 0x8c <> ret <> BS.singleton 0x86 <> forwarded)]
