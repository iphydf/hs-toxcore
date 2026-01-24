{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses      #-}
{-# LANGUAGE StrictData                 #-}
module Tox.Onion.OperationSpec (spec) where

import           Test.Hspec

import           Control.Arrow                      ((&&&))
import           Control.Monad                      (replicateM, replicateM_,
                                                     void)
import           Control.Monad.State                (MonadState, gets, modify)
import qualified Crypto.Saltine.Class               as Sodium
import           Data.Binary                        (encode)
import           Data.Bits                          (xor)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (foldl', nub)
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
import           Tox.Network.Core.Traffic           (Purpose (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import           Tox.Onion.Operation
import qualified Tox.Onion.Path                     as Path
import qualified Tox.Onion.PingArray                as PingArray
import qualified Tox.Onion.RPC                      as RPC
import qualified Tox.Onion.Tunnel                   as Tunnel

data TestNode = TestNode
  { tnOnion    :: OnionState
  , tnDhtKeys  :: KeyPair
  , tnUnixTime :: Word64
  , tnNodes    :: [NodeInfo] -- ^ In our DHT.
  , tnRelays   :: [NodeInfo] -- ^ Connected to us.
  }

newtype TestOnionNodeMonad a = TestOnionNodeMonad
  { unTestOnionNodeMonad :: TestStack TestNode a
  } deriving (Functor, Applicative, Monad, MonadState TestNode, Timed, MonadRandomBytes, Keyed, Networked, MonadLog)

instance OnionNodeMonad TestOnionNodeMonad where
  getOnionState = gets tnOnion
  putOnionState s = modify $ \t -> t { tnOnion = s }
  getDhtKeyPair = gets tnDhtKeys
  getUnixTime = gets tnUnixTime
  getCloseNodes _ _ = return []
  getCloseNodesFor _ _ _ = return []
  getPathNodes = gets tnNodes
  getTcpRelays = gets tnRelays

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
  return $ TestNode onion dht 0 [] []

-- | Mark the test node as announced and online. An announce node answers
-- queries and has stored the node beyond the online threshold.
connected :: TestNode -> TestNode
connected node = node { tnOnion = onion { onionConnected = connectedRuns, onionWorked = True, onionAnnounced = True, selfNodes = Map.singleton key storing } }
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

onFriend :: PublicKey -> (OnionFriend -> OnionFriend) -> TestOnionNodeMonad ()
onFriend friendPk f = modifyOnion $ \o -> o { onionFriends = Map.adjust f friendPk (onionFriends o) }

searchSince, searchDue :: PublicKey -> TestOnionNodeMonad (Maybe Time.Timestamp)
searchSince friendPk = getsOnion $ fmap ofSince . Map.lookup friendPk . onionFriends
searchDue friendPk = getsOnion $ Schedule.dueBy (FriendSearch friendPk) . onionJobs

-- | Start a search at second 1000 with a path. Add one node per given time that
-- answered a query from that time.
searchWith :: [Integer] -> IO (PublicKey, TestNode)
searchWith asked = do
  node <- newNode
  friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
  peers <- mapM (const (KeyPair.publicKey <$> KeyPair.newKeyPair)) asked
  hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
  let ((), searching, _) = runNodeAt 1000 (connected node) $ do
        path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 100000)
        modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path { Path.pathConfirmed = True }] }
        startFriendSearch friendPk
        onFriend friendPk $ \f -> f { ofNodes = Map.fromList
          [ (k, (newOnionNode (NodeInfo UDP lastRelay k)) { onAnswered = True, onLastSent = Just (Time.fromSeconds t) }) | (k, t) <- zip peers asked ] }
        reschedule friendPk
  return (friendPk, searching)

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
        addGroupSearch searchKey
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
          friend = initFriend (Time.fromSeconds 1000) (tnDhtKeys node) 0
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

    it "reaches a friend who heard our old key before our computer restarted" $ do
      [us, friend] <- replicateM 2 newNode
      newDht <- KeyPair.newKeyPair
      let ourPk = KeyPair.publicKey (ourRealKeys (tnOnion us))
          ((), searching, _) = runNode friend $ startFriendSearch ourPk
          told node (uptime, unix, dht) = node'
            where
              (bytes, _, _) = runNodeAt uptime us { tnDhtKeys = dht, tnUnixTime = unix } (dhtPkData Nothing)
              (_, node', _) = runNode node $ handleDhtPk ourPk (BS.drop 1 bytes)
          known node = ofDhtPk =<< Map.lookup ourPk (onionFriends (tnOnion node))
      map known (scanl told searching [(100000, 1700000000, tnDhtKeys us), (10, 1700000060, newDht)])
        `shouldBe` [Nothing, Just (KeyPair.publicKey (tnDhtKeys us)), Just (KeyPair.publicKey newDht)]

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

    it "wait before trying again when there was no path" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let near = newOnionNode (NodeInfo UDP lastRelay friendPk)
          (due, _, _) = runNodeAt 1000 (connected node) $ do
            startFriendSearch friendPk
            onFriend friendPk $ \f -> f { ofNodes = Map.singleton friendPk near }
            runDue
            searchDue friendPk
      due `shouldBe` Just (Time.fromSeconds 1003)

    it "wait until the onion works, then come often again" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let (_, searching, _) = runNodeAt 500 node (startFriendSearch friendPk)
          state = (,) <$> searchSince friendPk <*> searchDue friendPk
          (states, _, _) = runNodeAt 1000 searching $ do
            runDue
            away <- state
            handleAnnounceResult Self (NodeInfo UDP lastRelay announceNode) 1 (RPC.AnnounceResponsePayload 0 zeroKey [])
            back <- state
            return (away, back)
      states `shouldBe` ((Just (Time.fromSeconds 500), Nothing), (Just (Time.fromSeconds 1000), Just (Time.fromSeconds 1000)))

    it "come often again once we are announced" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let answered status = handleAnnounceResult Self (NodeInfo UDP lastRelay announceNode) 1 (RPC.AnnounceResponsePayload status zeroKey [])
          -- The onion works. Nothing stores us yet.
          (_, working, _) = runNodeAt 500 node $ startFriendSearch friendPk >> answered 0
          (since, _, _) = runNodeAt 510 working $ (,) <$> (answered 0 >> searchSince friendPk) <*> (answered 2 >> searchSince friendPk)
      since `shouldBe` (Just (Time.fromSeconds 500), Just (Time.fromSeconds 510))

    it "come often again when the friend sends its DHT key" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      friendDht <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let (_, searching, _) = runNodeAt 500 (connected node) (startFriendSearch friendPk)
          (back, _, _) = runNodeAt 1000 searching $ do
            _ <- handleDhtPk friendPk (LBS.toStrict (encode (5 :: Word64)) <> LBS.toStrict (encode friendDht))
            (,) <$> searchSince friendPk <*> searchDue friendPk
      back `shouldBe` (Just (Time.fromSeconds 1000), Just (Time.fromSeconds 1000))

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
            getsOnion $ \o -> (Map.keys . ofNodes &&& Map.size . ofAsked) <$> Map.lookup friendPk (onionFriends o)
      (kept, length sent) `shouldBe` (Just ([holder], length told), length told)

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

    it "repeat what stays without an answer, up to 3 times" $ do
      (friendPk, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      silent <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let ((), asking, _) = runNodeAt 1000 searching $ do
            -- Make room for the silent node.
            onFriend friendPk $ \f -> f { ofNodes = Map.fromList . drop 1 $ Map.toList (ofNodes f) }
            void $ askOther friendPk (NodeInfo UDP lastRelay silent)
          tries (n, seen) t = (n', seen ++ [ t | count == Just (length seen + 2) ])
            where (count, n', _) = runNodeAt t n $ runDue >> getsOnion (fmap onUnanswered . (Map.lookup silent . ofAsked =<<) . Map.lookup friendPk . onionFriends)
      snd (foldl tries (asking, []) [1001 .. 1060]) `shouldBe` [1003, 1006]

    it "go to the nodes that answered in turn, and get rarer" $ do
      (friendPk, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      let turn (n, asked) t = (n', asked ++ [ (t, k) | (k, x) <- Map.toList nodes, onLastSent x == Just (Time.fromSeconds t) ])
            where (nodes, n', _) = runNodeAt t n $ do
                    zoomOnionPath $ Path.markPathConfirmed 1
                    onFriend friendPk $ \f -> f { ofNodes = Map.map (\x -> x { onUnanswered = 0 }) (ofNodes f) }
                    runDue
                    getsOnion $ maybe Map.empty ofNodes . Map.lookup friendPk . onionFriends
          (_, requests) = foldl turn (searching, []) $ [1001 .. 1100] ++ [1130, 1160 .. 1000 + 9 * 3600]
          between from to = [ k | (t, k) <- requests, from < t, t <= to ]
      map (length . nub) [take maxFriendNodes (map snd requests), between 1000 1060] `shouldBe` [maxFriendNodes, maxFriendNodes]
      length (between (1000 + 8 * 3600) (1000 + 9 * 3600)) `shouldBe` 24

    it "get rarer with many friends, but go on" $
      map maxSearchWait [1, 100, 200, 600, 5000] `shouldBe` map Time.seconds [150, 150, 300, 900, 900]

    -- Otherwise the nodes near a friend know that it's still us.
    it "use a new key after a minute, and still understand the answers to the old one" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.newKeyPair
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let to = NodeInfo UDP lastRelay (KeyPair.publicKey announceNode)
          searchKey = getsOnion $ fmap (KeyPair.publicKey . ofTempKeys) . Map.lookup friendPk . onionFriends
          ask = askOther friendPk to >> searchKey
          (first, asked, _) = runNodeAt 1000 node $ do
            path <- Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] 1 (Time.fromSeconds 2000)
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [path] }
            startFriendSearch friendPk
            ask
          (second, askedAgain, _) = runNodeAt 1059 asked ask
          (third, renewed, _) = runNodeAt 1061 askedAgain ask
      [first == second, second == third] `shouldBe` [True, False]
      -- The answer to the request from second 1059.
      nonce <- Nonce.newNonce
      let sendbackId = head [ i | (i, sent, _) <- Map.elems (PingArray.paEntries (sendbacks (tnOnion renewed))), sent == Time.fromSeconds 1059 ]
          shared = fromJust $ CombinedKey.precompute (KeyPair.secretKey announceNode) (fromJust second)
          answer = RPC.AnnounceResponse sendbackId nonce (Box.encrypt shared nonce (Box.encode (RPC.AnnounceResponsePayload 0 zeroKey [])))
          (nodes, _, _) = runNodeAt 1062 renewed $ do
            handleAnnounceResponse (LBS.toStrict (encode answer))
            getsOnion $ fmap (Map.keys . ofNodes) . Map.lookup friendPk . onionFriends
      nodes `shouldBe` Just [publicKey to]

    -- Somebody who runs the nodes near our key and watches the keys of others would see
    -- who our friends are.
    it "don't come often again because announce nodes say so, only after we were offline" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      announceNode <- KeyPair.publicKey <$> KeyPair.newKeyPair
      let answered status = handleAnnounceResult Self (NodeInfo UDP lastRelay announceNode) 1 (RPC.AnnounceResponsePayload status zeroKey [])
          since t n m = let (a, n', _) = runNodeAt t n (m >> searchSince friendPk) in (a, n')
          (first, announced) = since 500 node $ startFriendSearch friendPk >> answered 2
          (lied, stored) = since 1000 announced $ answered 0 >> answered 2
          -- It doesn't answer for a while.
          silent n = n { onUnanswered = maxUnansweredRequests, onLastSent = Just (Time.fromSeconds 1000) }
          (paused, answering') = since 1050 stored $ modifyOnion (\o -> o { selfNodes = Map.map silent (selfNodes o) }) >> answered 2
          -- There are no nodes, so we're offline.
          (_, offline) = since 1100 answering' $ replicateM (2 * connectedRuns) doOnion
          (back, _) = since 1200 offline $ answered 2
      [first, lied, paused, back] `shouldBe` map (Just . Time.fromSeconds) [500, 500, 500, 1200]

    it "ignore old answers when we add a friend again" $ do
      (friendPk, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      let waiting = getsOnion $ length . PingArray.paEntries . sendbacks
          (counts, _, _) = runNodeAt 1010 searching $ (,) <$> (runDue >> waiting) <*> (removeFriend friendPk >> startFriendSearch friendPk >> waiting)
      counts `shouldBe` (1, 0)

    -- Nobody answers a packet for a friend, so this doesn't mean that the first hop is gone.
    it "keep their first hop when we send our DHT key" $ do
      node <- newNode
      friendPk <- KeyPair.publicKey <$> KeyPair.newKeyPair
      [holder, dataPk] <- replicateM 2 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      hops <- replicateM 3 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let to = NodeInfo UDP lastRelay holder
          ((), told, sent) = runNodeAt 1000 node $ do
            -- Both paths start at the same node.
            paths <- sequence [ Path.createPath [ NodeInfo UDP lastRelay k | k <- hops ] num (Time.fromSeconds 2000) | num <- [6, 9] ]
            modifyOnion $ \o -> o { onionPaths = Path.withPaths [] [ path { Path.pathConfirmed = True } | path <- paths ] }
            replicateM_ 10 $ sendOnionData DhtKeyByOnion 0 friendPk to dataPk (BS.singleton 1)
          (path, _, _) = runNodeAt 1005 told $ selectPathFor (Path.Searching 0) to Nothing
      (length sent, map publicKey . take 1 . Path.pathNodes <$> path) `shouldBe` (10, Just (take 1 hops))

    it "go on after the onion didn't work for a while" $ do
      (_, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      let setAnswering yes = modifyOnion $ \o -> o { selfNodes = Map.map (\n -> n { onAnswered = yes }) (selfNodes o) }
          step (n, sends) (t, works) = let ((), n', sent) = runNodeAt t n $ setAnswering works >> runDue in (n', sends ++ [ t | not (null sent) ])
          (_, times) = foldl step (searching, []) $ [ (t, False) | t <- [1010 .. 1100] ] ++ [ (t, True) | t <- [1101 .. 1200] ]
      (null (filter (<= 1100) times), null times) `shouldBe` (True, False)

    it "still go to the nodes that answered while nearer ones stay silent" $ do
      (friendPk, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      let bytes = Sodium.encode friendPk
          nearer = [ NodeInfo UDP lastRelay . fromJust . Sodium.decode $ BS.init bytes <> BS.singleton (BS.last bytes `xor` i) | i <- [1 .. fromIntegral maxFriendNodes] ]
          (_, asking, _) = runNodeAt 1001 searching $ mapM_ (askOther friendPk) nearer
          (_, _, sent) = runNodeAt 1002 asking runDue
      length sent `shouldBe` 1

    it "lead to the friend when only one of 8 nodes stores them" $ do
      (friendPk, searching) <- searchWith [1000 | _ <- [1 .. maxFriendNodes]]
      let holds f = f { ofNodes = Map.updateMin (\n -> Just n { onStatus = StoresFriend friendPk }) (ofNodes f) }
          (sent, _, _) = runNodeAt 1001 searching $ onFriend friendPk holds >> sendToFriend DhtKeyByOnion friendPk (BS.singleton 1)
      sent `shouldBe` 1

    it "announces less often to nodes that store us, until one forgets us" $ do
      node <- newNode
      [near, other] <- replicateM 2 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let answered key status = handleAnnounceResult Self (NodeInfo UDP lastRelay key) 1 (RPC.AnnounceResponsePayload status zeroKey [])
          states = scanl (\n (t, m) -> let ((), n', _) = runNodeAt t n m in n') node
            [ (1000, answered near 2 >> answered other 2)
            , (1080, answered near 2 >> answered other 2)
            , (1095, answered near 2 >> answered other 2)
            , (1150, answered other 0)
            ]
          intervalOf n = onInterval . (Map.! near) . selfNodes $ tnOnion n
      map ((`elem` announceIntervalsStable) . intervalOf) (drop 1 states) `shouldBe` [False, False, True, False]
      map intervalOf [states !! 1, states !! 4] `shouldBe` replicate 2 announceIntervalStored
      -- It didn't answer, so we don't wait for a minute.
      storedInterval ((selfNodes (tnOnion (states !! 3)) Map.! near) { onUnanswered = 1 }) `shouldBe` announceIntervalStored

    it "go out less and less often while none of our paths works" $ do
      node <- newNode
      keys <- replicateM 4 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let nodes = [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 ..] keys ]
          second (known, sent) t = (known', sent <> [ t | _ <- packets ])
            where (_, known', packets) = runNodeAt t known (doOnion >> runDue)
          (_, times) = foldl second (node { tnNodes = nodes }, []) [1000 .. 1600]
          sentIn from to = length [ t | t <- times, t >= from, t < to ]
      (sentIn 1000 1012, sentIn 1500 1560) `shouldBe` (16, 16)

    -- Our relays know our address.
    it "go to other nodes than our relays while we look for a path, and need few unknown ones" $ do
      node <- newNode
      keys <- replicateM 16 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let nodes = [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 ..] keys ]
          look count = (length . nub $ map sbNode sent, map (length . unknownOf) sent, filter isRelay (map sbNode sent))
            where
              isRelay = (`elem` take count keys) . publicKey
              (_, known, _) = runNode node { tnRelays = [ relay { protocol = TCP } | relay <- take count nodes ] } $ do
                modifyOnion $ \o -> o { onionTcpOnly = True, bootstrapNodes = nodes }
                doOnion >> runDue
              onion = tnOnion known
              sent = [ request | (_, _, request) <- Map.elems (PingArray.paEntries (sendbacks onion)) ]
              pathOf request = [ hop | path <- Map.elems (Path.announcePaths (onionPaths onion)), Path.pathNum path == sbPathNum request, hop <- Path.pathNodes path ]
              unknownOf request = nub [ publicKey hop | hop <- sbNode request : pathOf request, not (isRelay hop) ]
      map look [1, 2, 4] `shouldBe` [ (6, replicate 6 count, []) | count <- [2, 1, 1] ]

    it "only go through nodes that worked once we know three of them" $ do
      node <- newNode
      keys <- replicateM 6 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let (worked, unknown) = splitAt 3 keys
          at' = NodeInfo UDP lastRelay
          through count = map publicKey . snd . fst3 . runNode node $ do
            modifyOnion $ \o -> o { pathNodes = map at' (take count worked), bootstrapNodes = map at' keys }
            hops
          fst3 (a, _, _) = a
      through 3 `shouldMatchList` worked
      through 2 `shouldMatchList` (worked ++ unknown)

    it "go through all nodes again when nobody answers" $ do
      node <- connected <$> newNode
      keys <- replicateM 8 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let nodes = [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 ..] keys ]
          (working, unknown) = splitAt 4 nodes
          near = Map.fromList [ (publicKey n, (newOnionNode n) { onAnswered = True }) | n <- take 6 nodes ]
          start = node { tnNodes = take 1 working, tnOnion = (tnOnion node) { selfNodes = near, pathNodes = drop 1 working, bootstrapNodes = unknown } }
          run known t = known' where (_, known', _) = runNodeAt t known (doOnion >> runDue)
          through t = used where ((_, used), _, _) = runNodeAt t (foldl' run start [1000 .. t]) hops
      through 1009 `shouldMatchList` working
      through 1014 `shouldMatchList` nodes

    -- Nodes behind a router only answer nodes that they know.
    it "work although nodes that we only heard of don't answer" $ do
      node <- connected <$> newNode
      keys <- replicateM 11 (KeyPair.publicKey <$> KeyPair.newKeyPair)
      let nodes = [ NodeInfo UDP (SocketAddress (IPv4 host) 33445) key | (host, key) <- zip [1 ..] keys ]
          (known, told) = splitAt 3 nodes
          onion = tnOnion node
          start = node { tnNodes = known, tnOnion = onion { selfNodes = Map.union (selfNodes onion) $ Map.fromList [ (publicKey n, newOnionNode n) | n <- told ] } }
          run now t = now' where (_, now', _) = runNodeAt t now (doOnion >> runDue)
      map (hasPath . tnOnion . foldl' run start) [[1000 .. 1002], [1000 .. 1020]] `shouldBe` [True, True]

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
