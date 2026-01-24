In order to announce itself using onion announce packets toxcore first takes
DHT peers, picks random ones and builds onion paths with them by saving 3
nodes, calling it a path, generating some keypairs for encrypting the onion
packets and using them to send onion packets.  If the peer is only connected
with TCP, the initial nodes will be bootstrap nodes and connected TCP relays
(for the first peer in the path).  Once the peer is connected to the onion he
can fill up his list of known peers with peers sent in announce responses if
needed.

The DHT peers for paths should come from all over the network. Good ones are those
found in searches for random keys, and those furthest from us. Anybody who knows our
DHT public key can run nodes close to it. If one person runs all nodes of a path, they
can link our IP address to our real public key. The peers of a path should also be on
different hosts, and a path must not start at the peer that gets the packet. We only
use peers in our own network if we can't reach any others. Then we only use these,
because the others can't answer us.

We need 3 different peers for a path. A network can be smaller than that, for example a
home without internet. If we don't find more peers for 5 seconds, we use a peer more than
once in a path, like toxcore. Then the peer can link our address to us.

Onion paths have different timeouts depending on whether the path is confirmed
or unconfirmed.  Unconfirmed paths (paths that core has never received any
responses from) have a timeout of 4 seconds with 2 tries before they are deemed
non working.  This is because, due to network conditions, there may be a large
number of newly created paths that do not work and so trying them a lot would
make finding a working path take much longer.  The timeout for a confirmed path
(from which a response was received) is 10 seconds with 4 tries without a
response.  A confirmed path has a maximum lifetime of 1200 seconds to make
possible deanonimization attacks more difficult.

Until one of our paths works, we keep the last 48 that we tried for announcing.  On a slow
connection, an answer can take longer than the next requests.  It still finds its path.

Toxcore saves a maximum of 12 paths: 6 paths are reserved for announcing
ourselves and 6 others are used to search for friends.  This may not be the
safest way (some nodes may be able to associate friends together) however it is
much more performant than having different paths for each friend.  The main
benefit is that the announcing and searching are done with different paths,
which makes it difficult to know that peer with real public key X is friends
with Y and Z.  More research is needed to find the best way to do this.  At
first toxcore did have different paths for each friend, however, that meant
that each friend path was almost never used (and checked).  When using a low
amount of paths for searching there is less resources needed to find good
paths.  6 paths are used because 4 was too low and caused some performance
issues because it took longer to find some good paths at the beginning because
only 4 could be tried at a time.  A too high number meanwhile would mean each
path is used (and tested) less.  The reason why the numbers are the same for
both types of paths is for code simplification purposes.

Only the first node of a path sees our IP address.  If it works together with the
node that gets the packet, they can link our address to us or to the friend we
search for.  With new first nodes for every path, we would pick a bad one sooner or
later.  So unlike toxcore, we choose 3 and keep them until they stop answering.  All
searches for a friend start at the same one, so a bad one can only learn about a
third of our friends.  At the start, we may only know one node that we can use. We
replace the copies of it as soon as we know others.  After we were offline, we choose new ones.  Nobody can
recognise us by them in another network.

\begin{code}
{-# LANGUAGE DeriveGeneric         #-}
{-# LANGUAGE FlexibleContexts      #-}
{-# LANGUAGE LambdaCase            #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE RecordWildCards       #-}
{-# LANGUAGE StrictData            #-}
module Tox.Onion.Path where

import           Control.Monad                      (mfilter, replicateM, when)
import           Control.Monad.State                (MonadState, gets, modify)
import qualified Data.ByteString                    as BS
import           Data.Function                      (on)
import           Data.List                          (find, nub, nubBy,
                                                     partition)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (fromMaybe, isNothing,
                                                     listToMaybe,
                                                     maybeToList)
import           Data.Word                          (Word32)
import           GHC.Generics                       (Generic)
import           Test.QuickCheck.Arbitrary          (Arbitrary (..))

import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed, askTime)
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Key                (Nonce, PublicKey)
import qualified Tox.Crypto.Core.Keyed              as Keyed
import           Tox.Crypto.Core.Keyed              (Keyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import qualified Tox.Crypto.Core.MonadRandomBytes   as MonadRandomBytes (uniformSafe)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes,
                                                     newKeyPair, uniform)
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo)
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (TCP))
import qualified Tox.Onion.Tunnel                   as Tunnel


{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}


class (MonadState OnionPathState m, Timed m, MonadRandomBytes m, Keyed m) => OnionPathMonad m


-- | Number of paths for each kind of request, and of those that we keep until one works.
maxPaths, maxTriedPaths :: Int
maxPaths = 6
maxTriedPaths = 48

pathLength :: Int
pathLength = 3

pathLifetime :: TimeDiff
pathLifetime = Time.seconds 1200

-- | We keep this many first hops. If one stops working, we can use the others.
firstHopCount :: Int
firstHopCount = 3

-- | A first hop is silent if it doesn't answer this many packets.
maxFirstHopTries :: Int
maxFirstHopTries = 4

unconfirmedPathTimeout :: TimeDiff
unconfirmedPathTimeout = Time.seconds 4

confirmedPathTimeout :: TimeDiff
confirmedPathTimeout = Time.seconds 10


data OnionPath = OnionPath
  { pathNodes       :: [NodeInfo] -- Exactly 3 nodes
  , pathKeys        :: [KeyPair]  -- Temporary keypairs for each hop
  , pathConfirmed   :: Bool
  , pathTries       :: Int
  , pathExpires     :: Timestamp
  , pathLastAttempt :: Maybe Timestamp
  , pathNum         :: Word32
  }
  deriving (Eq, Show, Read, Generic)

instance Arbitrary OnionPath where
  arbitrary = OnionPath <$> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary
    <*> arbitrary <*> arbitrary <*> arbitrary


maxPathTries :: OnionPath -> Int
maxPathTries p = if pathConfirmed p then 4 else 2

pathTimeout :: OnionPath -> TimeDiff
pathTimeout p = if pathConfirmed p then confirmedPathTimeout else unconfirmedPathTimeout

isPathAlive :: Timestamp -> OnionPath -> Bool
isPathAlive now path =
  pathExpires path > now &&
  case pathLastAttempt path of
    Nothing -> True
    Just lastTime ->
      now `Time.diffTime` lastTime < pathTimeout path || pathTries path < maxPathTries path

-- | When the path will time out if no response arrives first.
pathTimeoutAt :: OnionPath -> Timestamp
pathTimeoutAt path = case pathLastAttempt path of
  Just lastTime | pathTries path >= maxPathTries path ->
    min (pathExpires path) (Time.addTime lastTime (pathTimeout path))
  _ -> pathExpires path

-- | Whether a path is alive and its first hop matches the current transport.
isPathUsable :: Timestamp -> Bool -> [NodeInfo] -> OnionPath -> Bool
isPathUsable now tcpOnly relays p =
  isPathAlive now p && maybe False (canStartAt tcpOnly relays) (listToMaybe (pathNodes p))

canStartAt :: Bool -> [NodeInfo] -> NodeInfo -> Bool
canStartAt tcpOnly relays node
  | NodeInfo.protocol node == TCP = any (sameKey node) relays
  | otherwise                     = not tcpOnly

-- | The node that our paths start at.
data FirstHop = FirstHop
  { hopNode       :: NodeInfo
  , hopUnanswered :: [(Timestamp, Word32)]
    -- ^ When we sent a request since its last answer, and on which path. At most
    -- 'maxFirstHopTries' for each path.
  } deriving (Eq, Show, Read, Generic)

instance Arbitrary FirstHop where
  arbitrary = FirstHop <$> arbitrary <*> arbitrary

-- | It had time to answer, but didn't on two different paths. One silent path isn't
-- enough: a later node on it could make us choose a new first hop until we get a bad
-- one.
isSilent :: Timestamp -> FirstHop -> Bool
isSilent now hop = length late >= maxFirstHopTries && length (nub (map snd late)) >= 2
  where late = [ use | use@(t, _) <- hopUnanswered hop, Time.addTime t unconfirmedPathTimeout <= now ]

-- | What a path is for.
data PathUse
  = Announcing
  | Trying [NodeInfo] -- ^ The same, but on a new path through some of these nodes.
  | Searching Int -- ^ With the number of our first hop for this friend or group.
  deriving (Eq, Show)

data OnionPathState = OnionPathState
  { announcePaths :: Map Int OnionPath
  , searchPaths   :: Map Int OnionPath
  , lastPathNum   :: Word32
  , firstHops     :: Map Int FirstHop -- ^ See 'hopOf'.
  , mayRepeat     :: Bool -- ^ There aren't enough nodes for a path without using one again.
  }
  deriving (Eq, Show, Read, Generic)

instance Arbitrary OnionPathState where
  arbitrary = OnionPathState <$> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary

emptyPathState :: OnionPathState
emptyPathState = OnionPathState Map.empty Map.empty 0 Map.empty False

-- | Build a path state from lists of paths, placing each in its slot.
withPaths :: [OnionPath] -> [OnionPath] -> OnionPathState
withPaths ann srch = OnionPathState
  { announcePaths = Map.fromList [ (slotOf (pathNum p), p) | p <- ann ]
  , searchPaths   = Map.fromList [ (slotOf (pathNum p), p) | p <- srch ]
  , lastPathNum   = maximum (0 : map pathNum (ann ++ srch))
  , firstHops     = Map.fromList [ (hopOf (slotOf (pathNum p)), FirstHop n []) | p <- ann ++ srch, n <- take 1 (pathNodes p) ]
  , mayRepeat     = False
  }

slotOf :: Word32 -> Int
slotOf num = fromIntegral num `mod` maxTriedPaths

-- | The number of the first hop for the path in a slot.
hopOf :: Int -> Int
hopOf slot = slot `mod` firstHopCount


createPath :: MonadRandomBytes m => [NodeInfo] -> Word32 -> Timestamp -> m OnionPath
createPath nodes pNum expires = do
  keys <- replicateM pathLength newKeyPair
  return OnionPath
    { pathNodes       = nodes
    , pathKeys        = keys
    , pathConfirmed   = False
    , pathTries       = 0
    , pathExpires     = expires
    , pathLastAttempt = Nothing
    , pathNum         = pNum
    }


-- | Drop expired or timed-out paths from both slot tables.
prunePaths :: OnionPathMonad m => m ()
prunePaths = do
  now <- askTime
  modify $ \OnionPathState{..} -> OnionPathState
    { announcePaths = Map.filter (isPathAlive now) announcePaths
    , searchPaths   = Map.filter (isPathAlive now) searchPaths
    , ..
    }

-- | Return a usable path for sending, reusing a preferred path number when
-- alive or lazily creating one in a random slot.
selectOrCreatePath :: OnionPathMonad m
                   => PathUse
                   -> Bool          -- ^ TCP-only mode (forbid UDP first hops).
                   -> [NodeInfo]    -- ^ Connected TCP relays (to validate TCP first hops).
                   -> [NodeInfo]    -- ^ Candidate first-hop nodes when creating a path.
                   -> [NodeInfo]    -- ^ Candidate nodes for remaining hops.
                   -> PublicKey     -- ^ The destination. A path that starts there would tell it who we are.
                   -> Maybe Word32  -- ^ Preferred path number to reuse if still usable.
                   -> m (Maybe OnionPath)
selectOrCreatePath use tcpOnly relays firstNodes nodes dest mPreferred = do
  now <- askTime
  table <- gets (if isSearch then searchPaths else announcePaths)
  hops <- gets firstHops
  repeats <- gets mayRepeat
  start <- if isTry then gets (slotOf . (+ 1) . lastPathNum) else uniform [0 .. maxPaths - 1]
  let slots = if isTry then maxTriedPaths else maxPaths
      -- With fewer nodes than a path needs, we have to use all of them.
      isApart node = NodeInfo.publicKey node /= dest || repeats
      startsApart p = all isApart (take 1 (pathNodes p))
      -- Once UDP works again, we don't need a relay.
      isWanted node = canStartAt tcpOnly relays node && (NodeInfo.protocol node /= TCP || any ((== TCP) . NodeInfo.protocol) firstNodes)
      hasOthers = any (\node -> not (any (sameKey node . hopNode) hops)) firstNodes
      isCopy n hop = any (sameKey (hopNode hop) . hopNode) (Map.filterWithKey (\other _ -> other < n) hops)
      keeps n hop = not (isSilent now hop) && isWanted (hopNode hop) && not (hasOthers && isCopy n hop)
      firstHop slot = hopNode <$> mfilter (keeps (hopOf slot)) (Map.lookup (hopOf slot) hops)
      startsAtHop p = or (sameKey <$> firstHop (slotOf (pathNum p)) <*> listToMaybe (pathNodes p))
      works p = not isTry && isPathUsable now tcpOnly relays p
      usable p = works p && startsAtHop p
      -- Send both requests of an announcement through the same path. Otherwise, the node
      -- doesn't store us.
      preferred = mPreferred >>= \num ->
        find (\p -> pathNum p == num && works p && startsApart p) (Map.elems table)
      (ours, others) = partition isOurs . filter (all isApart . firstHop) $
        [ (start + i) `mod` slots | i <- [0 .. slots - 1] ]
      isOurs slot = case use of
        Searching n -> hopOf slot == hopOf n
        _           -> True
  case (preferred, ours ++ others) of
    (Just p, _)         -> return (Just p)
    (Nothing, [])       -> return Nothing
    (Nothing, slot : _) ->
      case mfilter usable (Map.lookup slot table) of
        Just p -> return (Just p)
        Nothing -> do
          let starts = maybe (newFirstHops (map hopNode (Map.elems hops)) (filter isApart firstNodes)) pure (firstHop slot)
          different <- pickNodesVia starts nodes
          pNodes <- if null different && repeats then repeatNodes starts nodes else return different
          if null pNodes
            then MonadRandomBytes.uniformSafe [ p | p <- Map.elems table, usable p, startsApart p ]
            else do
              when (isNothing (firstHop slot)) $ modify $ \s ->
                s { firstHops = foldr (\node -> Map.insert (hopOf slot) (FirstHop node [])) (firstHops s) (take 1 pNodes) }
              prev <- gets lastPathNum
              let base = ((prev `div` fromIntegral maxTriedPaths) + 1) * fromIntegral maxTriedPaths
                  pNum = base + fromIntegral slot
              p <- createPath pNodes pNum (now `Time.addTime` pathLifetime)
              modify $ \s -> if isSearch
                then s { searchPaths = Map.insert slot p (searchPaths s), lastPathNum = pNum }
                else s { announcePaths = Map.insert slot p (announcePaths s), lastPathNum = pNum }
              return (Just p)
  where
    (isSearch, isTry) = case use of
      Announcing  -> (False, False)
      Trying _    -> (False, True)
      Searching _ -> (True, False)

-- | We prefer nodes on other hosts than our first hops, including the one that we
-- replace.
newFirstHops :: [NodeInfo] -> [NodeInfo] -> [NodeInfo]
newFirstHops hops nodes = fromMaybe nodes $ find (not . null) [ filter (\node -> not (any (same node) hops)) nodes | same <- [sameHost, sameKey] ]

-- | If it's still in use and alive.
findPath :: OnionPathMonad m => Word32 -> m (Maybe OnionPath)
findPath num = do
  now <- askTime
  gets $ \s -> find (\p -> pathNum p == num && isPathAlive now p)
    (Map.elems (announcePaths s) ++ Map.elems (searchPaths s))

-- | Pure lookup of a live path in the announce table.
findAnnouncePath :: Timestamp -> Word32 -> OnionPathState -> Maybe OnionPath
findAnnouncePath now num s =
  find (\p -> pathNum p == num && isPathAlive now p) (Map.elems (announcePaths s))

modifyPath :: OnionPathMonad m => Word32 -> (OnionPath -> OnionPath) -> m ()
modifyPath num f = modify $ \OnionPathState{..} -> OnionPathState
  { announcePaths = Map.map update announcePaths
  , searchPaths   = Map.map update searchPaths
  , ..
  }
  where
    update p = if pathNum p == num then f p else p

-- | Record a send on the path. Once unanswered uses reach 'maxPathTries', keep
-- 'pathLastAttempt' fixed so the path can actually time out under steady traffic.
markPathUsed :: OnionPathMonad m => Word32 -> m ()
markPathUsed num = do
  now <- askTime
  modifyPath num $ \p -> p
    { pathTries = pathTries p + 1
    , pathLastAttempt = if pathTries p < maxPathTries p then Just now else pathLastAttempt p
    }

-- | Record a request on the path. Nobody answers our data packets, so they don't tell
-- us if the first hop is gone.
expectAnswer :: OnionPathMonad m => Word32 -> m ()
expectAnswer num = do
  now <- askTime
  modifyFirstHop num $ \hop ->
    let tries = length . filter ((== num) . snd) $ hopUnanswered hop
    in if tries < maxFirstHopTries then hop { hopUnanswered = (now, num) : hopUnanswered hop } else hop

markPathConfirmed :: OnionPathMonad m => Word32 -> m ()
markPathConfirmed num = do
  modifyFirstHop num $ \hop -> hop { hopUnanswered = [] }
  modifyPath num $ \p -> p { pathConfirmed = True, pathTries = 0 }

-- | Update the first hop of this path. A late answer can come through an old one.
modifyFirstHop :: OnionPathMonad m => Word32 -> (FirstHop -> FirstHop) -> m ()
modifyFirstHop num f = do
  path <- gets $ \s -> find ((== num) . pathNum) (Map.elems (announcePaths s) ++ Map.elems (searchPaths s))
  let update hop = if any (sameKey (hopNode hop)) (take 1 . pathNodes =<< maybeToList path) then f hop else hop
  modify $ \s -> s { firstHops = Map.adjust update (hopOf (slotOf num)) (firstHops s) }

-- | Choose new first hops for the next paths.
forgetFirstHops :: OnionPathState -> OnionPathState
forgetFirstHops s = s { firstHops = Map.empty }


sameKey, sameAddress, sameHost :: NodeInfo -> NodeInfo -> Bool
sameKey = (==) `on` NodeInfo.publicKey
sameAddress a b = sameKey a b || NodeInfo.address a == NodeInfo.address b
sameHost a b = sameKey a b || SocketAddress.sameHost (NodeInfo.address a) (NodeInfo.address b)

-- | Get distinct nodes that we don't have yet. We prefer different hosts, because one
-- person can run many nodes on a host. The next best are different addresses, because a
-- restarted node has a new key.
apart :: Int -> [NodeInfo] -> [NodeInfo] -> [NodeInfo]
apart count taken nodes = fromMaybe [] $ find ((>= count) . length)
  [ nubBy same $ filter (not . (`any` taken) . same) nodes | same <- [sameHost, sameAddress, sameKey] ]

pickNodes :: MonadRandomBytes m => [NodeInfo] -> m [NodeInfo]
pickNodes nodes = pickNodesVia nodes nodes

-- | Pick a first node from the first list and 2 more distinct nodes.
pickNodesVia :: MonadRandomBytes m => [NodeInfo] -> [NodeInfo] -> m [NodeInfo]
pickNodesVia firstNodes nodes =
  MonadRandomBytes.uniformSafe (if null spread then firstNodes else spread) >>= maybe (return []) (\first ->
    go (pathLength - 1) [first] (apart (pathLength - 1) [first] nodes))
  where
    spread = apart pathLength [] firstNodes
    go 0 picked _ = return (reverse picked)
    go n picked candidates = MonadRandomBytes.uniformSafe candidates >>= maybe (return []) (\node ->
      go (n - 1) (node : picked) (filter ((/= NodeInfo.publicKey node) . NodeInfo.publicKey) candidates))

-- | Pick nodes that can be the same.
repeatNodes :: MonadRandomBytes m => [NodeInfo] -> [NodeInfo] -> m [NodeInfo]
repeatNodes firstNodes nodes = fromMaybe [] . sequence <$>
  mapM MonadRandomBytes.uniformSafe (firstNodes : replicate (pathLength - 1) nodes)

-- | Wrap data in a nested Onion Request payload encrypted with the per-node
-- path keys.
wrapPath :: Keyed m
         => OnionPath      -- ^ The path to follow (A, B, C)
         -> SocketAddress  -- ^ Final destination Node D
         -> Nonce          -- ^ Nonce for all layers
         -> BS.ByteString  -- ^ Final raw payload for Node D (e.g. 0x83 envelope)
         -> m (Maybe Tunnel.OnionRequest0)
wrapPath path destAddr nonce innerData = case (pathNodes path, pathKeys path) of
  (nodeA : _, kp1 : _) ->
    wrapLayers path destAddr nonce innerData
      >>= maybe (return Nothing) (Tunnel.wrapOnion0 kp1 (NodeInfo.publicKey nodeA) nonce)
  _ -> error "wrapPath: OnionPath must have exactly 3 nodes and 3 keys"

-- | The request that node A decrypts. If the first node is a TCP relay, it gets
-- this over its encrypted connection.
wrapLayers :: Keyed m
           => OnionPath -> SocketAddress -> Nonce -> BS.ByteString -> m (Maybe Tunnel.OnionRequestPayload)
wrapLayers path destAddr nonce innerData =
  case (pathNodes path, pathKeys path) of
    ([_, nodeB, nodeC], [_, kp2, kp3]) -> do
      -- Layer 3 for C.
      let p3 = Tunnel.OnionRequestPayloadFinal (Tunnel.OnionIPPort destAddr) innerData
      mCombined3 <- Keyed.getCombinedKey (KeyPair.secretKey kp3) (NodeInfo.publicKey nodeC)
      mCombined2 <- Keyed.getCombinedKey (secretKey kp2) (NodeInfo.publicKey nodeB)
      return $ do
        combined3 <- mCombined3
        combined2 <- mCombined2
        let enc3 = Box.encrypt combined3 nonce (Box.encode p3)
            -- Layer 2 for B.
            p2 = Tunnel.OnionRequestPayload (Tunnel.OnionIPPort (NodeInfo.address nodeC)) (KeyPair.publicKey kp3) enc3
            enc2 = Box.encrypt combined2 nonce (Box.encode p2)
        -- Layer 1 for A.
        return $ Tunnel.OnionRequestPayload (Tunnel.OnionIPPort (NodeInfo.address nodeB)) (KeyPair.publicKey kp2) enc2
    _ -> error "wrapLayers: OnionPath must have exactly 3 nodes and 3 keys"
\end{code}
