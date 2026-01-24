In order to announce itself using onion announce packets toxcore first takes
DHT peers, picks random ones and builds onion paths with them by saving 3
nodes, calling it a path, generating some keypairs for encrypting the onion
packets and using them to send onion packets.  If the peer is only connected
with TCP, the initial nodes will be bootstrap nodes and connected TCP relays
(for the first peer in the path).  Once the peer is connected to the onion he
can fill up his list of known peers with peers sent in announce responses if
needed.

Onion paths have different timeouts depending on whether the path is confirmed
or unconfirmed.  Unconfirmed paths (paths that core has never received any
responses from) have a timeout of 4 seconds with 2 tries before they are deemed
non working.  This is because, due to network conditions, there may be a large
number of newly created paths that do not work and so trying them a lot would
make finding a working path take much longer.  The timeout for a confirmed path
(from which a response was received) is 10 seconds with 4 tries without a
response.  A confirmed path has a maximum lifetime of 1200 seconds to make
possible deanonimization attacks more difficult.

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

\begin{code}
{-# LANGUAGE DeriveGeneric         #-}
{-# LANGUAGE FlexibleContexts      #-}
{-# LANGUAGE LambdaCase            #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE RecordWildCards       #-}
{-# LANGUAGE StrictData            #-}
module Tox.Onion.Path where

import           Control.Monad                      (replicateM)
import           Control.Monad.State                (MonadState, gets, modify)
import qualified Data.ByteString                    as BS
import           Data.Function                      (on)
import           Data.List                          (find, nubBy)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Word                          (Word32)
import           GHC.Generics                       (Generic)
import           Test.QuickCheck.Arbitrary          (Arbitrary (..))

import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed, askTime)
import qualified Tox.Crypto.Core.Box                as Box
import           Tox.Crypto.Core.Key                (Nonce)
import qualified Tox.Crypto.Core.Keyed              as Keyed
import           Tox.Crypto.Core.Keyed              (Keyed)
import qualified Tox.Crypto.Core.KeyPair            as KeyPair
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import qualified Tox.Crypto.Core.MonadRandomBytes   as MonadRandomBytes (uniformSafe)
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes,
                                                     newKeyPair, uniform)
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo)
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (TCP))
import qualified Tox.Onion.Tunnel                   as Tunnel


{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}


class (MonadState OnionPathState m, Timed m, MonadRandomBytes m, Keyed m) => OnionPathMonad m


maxPaths :: Int
maxPaths = 6

pathLength :: Int
pathLength = 3

pathLifetime :: TimeDiff
pathLifetime = Time.seconds 1200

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
isPathUsable now tcpOnly relays p = isPathAlive now p && case pathNodes p of
  first : _ -> if NodeInfo.protocol first == TCP
    then NodeInfo.publicKey first `elem` map NodeInfo.publicKey relays
    else not tcpOnly
  [] -> False


data OnionPathState = OnionPathState
  { announcePaths :: Map Int OnionPath
  , searchPaths   :: Map Int OnionPath
  , lastPathNum   :: Word32
  }
  deriving (Eq, Show, Read, Generic)

instance Arbitrary OnionPathState where
  arbitrary = OnionPathState <$> arbitrary <*> arbitrary <*> arbitrary

emptyPathState :: OnionPathState
emptyPathState = OnionPathState Map.empty Map.empty 0

-- | Build a path state from lists of paths, placing each in its slot.
withPaths :: [OnionPath] -> [OnionPath] -> OnionPathState
withPaths ann srch = OnionPathState
  { announcePaths = Map.fromList [ (slotOf (pathNum p), p) | p <- ann ]
  , searchPaths   = Map.fromList [ (slotOf (pathNum p), p) | p <- srch ]
  , lastPathNum   = maximum (0 : map pathNum (ann ++ srch))
  }

slotOf :: Word32 -> Int
slotOf num = fromIntegral num `mod` maxPaths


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
                   => Bool          -- ^ True for announce paths, False for search paths.
                   -> Bool          -- ^ TCP-only mode (forbid UDP first hops).
                   -> [NodeInfo]    -- ^ Connected TCP relays (to validate TCP first hops).
                   -> [NodeInfo]    -- ^ Candidate first-hop nodes when creating a path.
                   -> [NodeInfo]    -- ^ Candidate nodes for remaining hops.
                   -> Maybe Word32  -- ^ Preferred path number to reuse if still usable.
                   -> m (Maybe OnionPath)
selectOrCreatePath forAnnounce tcpOnly relays firstNodes nodes mPreferred = do
  now <- askTime
  table <- gets (if forAnnounce then announcePaths else searchPaths)
  let usable p = isPathUsable now tcpOnly relays p
      preferred = mPreferred >>= \num ->
        find (\p -> pathNum p == num && usable p) (Map.elems table)
  case preferred of
    Just p -> return (Just p)
    Nothing -> do
      slot <- uniform [0 .. maxPaths - 1]
      case Map.lookup slot table of
        Just p | usable p -> return (Just p)
        _ -> do
          pNodes <- pickNodesVia firstNodes nodes
          if null pNodes
            then MonadRandomBytes.uniformSafe (filter usable (Map.elems table))
            else do
              prev <- gets lastPathNum
              let base = ((prev `div` fromIntegral maxPaths) + 1) * fromIntegral maxPaths
                  pNum = base + fromIntegral slot
              p <- createPath pNodes pNum (now `Time.addTime` pathLifetime)
              modify $ \s -> if forAnnounce
                then s { announcePaths = Map.insert slot p (announcePaths s), lastPathNum = pNum }
                else s { searchPaths = Map.insert slot p (searchPaths s), lastPathNum = pNum }
              return (Just p)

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

markPathConfirmed :: OnionPathMonad m => Word32 -> m ()
markPathConfirmed num = modifyPath num $ \p -> p { pathConfirmed = True, pathTries = 0 }


sameAddressOrKey :: NodeInfo -> NodeInfo -> Bool
sameAddressOrKey a b =
  NodeInfo.publicKey a == NodeInfo.publicKey b || NodeInfo.address a == NodeInfo.address b

pickNodes :: MonadRandomBytes m => [NodeInfo] -> m [NodeInfo]
pickNodes = pickDistinct 3

-- | @count@ distinct random nodes, preferring distinct addresses so a restarted
-- node reusing a port is not paired with its dead key in the same path.
pickDistinct :: MonadRandomBytes m => Int -> [NodeInfo] -> m [NodeInfo]
pickDistinct count nodes
  | length byAddr >= count = go count byAddr
  | length byKey >= count  = go count byKey
  | otherwise              = return []
  where
    byAddr = nubBy sameAddressOrKey nodes
    byKey = nubBy ((==) `on` NodeInfo.publicKey) nodes
    go 0 _ = return []
    go n candidates = do
      node <- uniform candidates
      (node :) <$> go (n - 1) (filter ((/= NodeInfo.publicKey node) . NodeInfo.publicKey) candidates)


-- | Pick a first node from the first list and 2 more distinct nodes.
pickNodesVia :: MonadRandomBytes m => [NodeInfo] -> [NodeInfo] -> m [NodeInfo]
pickNodesVia firstNodes nodes = case distinctFirst of
  [] -> return []
  _  -> do
    first <- uniform distinctFirst
    let restByAddr = filter (not . sameAddressOrKey first) nodes
        restByKey = filter ((/= NodeInfo.publicKey first) . NodeInfo.publicKey) nodes
    rest <- pickDistinct (pathLength - 1) restByAddr >>= \case
      [] -> pickDistinct (pathLength - 1) restByKey
      xs -> return xs
    return $ if null rest then [] else first : rest
  where
    distinctFirst = nubBy ((==) `on` NodeInfo.publicKey) firstNodes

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
