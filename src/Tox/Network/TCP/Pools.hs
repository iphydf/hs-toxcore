{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE StrictData                 #-}
-- | Relay connections of identities other than our own, each with its own
-- keys and relays: a group's, for example. Each is a 'TcpMonad' of its own,
-- named by its owner.
module Tox.Network.TCP.Pools
  ( Owner
  , Pools
  , emptyPools
  , PoolsMonad (..)
  , InPool
  , inPool
  , closePool
  , poolRelays
  , nextDue
  , runDue
  , handleRelayBytes
  , relayClosed
  ) where

import           Control.Monad                    (forM_)
import           Control.Monad.Reader             (ReaderT, ask, asks,
                                                   runReaderT)
import           Control.Monad.Trans              (lift)
import           Data.ByteString                  (ByteString)
import           Data.List                        (partition)
import           Data.List.NonEmpty               (nonEmpty)
import           Data.Map                         (Map)
import qualified Data.Map.Strict                  as Map
import           Data.Maybe                       (mapMaybe)

import           Tox.Core.Log                     (MonadLog)
import qualified Tox.Core.Time                    as Time
import           Tox.Core.Time                    (Timestamp)
import           Tox.Core.Timed                   (Timed (..))
import           Tox.Crypto.Core.Key              (PublicKey)
import           Tox.Crypto.Core.KeyPair          (KeyPair)
import           Tox.Crypto.Core.MonadRandomBytes (MonadRandomBytes)
import           Tox.Network.Core.NodeInfo        (NodeInfo)
import qualified Tox.Network.TCP.Connections      as Tcp
import           Tox.Network.TCP.Connections      (TcpEvent, TcpState)

-- | The name of a pool, such as a group's chat ID.
type Owner = ByteString

data Pools = Pools
  { pools   :: Map Owner (KeyPair, TcpState)
  , closing :: [(Timestamp, Owner, [PublicKey])]
    -- ^ Relays of pools that went, by closing time. A toxcore relay drops
    -- anything that comes with a closing connection unread (like a parting
    -- message).
  }

emptyPools :: Pools
emptyPools = Pools Map.empty []

-- | Connect, send and close by owner and relay.
class (Timed m, MonadRandomBytes m, MonadLog m) => PoolsMonad m where
  getPools    :: m Pools
  putPools    :: Pools -> m ()
  poolConnect :: Owner -> NodeInfo -> m ()
  poolSend    :: Owner -> PublicKey -> ByteString -> m ()
  poolClose   :: Owner -> PublicKey -> m ()

-- | The TCP layer on one owner's connections.
newtype InPool m a = InPool (ReaderT (Owner, KeyPair) m a)
    deriving (Functor, Applicative, Monad, Timed, MonadLog, MonadRandomBytes)

inPool :: PoolsMonad m => Owner -> KeyPair -> InPool m a -> m a
inPool owner keys (InPool act) = runReaderT act (owner, keys)

owned :: Monad m => (Owner -> m a) -> InPool m a
owned f = InPool $ asks fst >>= lift . f

instance PoolsMonad m => Tcp.TcpNetworked (InPool m) where
    tcpConnect relay = owned (`poolConnect` relay)
    tcpSend pk bytes = owned $ \owner -> poolSend owner pk bytes
    tcpClose pk = owned (`poolClose` pk)

instance PoolsMonad m => Tcp.TcpMonad (InPool m) where
    getTcpState = owned $ \owner -> maybe Tcp.emptyTcpState snd . Map.lookup owner . pools <$> getPools
    putTcpState st = InPool $ do
        (owner, keys) <- ask
        lift $ modifyPools $ \ps -> ps { pools = Map.insert owner (keys, st) (pools ps) }
    getTcpDhtKeys = InPool $ asks snd

modifyPools :: PoolsMonad m => (Pools -> Pools) -> m ()
modifyPools f = getPools >>= putPools . f

-- | Close the relays a little later, unless the owner uses them again.
closePool :: PoolsMonad m => Owner -> m ()
closePool owner = do
    relays <- relayKeys owner <$> getPools
    closes <- (`Time.addTime` closeDelay) <$> askTime
    modifyPools $ \ps -> ps { pools = Map.delete owner (pools ps), closing = (closes, owner, relays) : closing ps }

-- | Long enough for a relay to read our last packets before we close.
closeDelay :: Time.TimeDiff
closeDelay = Time.seconds 2

relayKeys :: Owner -> Pools -> [PublicKey]
relayKeys owner = maybe [] (Map.keys . Tcp.tsRelays . snd) . Map.lookup owner . pools

-- | Relays the owner is on, as TCP nodes.
poolRelays :: Owner -> Pools -> [NodeInfo]
poolRelays owner = maybe [] (Tcp.confirmedRelays . snd) . Map.lookup owner . pools

nextDue :: Pools -> Maybe Timestamp
nextDue ps = fmap minimum . nonEmpty $
    mapMaybe (Tcp.nextDue . snd) (Map.elems (pools ps)) ++ [ closes | (closes, _, _) <- closing ps ]

runDue :: PoolsMonad m => m ()
runDue = do
    now <- askTime
    due <- Map.toList . Map.filter (maybe False (<= now) . Tcp.nextDue . snd) . pools <$> getPools
    forM_ due $ \(owner, (keys, _)) -> inPool owner keys Tcp.runDue
    (gone, waiting) <- partition (\(closes, _, _) -> closes <= now) . closing <$> getPools
    modifyPools $ \ps -> ps { closing = waiting }
    forM_ gone $ \(_, owner, relays) -> do
        used <- relayKeys owner <$> getPools
        mapM_ (poolClose owner) (filter (`notElem` used) relays)

handleRelayBytes :: PoolsMonad m => Owner -> PublicKey -> ByteString -> m [TcpEvent]
handleRelayBytes owner pk bytes = onPool owner [] (Tcp.handleRelayBytes pk bytes)

relayClosed :: PoolsMonad m => Owner -> PublicKey -> m ()
relayClosed owner pk = onPool owner () (Tcp.relayClosed pk)

-- | Run on the pool if the owner has one.
onPool :: PoolsMonad m => Owner -> a -> InPool m a -> m a
onPool owner none act = getPools >>= maybe (return none) (\(keys, _) -> inPool owner keys act) . Map.lookup owner . pools
