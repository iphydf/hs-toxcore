{-# LANGUAGE FlexibleInstances          #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE StrictData                 #-}
{-# OPTIONS_GHC -fno-warn-orphans      #-}

-- | Abstraction layer for network functionality.
--
-- The intention is to
--   (i) separate the logic of the protocol from its binary encoding, and
--   (ii) allow a simulated network in place of actual network IO.
module Tox.Network.Core.Networked where

import           Control.Monad.Random             (RandT)
import           Control.Monad.Reader             (ReaderT)
import           Control.Monad.State              (MonadState, StateT)
import           Control.Monad.Trans.Class        (lift)
import           Control.Monad.Writer             (WriterT, execWriterT,
                                                   runWriterT, tell)
import           Data.Binary                      (Binary, encode)
import qualified Data.ByteString.Lazy             as LBS

import           Tox.Core.Log                     (MonadLog, NoLog)
import           Tox.Core.Timed                   (Timed)
import           Tox.Crypto.Core.Keyed            (KeyedT)
import           Tox.Crypto.Core.MonadRandomBytes (MonadRandomBytes)
import           Tox.Network.Core.NodeInfo        (NodeInfo)
import           Tox.Network.Core.Packet          (Packet (..), RawPayload (..))

class Monad m => Networked m where
  sendPacket :: (Binary payload, Show payload) => NodeInfo -> Packet payload -> m ()
  -- | Get the number of bytes that wait on this link.
  linkQueue :: NodeInfo -> m Int
  linkQueue _ = return 0

-- | The link is full for now, so data that can wait should wait.
linkBusy :: Networked m => NodeInfo -> m Bool
linkBusy = fmap (> maxLinkQueue) . linkQueue

-- | If this many bytes wait on a link, we hold back data that can wait. toxcore does
-- this as soon as the system doesn't accept any more.
maxLinkQueue :: Int
maxLinkQueue = 32768

instance Networked m => Networked (KeyedT m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue

instance Networked m => Networked (NoLog m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue

data NetworkAction = SendPacket NodeInfo (Packet RawPayload)
  deriving (Show, Eq)

newtype NetworkLogged m a = NetworkLogged (WriterT [NetworkAction] m a)
  deriving (Monad, Applicative, Functor, MonadState s, MonadRandomBytes, Timed, MonadLog)

runNetworkLogged :: Monad m => NetworkLogged m a -> m (a, [NetworkAction])
runNetworkLogged (NetworkLogged m) = runWriterT m
evalNetworkLogged :: (Monad m, Applicative m) => NetworkLogged m a -> m a
evalNetworkLogged = (fst <$>) . runNetworkLogged
execNetworkLogged :: Monad m => NetworkLogged m a -> m [NetworkAction]
execNetworkLogged (NetworkLogged m) = execWriterT m

-- | just log network events
instance Monad m => Networked (NetworkLogged m) where
  sendPacket to packet = NetworkLogged $
    let payloadBS = LBS.toStrict $ encode (packetPayload packet)
        rawPkt = Packet (packetKind packet) (RawPayload payloadBS)
    in tell [SendPacket to rawPkt]

instance Networked m => Networked (ReaderT r m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue
instance (Monoid w, Networked m) => Networked (WriterT w m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue
instance Networked m => Networked (RandT s m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue
instance Networked m => Networked (StateT s m) where
  sendPacket = (lift .) . sendPacket
  linkQueue = lift . linkQueue
