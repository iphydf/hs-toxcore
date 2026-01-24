\section{DHT Operation}

\begin{code}
{-# LANGUAGE FlexibleContexts      #-}
{-# LANGUAGE FlexibleInstances     #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE MultiWayIf            #-}
{-# LANGUAGE NamedFieldPuns        #-}
{-# LANGUAGE OverloadedStrings     #-}
{-# LANGUAGE RankNTypes            #-}
{-# LANGUAGE ScopedTypeVariables   #-}
{-# LANGUAGE StrictData            #-}
module Tox.DHT.Operation where

import           Control.Monad                    (filterM, guard, replicateM,
                                                   unless, void, when, (<$!>))
import           Control.Monad.Identity           (Identity, runIdentity)
import           Control.Monad.Random             (RandT, evalRandT)
import           Control.Monad.State              (MonadState, StateT, get, put,
                                                   runStateT)
import           Control.Monad.Trans              (lift)
import           Control.Monad.Trans.Maybe        (MaybeT (..), runMaybeT)
import           Control.Monad.Writer             (MonadWriter, WriterT,
                                                   execWriterT, runWriterT,
                                                   tell)
import           Data.Binary                      (Binary)
import           Data.Foldable                    (find, for_)
import           Data.Function                    (on)
import           Data.Functor                     (($>))
import           Data.List                        (insertBy, nubBy, transpose,
                                                   (\\))
import           Data.Map                         (Map)
import qualified Data.Map                         as Map
import           Data.Maybe                       (fromMaybe, isJust, isNothing)
import           Data.Ord                         (comparing)
import           Lens.Family2                     (Lens')
import           Lens.Family2.State               (zoom)
import           System.Random                    (StdGen, mkStdGen)
import           Test.QuickCheck.Arbitrary        (Arbitrary, arbitrary)

import           Data.Text                        (pack)
import           Tox.Core.Log                     (MonadLog, NoLog, logDebug,
                                                   runNoLog)
import           Tox.Core.Size                    (Size (..))
import qualified Tox.Core.Time                    as Time
import           Tox.Core.Time                    (TimeDiff, Timestamp)
import qualified Tox.Core.Timed                   as Timed
import           Tox.Core.Timed                   (Timed)
import qualified Tox.Crypto.Core.Distance         as Distance
import           Tox.Crypto.Core.Key              (PublicKey)
import qualified Tox.Crypto.Core.Keyed            as KeyedT
import           Tox.Crypto.Core.Keyed            (Keyed, KeyedT)
import qualified Tox.Crypto.Core.KeyPair          as KeyPair
import qualified Tox.Crypto.Core.MonadRandomBytes as MonadRandomBytes
import           Tox.Crypto.Core.MonadRandomBytes (MonadRandomBytes)
import qualified Tox.DHT.ClientList               as ClientList
import           Tox.DHT.ClientList               (ClientList)
import qualified Tox.DHT.ClientNode               as ClientNode
import           Tox.DHT.ClientNode               (ClientNode)
import qualified Tox.DHT.DhtPacket                as DhtPacket
import           Tox.DHT.DhtRequestPacket         (DhtRequestPacket (..))
import qualified Tox.DHT.DhtState                 as DhtState
import           Tox.DHT.DhtState                 (DhtState)
import qualified Tox.DHT.KBuckets                 as KBuckets
import qualified Tox.DHT.NodeList                 as NodeList
import           Tox.DHT.NodeList                 (NodeList)
import           Tox.DHT.NodesRequest             (NodesRequest (..))
import           Tox.DHT.NodesResponse            (NodesResponse (..))
import qualified Tox.DHT.PendingReplies           as PendingReplies
import           Tox.DHT.PingPacket               (PingPacket (..))
import qualified Tox.DHT.RpcPacket                as RpcPacket
import           Tox.DHT.RpcPacket                (RpcPacket (..))
import           Tox.Network.Core.HostAddress     (HostAddress (..))
import qualified Tox.Network.Core.Networked       as Networked
import           Tox.Network.Core.Networked       (Networked)
import qualified Tox.Network.Core.NodeInfo        as NodeInfo
import           Tox.Network.Core.NodeInfo        (NodeInfo)
import           Tox.Network.Core.Packet          (Packet (..))
import qualified Tox.Network.Core.PacketKind      as PacketKind
import           Tox.Network.Core.PacketKind      (PacketKind)
import qualified Tox.Network.Core.SocketAddress   as SocketAddress
import           Tox.Network.Core.SocketAddress   (SocketAddress (..))
import qualified Tox.Network.Core.TimedT          as TimedT
import           Tox.Network.Core.TimedT          (TimedT)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))

{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}

class
  ( Networked m
  , Timed m
  , MonadRandomBytes m
  , Keyed m
  , MonadLog m
  ) => DhtNodeMonad m where
  getDhtState :: m DhtState
  putDhtState :: DhtState -> m ()
  -- | Notify when a node responds and confirms a valid address.
  nodeAnswered :: NodeInfo -> m ()
  nodeAnswered _ = return ()
  -- | True if a relay works. Friends can reach us without UDP then.
  relayWorks :: m Bool
  relayWorks = return False

instance (Monoid w, DhtNodeMonad m) => DhtNodeMonad (WriterT w m) where
  getDhtState = lift getDhtState
  putDhtState = lift . putDhtState
  nodeAnswered = lift . nodeAnswered
  relayWorks = lift relayWorks

data RequestInfo = RequestInfo
  { requestTo     :: NodeInfo
  , requestSearch :: PublicKey
  }
  deriving (Eq, Read, Show)

getDht :: DhtNodeMonad m => m DhtState
getDht = getDhtState

getsDht :: DhtNodeMonad m => (DhtState -> a) -> m a
getsDht f = f <$!> getDht

putDht :: DhtNodeMonad m => DhtState -> m ()
putDht = putDhtState

modifyDht :: DhtNodeMonad m => (DhtState -> DhtState) -> m ()
modifyDht f = getDht >>= putDht . f


sendDhtPacket :: (DhtNodeMonad m, Binary payload) =>
  NodeInfo -> PacketKind -> payload -> m ()
sendDhtPacket to kind payload = do
  keyPair <- getsDht DhtState.dhtKeyPair
  nonce <- MonadRandomBytes.randomNonce
  mPkt <- DhtPacket.encodeKeyed keyPair (NodeInfo.publicKey to) nonce payload
  for_ mPkt $ Networked.sendPacket to . Packet kind

sendRpcRequest :: (DhtNodeMonad m, Binary payload) =>
  NodeInfo -> PacketKind -> PacketKind -> payload -> m ()
sendRpcRequest to packetKind replyKind payload = do
  keyPair <- getsDht DhtState.dhtKeyPair
  requestId <- RpcPacket.RequestId <$> MonadRandomBytes.randomWord64
  nonce <- MonadRandomBytes.randomNonce
  mPkt <- DhtPacket.encodeKeyed keyPair (NodeInfo.publicKey to) nonce (RpcPacket payload requestId)
  for_ mPkt $ \pkt -> do
    time <- Timed.askTime
    modifyDht $ \s -> s { DhtState.dhtPendingReplies = PendingReplies.expectReply time replyKind to requestId
      . PendingReplies.dropOlder (time `Time.addTime` negate maxPendingTime) $ DhtState.dhtPendingReplies s }
    Networked.sendPacket to (Packet packetKind pkt)

sendNodesRequest :: DhtNodeMonad m => RequestInfo -> m ()
sendNodesRequest (RequestInfo to key) =
  sendRpcRequest to PacketKind.NodesRequest PacketKind.NodesResponse $ NodesRequest key

sendNodesResponse ::
  DhtNodeMonad m => NodeInfo -> RpcPacket.RequestId -> [NodeInfo] -> m ()
sendNodesResponse to requestId nodes =
  sendDhtPacket to PacketKind.NodesResponse $
    RpcPacket (NodesResponse nodes) requestId

sendPingRequest :: DhtNodeMonad m => NodeInfo -> m ()
sendPingRequest to =
  sendRpcRequest to PacketKind.PingRequest PacketKind.PingResponse PingRequest

sendPingResponse ::
  DhtNodeMonad m => NodeInfo -> RpcPacket.RequestId -> m ()
sendPingResponse to requestId =
  sendDhtPacket to PacketKind.PingResponse $
    RpcPacket PingResponse requestId

modifyM :: MonadState s m => (s -> m s) -> m ()
modifyM f = get >>= f >>= put

-- | adapted from michaelt's lens-simple:
-- zoom_ is like zoom but for convenience returns an mtl style
-- abstracted MonadState state, rather than a concrete StateT, recapturing
-- a bit more of the abstractness of Control.Lens.zoom
zoom_ :: MonadState s' m => Lens' s' s -> StateT s m a -> m a
-- full signature:
-- zoom_ :: MonadState s' m =>
--   LensLike' (Zooming m a) s' s -> StateT s m a -> m a
zoom_ l f = abstract $ zoom l f
  where
    abstract :: MonadState s m => StateT s m a -> m a
    abstract st = do
      (a,s') <- runStateT st =<< get
      put s'
      return a

\end{code}

\subsection{DHT Initialisation}
A new DHT node is initialised with a DHT State with a fresh random key pair, an
empty close list, and a search list containing 2 empty search entries searching
for the public keys of fresh random key pairs.

\begin{code}

initRandomSearches :: Int
initRandomSearches = 2

initDht :: MonadRandomBytes m => Timestamp -> KeyPair.KeyPair -> m DhtState
initDht time keyPair = do
  keys <- replicateM initRandomSearches $ KeyPair.publicKey <$> MonadRandomBytes.newKeyPair
  return $ (foldr (DhtState.addSearchKey time) (DhtState.empty time keyPair) keys) { DhtState.dhtRandomKeys = keys }

\end{code}

\subsection{Bootstrapping}
To bootstrap from a node, we send it a Nodes Request for our own DHT public key.

An implementation should keep a few of the nodes it was told to bootstrap from,
and bootstrap from them again while its Close List is empty.  Checking (below)
empties the Close List after a few minutes without a network, and then no Nodes
Request is ever sent again.  It should also keep a few of the nodes that
checking removed, because the nodes it was told to bootstrap from may be gone
when the network is back.

Two devices in a LAN can lose the internet, but not each other.  Their Close
Lists don't become empty then.  An implementation should therefore also ask one
of the nodes it was told to bootstrap from every minute while its Close List has
nodes.

\begin{code}

-- | Maximum number of recent bootstrap nodes to retain. We also retain at most
-- this many lost nodes, and ask at most this many nodes in one round.
maxBootstrapNodes :: Int
maxBootstrapNodes = 8

-- | After an outage, friends can't see us before the next round. If a relay
-- works, they already do, and we only check if UDP works again.
firstBootstrapWait, maxBootstrapWait, maxRelayedBootstrapWait :: TimeDiff
firstBootstrapWait      = Time.seconds 5
maxBootstrapWait        = Time.seconds 8
maxRelayedBootstrapWait = Time.seconds 60

-- | Ask a node from the client this often while the Close List has nodes.
connectedBootstrapPeriod :: TimeDiff
connectedBootstrapPeriod = Time.seconds 60

-- | Bootstrap from the node, and remember it in case we need to bootstrap
-- again.
bootstrapNode :: DhtNodeMonad m => NodeInfo -> m ()
bootstrapNode nodeInfo = do
  time <- Timed.askTime
  modifyDht $ \s -> s
    { DhtState.dhtBootstrapNodes = retain [nodeInfo] (DhtState.dhtBootstrapNodes s)
    -- Only the first node starts the wait. Some clients repeat their nodes every
    -- few seconds, and would put off the next round forever.
    , DhtState.dhtBootstrapStamp = if null (DhtState.dhtBootstrapNodes s)
        then DhtState.newListStamp time
        else DhtState.dhtBootstrapStamp s
    }
  askCloseNodes nodeInfo

-- | Put nodes in front of a bounded list. Evaluate the list, because thunks
-- would retain the old state.
retain :: [NodeInfo] -> [NodeInfo] -> [NodeInfo]
retain new old = foldr seq nodes nodes
  where
    nodes = take maxBootstrapNodes . nubBy ((==) `on` route) $ new ++ old
    -- A node can have an IPv4 and an IPv6 address. We may only reach one of them.
    route node = (NodeInfo.publicKey node, case NodeInfo.address node of { SocketAddress (IPv4 _) _ -> True; _ -> False })

askCloseNodes :: DhtNodeMonad m => NodeInfo -> m ()
askCloseNodes nodeInfo =
  sendNodesRequest . RequestInfo nodeInfo . KeyPair.publicKey =<< getsDht DhtState.dhtKeyPair

-- | If the Close List is empty, bootstrap from the remembered nodes again,
-- waiting twice as long each time. This is needed because checking empties the
-- list after a few minutes without a network, and then we would never send a
-- Nodes Request again. If the list has nodes, they can all be in our LAN, so we
-- still ask a node outside of it now and then.
bootstrapAgain :: DhtNodeMonad m => m ()
bootstrapAgain = do
  s <- getDht
  time <- Timed.askTime
  relayed <- relayWorks
  let DhtState.ListStamp lastTime times = DhtState.dhtBootstrapStamp s
      longest = if relayed then maxRelayedBootstrapWait else maxBootstrapWait
      -- Four doublings get past the longest wait. Cap them to prevent overflow.
      wait = min longest (firstBootstrapWait * 2 ^ min 4 times)
      since = time `Time.diffTime` lastTime
  if not . null . NodeList.nodeListList $ DhtState.dhtCloseList s
    then do
      let due = since >= connectedBootstrapPeriod
      when (due || times > 0) $
        putDht s { DhtState.dhtBootstrapStamp = DhtState.ListStamp (if due then time else lastTime) 0 }
      when due $ mapM_ askCloseNodes =<< MonadRandomBytes.uniformSafe
        (filter (not . SocketAddress.isLan . NodeInfo.address) $ DhtState.dhtBootstrapNodes s)
    else when (since >= wait) $ do
      putDht s { DhtState.dhtBootstrapStamp = DhtState.ListStamp time (times + 1) }
      mapM_ askCloseNodes $ bootstrapRound times s

-- | Get the nodes to ask in this round. Half of them came from the client, and
-- half of them are lost nodes. Every other round asks the ones left over.
bootstrapRound :: Int -> DhtState -> [NodeInfo]
bootstrapRound times s = if odd times && not (null rest) then rest else nodes
  where
    told = DhtState.dhtBootstrapNodes s
    (nodes, rest) = splitAt maxBootstrapNodes . concat $ transpose [told, DhtState.dhtLostNodes s \\ told]

\end{code}

\subsection{Periodic sending of Nodes Requests}
For each Nodes List in the DHT State, every 20 seconds we send a Nodes Request
to a random node on the list, searching for the base key of the list.

When a Nodes List first becomes populated with nodes, we send 5 such random
Nodes Requests in quick succession.

Random nodes are chosen since being able to predict which node a node will
send a request to next could make some attacks that disrupt the network
easier, as it adds a possible attack vector.

\begin{code}

randomRequestPeriod :: TimeDiff
randomRequestPeriod = Time.seconds 20

maxBootstrapTimes :: Int
maxBootstrapTimes = 5

randomRequests :: DhtNodeMonad m => WriterT [RequestInfo] m ()
randomRequests = do
  s <- getDht
  let closeList = DhtState.dhtCloseList s
  ((), closeStamp') <- runStateT (doList closeList) (DhtState.dhtCloseListStamp s)

  let searchList = DhtState.dhtSearchList s
  searchList' <- traverse searchEntry searchList

  putDht $ s { DhtState.dhtCloseListStamp = closeStamp', DhtState.dhtSearchList = searchList' }
  where
    searchEntry entry = do
      ((), entryStamp') <- runStateT (doList $ DhtState.searchClientList entry) (DhtState.searchStamp entry)
      return $ entry { DhtState.searchStamp = entryStamp' }
    doList ::
      ( NodeList l
      , Timed m'
      , MonadRandomBytes m'
      , MonadState DhtState.ListStamp m'
      , MonadWriter [RequestInfo] m'
      ) => l -> m' ()
    doList nodeList =
      case NodeList.nodeListList nodeList of
        [] -> return ()
        nodes -> do
          time <- Timed.askTime
          DhtState.ListStamp lastTime bootstrapped <- get
          when (time `Time.diffTime` lastTime >= randomRequestPeriod
              || bootstrapped < maxBootstrapTimes) $ do
            node <- MonadRandomBytes.uniform nodes
            tell [RequestInfo node $ NodeList.baseKey nodeList]
            put $ DhtState.ListStamp time (bootstrapped + 1)

\end{code}

Furthermore, we periodically check every node for responsiveness by sending it a
Nodes Request: for each Nodes List in the DHT State, we send each node on the
list a Nodes Request every 60 seconds, searching for the base key of the list.
A new node is checked at once, as it may have just added us, and so tells us
the address it sees us at. Its answers in between don't put a check off.
We remove from the DHT State any node from which we persistently fail to receive
Nodes Responses.

c-toxcore's implementation of checking and timeouts:
A Last Checked time is maintained for each node in each list. When a node is
added to a list, if doing so evicts a node from the list then the Last Checked
time is set to that of the evicted node, and otherwise it is set to 0. This
includes updating an already present node. Nodes from which we have not
received a Nodes Response for 122 seconds are considered Bad; they remain in the
DHT State, but are preferentially overwritten when adding to the DHT State, and
are ignored for all operations except the once-per-60s checking described above.
If we have not received a Nodes Response for 182 seconds, the node is not even
checked. So one check is sent after the node becomes Bad. In the special case
that every node in the Close List is Bad, they are all checked once more.)

\begin{code}

checkPeriod :: TimeDiff
checkPeriod = Time.seconds 60

maxChecks :: Int
maxChecks = 2

-- | Check each node that's due, every 'checkPeriod'. The second check without
-- an answer in between removes the node. This is close to c-toxcore, but much
-- simpler.
checkNodes :: forall m. DhtNodeMonad m => WriterT [RequestInfo] m ()
checkNodes = do
  s <- getDht
  (s', requests) <- lift $ runWriterT $ DhtState.traverseClientLists checkNodes' s
  let lost = map snd . Map.elems $ Map.difference (DhtState.dhtNodes s) (DhtState.dhtNodes s')
  putDht s' { DhtState.dhtLostNodes = retain lost (DhtState.dhtLostNodes s) }
  tell requests
  where
    checkNodes' :: ClientList -> WriterT [RequestInfo] m ClientList
    checkNodes' clientList =
      (\x -> clientList{ ClientList.nodes = x }) <$>
        traverseMaybe checkNode (ClientList.nodes clientList)
      where
        traverseMaybe :: Applicative f =>
          (a -> f (Maybe b)) -> Map k a -> f (Map k b)
        traverseMaybe f = (Map.mapMaybe id <$>) . traverse f

        checkNode :: ClientNode -> WriterT [RequestInfo] m (Maybe ClientNode)
        checkNode clientNode = Timed.askTime >>= \time ->
          if any ((< checkPeriod) . Time.diffTime time) lastCheck
          then pure $ Just clientNode
          else (tell [requestInfo] $>) $
            if checkCount + 1 < maxChecks
            then Just $ clientNode
              { ClientNode.lastCheck = Just time
              , ClientNode.checkCount = checkCount + 1
              }
            else Nothing
          where
            nodeInfo = ClientNode.nodeInfo clientNode
            lastCheck = ClientNode.lastCheck clientNode
            checkCount = ClientNode.checkCount clientNode
            requestInfo = RequestInfo nodeInfo $ NodeList.baseKey clientList

doDHT :: DhtNodeMonad m => m ()
doDHT = do
  execWriterT (randomRequests >> checkNodes) >>= mapM_ sendNodesRequest
  bootstrapAgain
  sendQueuedPings


\end{code}

\subsection{Handling Nodes Response packets}
When we receive a valid Nodes Response packet, we first check that it is a reply
to a Nodes Request which we sent within the last 60 seconds to the node from
which we received the response, and that no previous reply has been received. If
this check fails, the packet is ignored. If the check succeeds, first we add to
the DHT State the node from which the response was sent. Then, for each node
listed in the response and for each Nodes List in the DHT State which does not
currently contain the node and to which the node is viable for entry, we send a
Nodes Request to the node with the requested public key being the base key of
the Nodes List.

An implementation may choose not to send every such Nodes Request, and should
limit them, as a few nodes that keep telling each other of nodes they haven't
added yet can otherwise ask each other hundreds of times a second.  For
example, at most 8 for the Close List and 4 for each Search Entry every 50
milliseconds, the closest to the list's base key first.

\begin{code}

requireNodesResponseWithin :: TimeDiff
requireNodesResponseWithin = Time.seconds 60

handleNodesResponse ::
  DhtNodeMonad m => NodeInfo -> RpcPacket NodesResponse -> m ()
handleNodesResponse from (RpcPacket (NodesResponse rawNodes) requestId) = do
  isReply <- checkPending requireNodesResponseWithin PacketKind.NodesResponse from requestId
  ourPk <- KeyPair.publicKey <$> getsDht DhtState.dhtKeyPair
  when (isReply && ourPk /= NodeInfo.publicKey from) $ do
    let allowLan = SocketAddress.isLan (NodeInfo.address from)
        nodes = filter (\n -> NodeInfo.protocol n == UDP
          && SocketAddress.isRoutable allowLan (NodeInfo.address n))
          (take responseMaxNodes rawNodes)
    time <- Timed.askTime
    logDebug $ "Adding node to DHT from NodesResponse: " <> pack (show $ NodeInfo.publicKey from)
    modifyDht $ DhtState.addNode time from
    nodeAnswered from
    modifyDht $ \s -> foldr (DhtState.recordReturned time from) s nodes
    -- Like toxcore, only close nodes report our external address. A LAN address
    -- will not replace an internet address.
    close <- isJust . NodeList.lookupPublicKey (NodeInfo.publicKey from) <$> getsDht DhtState.dhtCloseList
    current <- getsDht DhtState.dhtSelfAddress
    for_ (find ((== ourPk) . NodeInfo.publicKey) nodes) $ \self -> do
      let lanOnly = SocketAddress.isLan (NodeInfo.address self) && maybe False (not . SocketAddress.isLan) current
      when (close && not lanOnly) $
        modifyDht $ \s -> s { DhtState.dhtSelfAddress = Just (NodeInfo.address self) }
    for_ (filter ((/= ourPk) . NodeInfo.publicKey) nodes) $ \node -> do
      -- A searched node is never in the client list for its own key. We keep
      -- asking the node until the search records it, not each time other nodes
      -- mention the node. We ask again at a new address (as after a restart),
      -- and after a check period without an answer, or we would NAT ping a
      -- friend we can reach.
      entry <- getsDht $ Map.lookup (NodeInfo.publicKey node) . DhtState.dhtSearchList
      let found = guard (answeredLately time entry) >> (DhtState.searchNode =<< entry)
      requests <- getsDht $ DhtState.foldMapNodeLists $
        \nodeList ->
          -- Check viability first, because it rejects most lists before lookup.
          guard (NodeList.viable node nodeList
            && isNothing (NodeList.lookupPublicKey
              (NodeInfo.publicKey node) nodeList)
            && (NodeInfo.publicKey node /= NodeList.baseKey nodeList || found /= Just node)) >>
          [ RequestInfo node $ NodeList.baseKey nodeList ]
      modifyDht $ \s -> s { DhtState.dhtToBootstrap = foldr (queueRequest ourPk) (DhtState.dhtToBootstrap s) requests }

-- | Whether the searched node answered us itself within a check period.
answeredLately :: Timestamp -> Maybe DhtState.DhtSearchEntry -> Bool
answeredLately now entry = any ((< checkPeriod) . Time.diffTime now) (DhtState.searchSeen =<< entry)

-- | Batch size for queued DHT node requests in c-toxcore (used for Close List
-- and Search Entry).
maxCloseToBootstrap, maxSearchToBootstrap :: Int
maxCloseToBootstrap = 8
maxSearchToBootstrap = 4

-- | Queue a node to ask, keeping only the closest to the key of the list.
queueRequest :: PublicKey -> RequestInfo -> Map PublicKey [NodeInfo] -> Map PublicKey [NodeInfo]
queueRequest ourPk (RequestInfo node key) =
  Map.alter (Just . take limit . insertBy closer node . filter other . fromMaybe []) key
  where
    limit = if key == ourPk then maxCloseToBootstrap else maxSearchToBootstrap
    closer = comparing (Distance.xorDistance key . NodeInfo.publicKey)
    other n = NodeInfo.publicKey n /= NodeInfo.publicKey node

-- | c-toxcore flushes queued node requests at most every 50 ms. This narrows
-- response bursts down to the closest nodes.
batchInterval :: TimeDiff
batchInterval = Time.milliseconds 50

-- | Schedule 'sendQueued' one batch interval after the last flush when nodes
-- are queued or initial probing is active.
queueDue :: DhtState -> Maybe Timestamp
queueDue s = Time.addTime (DhtState.dhtBatchSent s) batchInterval
  <$ guard (not (Map.null $ DhtState.dhtToBootstrap s) || bootstrapping s)

-- | Some list has nodes but hasn't made its first quick requests yet. Those are
-- sent with the batches, as c-toxcore sends them on each run, because in the
-- DHT upkeep they would take seconds.
bootstrapping :: DhtState -> Bool
bootstrapping s = quick (DhtState.dhtCloseList s) (DhtState.dhtCloseListStamp s)
  || any (\e -> quick (DhtState.searchClientList e) (DhtState.searchStamp e)) (DhtState.dhtSearchList s)
  where
    quick :: NodeList l => l -> DhtState.ListStamp -> Bool
    quick l stamp = not (null (NodeList.nodeListList l)) && DhtState.listBootstrappedTimes stamp < maxBootstrapTimes

-- | Send Nodes Requests to the nodes that 'handleNodesResponse' queued.
sendQueued :: DhtNodeMonad m => m ()
sendQueued = do
  queued <- getsDht DhtState.dhtToBootstrap
  quick <- getsDht bootstrapping
  unless (Map.null queued && not quick) $ do
    now <- Timed.askTime
    modifyDht $ \s -> s { DhtState.dhtToBootstrap = Map.empty, DhtState.dhtBatchSent = now }
    mapM_ sendNodesRequest [RequestInfo node key | (key, nodes) <- Map.toList queued, node <- nodes]
    when quick $ execWriterT randomRequests >>= mapM_ sendNodesRequest

\end{code}

\subsection{Handling Nodes Request packets}
When we receive a Nodes Request packet from another node, we reply with a Nodes
Response packet containing the 4 nodes in the DHT State which are the closest to
the public key in the packet. If there are fewer than 4 nodes in the state, we
reply with all the nodes in the state. If there are no nodes in the state, no
reply is sent.

We also send a Ping Request when this is appropriate; see below.

\begin{code}

responseMaxNodes :: Int
responseMaxNodes = 4

handleNodesRequest ::
  DhtNodeMonad m => NodeInfo -> RpcPacket NodesRequest -> m ()
handleNodesRequest from (RpcPacket (NodesRequest key) requestId) = do
  ourPublicKey <- getsDht $ KeyPair.publicKey . DhtState.dhtKeyPair
  when (ourPublicKey /= NodeInfo.publicKey from) $ do
    nodes <- getsDht (DhtState.takeClosestNodesFor (NodeInfo.address from) responseMaxNodes key)
    -- Answer even with no nodes: like in toxcore, the response tells the
    -- requester about us.
    sendNodesResponse from requestId nodes
    sendPingRequestIfAppropriate from

\end{code}

\subsection{Handling Ping Request packets}
When a valid Ping Request packet is received, we reply with a Ping Response.

We also send a Ping Request when this is appropriate; see below.

\begin{code}

handlePingRequest ::
  DhtNodeMonad m => NodeInfo -> RpcPacket PingPacket -> m ()
handlePingRequest from (RpcPacket PingRequest requestId) = do
  ourPublicKey <- getsDht $ KeyPair.publicKey . DhtState.dhtKeyPair
  when (ourPublicKey /= NodeInfo.publicKey from) $ do
    sendPingResponse from requestId
    sendPingRequestIfAppropriate from
handlePingRequest _ _ = return ()

\end{code}

\subsection{Handling Ping Response packets}
When we receive a valid Ping Response packet, we first check that it is a reply
to a Ping Request which we sent within the last 5 seconds to the node from
which we received the response, and that no previous reply has been received. If
this check fails, the packet is ignored. If the check succeeds, we add to the
DHT State the node from which the response was sent.

\begin{code}

requirePingResponseWithin :: TimeDiff
requirePingResponseWithin = Time.seconds 5

maxPendingTime :: TimeDiff
maxPendingTime = max requireNodesResponseWithin requirePingResponseWithin

checkPending :: DhtNodeMonad m =>
  TimeDiff -> PacketKind -> NodeInfo -> RpcPacket.RequestId -> m Bool
checkPending timeLimit kind from requestId = do
  oldTime <- (`Time.addTime` negate maxPendingTime) <$> Timed.askTime
  modifyDht $ \s -> s { DhtState.dhtPendingReplies = PendingReplies.dropOlder oldTime (DhtState.dhtPendingReplies s) }
  recentCutoff <- (`Time.addTime` negate timeLimit) <$> Timed.askTime
  s <- getDht
  let (res, updated) = PendingReplies.checkExpectedReply recentCutoff kind from requestId (DhtState.dhtPendingReplies s)
  putDht $ s { DhtState.dhtPendingReplies = updated }
  return res

handlePingResponse ::
  DhtNodeMonad m => NodeInfo -> RpcPacket PingPacket -> m ()
handlePingResponse from (RpcPacket PingResponse requestId) = do
  isReply <- checkPending requirePingResponseWithin PacketKind.PingResponse from requestId
  ourPublicKey <- getsDht $ KeyPair.publicKey . DhtState.dhtKeyPair
  when (isReply && ourPublicKey /= NodeInfo.publicKey from) $ do
    time <- Timed.askTime
    logDebug $ "Adding node to DHT from PingResponse: " <> pack (show $ NodeInfo.publicKey from)
    modifyDht $ DhtState.addNode time from
    nodeAnswered from
handlePingResponse _ _ = return ()

\end{code}

\subsection{Sending Ping Requests}
When we receive a Nodes Request or a Ping Request, in addition to the handling
described above, we sometimes send a Ping Request.
Namely, we send a Ping Request to the node which sent the packet if the node is
viable for entry to the Close List and is not already in the Close List.
An implementation should not send every such Ping Request, as anyone can send
us requests from new keys as fast as they like.  For example, ping a node being
searched for at once, and of the others at most 32 every 2 seconds: at once
while fewer went since the last round, else the 32 closest to our key at the
next.

\begin{code}

maxToPing :: Int
maxToPing = 32

sizes :: DhtState -> [Size]
sizes dht =
  [ Size "DHT close nodes" (length $ DhtState.closeListNodes dht) (Just $ 256 * KBuckets.defaultBucketSize)
  , Size "DHT searches" (Map.size $ DhtState.dhtSearchList dht) Nothing
  , Size "DHT replies we wait for" (PendingReplies.size $ DhtState.dhtPendingReplies dht) (Just PendingReplies.maxPendingReplies)
  , Size "DHT nodes to ping" (length $ DhtState.dhtToPing dht) (Just maxToPing)
  ]

-- | Ping a node while we sent fewer than 'maxToPing' since the last 'doDHT'.
-- A new node then joins the DHT within a round trip, and a flood of requests
-- still gets at most 'maxToPing' pings per round. Once full, searched nodes
-- wait at the front of the queue and others wait closest first.
sendPingRequestIfAppropriate :: DhtNodeMonad m => NodeInfo -> m ()
sendPingRequestIfAppropriate from = do
  wanted <- pingWanted from
  now <- Timed.askTime
  entry <- getsDht $ Map.lookup (NodeInfo.publicKey from) . DhtState.dhtSearchList
  pinged <- getsDht DhtState.dhtPinged
  ourPk <- getsDht $ KeyPair.publicKey . DhtState.dhtKeyPair
  -- A searched node reveals a working NAT address when it queries us, so
  -- prioritise it within the per-round ping budget.
  let searched = isJust entry && not (answeredLately now entry)
  when (wanted || searched) $ if
    | pinged < maxToPing -> do
        modifyDht $ \s -> s { DhtState.dhtPinged = pinged + 1 }
        sendPingRequest from
    | searched -> modifyDht $ \s -> s
        { DhtState.dhtToPing = take maxToPing . (from :)
            . filter ((/= NodeInfo.publicKey from) . NodeInfo.publicKey) $ DhtState.dhtToPing s }
    | otherwise -> modifyDht $ \s -> s { DhtState.dhtToPing = queuePing ourPk from (DhtState.dhtToPing s) }

pingWanted :: DhtNodeMonad m => NodeInfo -> m Bool
pingWanted node = do
  closeList <- getsDht DhtState.dhtCloseList
  return $ isNothing (NodeList.lookupPublicKey (NodeInfo.publicKey node) closeList)
    && NodeList.viable node closeList

queuePing :: PublicKey -> NodeInfo -> [NodeInfo] -> [NodeInfo]
queuePing ourPk node = take maxToPing . insertBy closer node . filter other
  where
    closer = comparing (Distance.xorDistance ourPk . NodeInfo.publicKey)
    other n = NodeInfo.publicKey n /= NodeInfo.publicKey node

-- | Ping the nodes that 'sendPingRequestIfAppropriate' queued, which count
-- towards the new round. This runs on each 'doDHT'.
sendQueuedPings :: DhtNodeMonad m => m ()
sendQueuedPings = do
  now <- Timed.askTime
  queued <- getsDht DhtState.dhtToPing
  searches <- getsDht DhtState.dhtSearchList
  modifyDht $ \s -> s { DhtState.dhtToPing = [] }
  let stillWanted node = do
        wanted <- pingWanted node
        let entry = Map.lookup (NodeInfo.publicKey node) searches
        return $ wanted || (isJust entry && not (answeredLately now entry))
  sent <- filterM stillWanted queued
  modifyDht $ \s -> s { DhtState.dhtPinged = length sent }
  mapM_ sendPingRequest sent

\end{code}

\input{src/Tox/DHT/DhtRequestPacket.lhs}
\subsection{Handling DHT Request packets}

A DHT node that receives a DHT request packet checks whether the addressee
public key is their DHT public key. If it is, they will decrypt and handle
the packet.  Otherwise, they will check whether the addressee DHT public key
is the DHT public key of one of the nodes in their Close List.  If it isn't,
they will drop the packet.  If it is they will resend the packet, unaltered, to
that DHT node.

DHT request packets are used for DHT public key packets (see
\href{#onion}{onion}) and NAT ping packets.

\begin{code}

-- | Pass on a request for a close node. Those for us are read by
-- 'Tox.DHT.Node.requestToUs'.
handleDhtRequestPacket :: DhtNodeMonad m => DhtRequestPacket -> m ()
handleDhtRequestPacket packet@DhtRequestPacket{ addresseePublicKey } = do
  keyPair <- getsDht DhtState.dhtKeyPair
  unless (addresseePublicKey == KeyPair.publicKey keyPair) . void . runMaybeT $ do
    node :: NodeInfo <- MaybeT $
      NodeList.lookupPublicKey addresseePublicKey <$> getsDht DhtState.dhtCloseList
    lift . Networked.sendPacket node . Packet PacketKind.Crypto $ packet

\end{code}

\subsection{NAT ping packets}

A NAT ping packet is sent as the payload of a DHT request packet.

We use NAT ping packets to see if a friend we are not connected to directly is
online and ready to do the hole punching.

\subsubsection{NAT ping request}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0xfe) \\
  \texttt{1}         & \texttt{uint8\_t} (0x00) \\
  \texttt{8}         & \texttt{uint64\_t} random number \\
\end{tabular}

\subsubsection{NAT ping response}

\begin{tabular}{l|l}
  Length             & Contents \\
  \hline
  \texttt{1}         & \texttt{uint8\_t} (0xfe) \\
  \texttt{1}         & \texttt{uint8\_t} (0x01) \\
  \texttt{8}         & \texttt{uint64\_t} random number (the same that was received in request) \\
\end{tabular}

\subsection{Effects of chosen constants on performance}
If the bucket size of the k-buckets were increased, it would increase the
amount of packets needed to check if each node is still alive, which would
increase the bandwidth usage, but reliability would go up.  If the number of
nodes were decreased, reliability would go down along with bandwidth usage.
The reason for this relationship between reliability and number of nodes is
that if we assume that not every node has its UDP ports open or is behind a
cone NAT it means that each of these nodes must be able to store a certain
number of nodes behind restrictive NATs in order for others to be able to find
those nodes behind restrictive NATs.  For example if 7/8 nodes were behind
restrictive NATs, using 8 nodes would not be enough because the chances of
some of these nodes being impossible to find in the network would be too high.

TODO(zugz): this seems a rather wasteful solution to this problem.

If the ping timeouts and delays between pings were higher it would decrease the
bandwidth usage but increase the amount of disconnected nodes that are still
being stored in the lists.  Decreasing these delays would do the opposite.

If the maximum size 8 of the DHT Search Entry Client Lists were increased
would increase the bandwidth usage, might increase hole punching efficiency on
symmetric NATs (more ports to guess from, see Hole punching) and might increase
the reliability.  Lowering this number would have the opposite effect.

The timeouts and number of nodes in lists for toxcore were picked by feeling
alone and are probably not the best values.  This also applies to the behavior
which is simple and should be improved in order to make the network resist
better to sybil attacks.

TODO: consider giving min and max values for the constants.

\begin{code}

{-------------------------------------------------------------------------------
 -
 - :: Tests.
 -
 ------------------------------------------------------------------------------}

type TestDhtNodeMonad = KeyedT (TimedT (RandT StdGen (NoLog (StateT DhtState (Networked.NetworkLogged Identity)))))
instance DhtNodeMonad TestDhtNodeMonad where
  getDhtState = get
  putDhtState = put

runTestDhtNode :: ArbStdGen -> Timestamp -> DhtState -> TestDhtNodeMonad a -> (a, DhtState)
runTestDhtNode seed time s =
  runIdentity
    . Networked.evalNetworkLogged
    . (`runStateT` s)
    . runNoLog
    . (`evalRandT` unwrapArbStdGen seed)
    . (`TimedT.runTimedT` time)
    . (`KeyedT.evalKeyedT` KeyedT.emptyKeyRing)

evalTestDhtNode :: ArbStdGen -> Timestamp -> DhtState -> TestDhtNodeMonad a -> a
evalTestDhtNode seed time s = fst . runTestDhtNode seed time s
execTestDhtNode :: ArbStdGen -> Timestamp -> DhtState -> TestDhtNodeMonad a -> DhtState
execTestDhtNode seed time s = snd . runTestDhtNode seed time s

initTestDhtState :: ArbStdGen -> Timestamp -> DhtState
initTestDhtState seed time =
  runIdentity
    . (`evalRandT` unwrapArbStdGen seed)
    $ MonadRandomBytes.newKeyPair >>= initDht time

-- | wrap StdGen so the Arbitrary instance isn't an orphan
newtype ArbStdGen = ArbStdGen { unwrapArbStdGen :: StdGen }
  deriving (Show)

instance Arbitrary ArbStdGen
  where arbitrary = ArbStdGen . mkStdGen <$> arbitrary

\end{code}
