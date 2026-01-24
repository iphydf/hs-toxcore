\subsection{Replies to RPC requests}
A \textit{reply} to a Request packet is a Response packet with the Request ID in
the Response packet set equal to the Request ID in the Request packet.  A
response is accepted if and only if it is the first received reply to a request
which was sent sufficiently recently, according to a time limit which depends on
the service.

\begin{code}
{-# LANGUAGE StrictData #-}
module Tox.DHT.PendingReplies
  ( PendingReplies
  , maxPendingReplies
  , empty
  , size
  , expectReply
  , checkExpectedReply
  , dropOlder
  ) where

import           Data.Foldable               (foldl', toList)
import           Data.Map                    (Map)
import qualified Data.Map.Strict             as Map
import           Data.Sequence               (Seq, ViewL (..), (|>))
import qualified Data.Sequence               as Seq

import           Tox.Core.Time               (Timestamp)
import qualified Tox.DHT.RpcPacket           as RpcPacket
import           Tox.Network.Core.NodeInfo   (NodeInfo)
import           Tox.Network.Core.PacketKind (PacketKind)

{-------------------------------------------------------------------------------
 -
 - :: Implementation.
 -
 ------------------------------------------------------------------------------}

maxPendingReplies :: Int
maxPendingReplies = 4096

-- | By request ID, to find a reply among many, and by time, to drop the old
-- ones without looking at the others.
data PendingReplies = PendingReplies
  { byId   :: Map RpcPacket.RequestId (PacketKind, NodeInfo, Timestamp)
  , byTime :: Map Timestamp (Seq RpcPacket.RequestId)
  } deriving (Eq, Read, Show)

empty :: PendingReplies
empty = PendingReplies Map.empty Map.empty

size :: PendingReplies -> Int
size = Map.size . byId

removeTime :: Timestamp -> RpcPacket.RequestId
  -> Map Timestamp (Seq RpcPacket.RequestId)
  -> Map Timestamp (Seq RpcPacket.RequestId)
removeTime time requestId = Map.update prune time
  where
    prune xs =
      let xs' = Seq.filter (/= requestId) xs
      in if Seq.null xs' then Nothing else Just xs'

evict :: Map RpcPacket.RequestId (PacketKind, NodeInfo, Timestamp)
  -> Map Timestamp (Seq RpcPacket.RequestId)
  -> PendingReplies
evict ids times
  | Map.size ids <= maxPendingReplies = PendingReplies ids times
  | otherwise = case Map.minViewWithKey times of
      Nothing -> PendingReplies ids times
      Just ((t, xs), rest) -> case Seq.viewl xs of
        EmptyL -> evict ids rest
        r :< rs ->
          let times' = if Seq.null rs then rest else Map.insert t rs rest
          in evict (Map.delete r ids) times'

expectReply :: Timestamp -> PacketKind -> NodeInfo -> RpcPacket.RequestId ->
  PendingReplies -> PendingReplies
expectReply time kind node requestId (PendingReplies ids times) =
  evict (Map.insert requestId (kind, node, time) ids) times''
  where
    times' = case Map.lookup requestId ids of
      Just (_, _, oldTime) -> removeTime oldTime requestId times
      Nothing              -> times
    times'' = Map.alter (Just . maybe (Seq.singleton requestId) (|> requestId)) time times'

checkExpectedReply :: Timestamp -> PacketKind -> NodeInfo -> RpcPacket.RequestId ->
  PendingReplies -> (Bool, PendingReplies)
checkExpectedReply cutoff kind node requestId pending@(PendingReplies ids times) =
  case Map.lookup requestId ids of
    Just (expected, asked, time) | expected == kind, asked == node, time >= cutoff ->
      (True, PendingReplies (Map.delete requestId ids) (removeTime time requestId times))
    _ -> (False, pending)

-- | Forgets requests sent before then.
dropOlder :: Timestamp -> PendingReplies -> PendingReplies
dropOlder time (PendingReplies ids times) =
  let (old, kept) = Map.spanAntitone (< time) times
  in PendingReplies (foldl' (flip Map.delete) ids (concatMap toList old)) kept

{-------------------------------------------------------------------------------
 -
 - :: Tests.
 -
 ------------------------------------------------------------------------------}

\end{code}
