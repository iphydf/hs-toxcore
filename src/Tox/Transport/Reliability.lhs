Data in the encrypted packets:

\begin{verbatim}
[our recvbuffers buffer_start, (highest packet number handled + 1), (big endian)]
[uint32_t packet number if lossless, sendbuffer buffer_end if lossy, (big endian)]
[data]
\end{verbatim}

Encrypted packets may be lossy or lossless.  Lossy packets are simply encrypted
packets that are sent to the other.  If they are lost, arrive in the wrong
order or even if an attacker duplicates them (be sure to take this into account
for anything that uses lossy packets) they will simply be decrypted as they
arrive and passed upwards to what should handle them depending on the data id.

Lossless packets are packets containing data that will be delivered in order by
the implementation of the protocol.  In this protocol, the receiver tells the
sender which packet numbers he has received and which he has not and the sender
must resend any packets that are dropped.  Any attempt at doubling packets will
cause all (except the first received) to be ignored.

Each lossless packet contains both a 4 byte number indicating the highest
packet number received and processed and a 4 byte packet number which is the
packet number of the data in the packet.

In lossy packets, the layout is the same except that instead of a packet
number, the second 4 byte number represents the packet number of a lossless
packet if one were sent right after.  This number is used by the receiver to
know if any packets have been lost.  (for example if it receives 4 packets with
numbers (0, 1, 2, 5) and then later a lossy packet with this second number as:
8 it knows that packets: 3, 4, 6, 7 have been lost and will request them)

Sometimes, packets wait in the send buffer, for example while a relay is busy.
Then the second number is the number of the first packet that was never sent.
Otherwise the receiver would request packets that are still on the way.

\begin{code}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE StrictData   #-}
module Tox.Transport.Reliability where

import           Control.Applicative  ((<|>))
import           Data.Binary.Get      (getRemainingLazyByteString, getWord32be,
                                       runGetOrFail)
import           Data.Binary.Put      (putByteString, putWord32be, runPut)
import           Data.ByteString       (ByteString)
import qualified Data.ByteString       as BS
import qualified Data.ByteString.Lazy  as LBS
import           Data.ByteString.Short (ShortByteString)
import qualified Data.ByteString.Short as SBS
import           Data.List             (nub)
import           Data.Map.Strict       (Map)
import qualified Data.Map.Strict       as Map
import           Data.Maybe           (fromMaybe, isJust)
import           Data.Set             (Set)
import qualified Data.Set             as Set
import           Data.Word            (Word32, Word8)

import qualified Tox.Core.Time        as Time
import           Tox.Core.Time        (TimeDiff, Timestamp)
import           Tox.Transport.Stream (Departure (..), News (..), Way (..))


-- | Maximum number of packets a 'PacketsArray' holds.
bufferSize :: Word32
bufferSize = 32768

maxCryptoPacketSize :: Int
maxCryptoPacketSize = 1400

-- | Maximum size of the data (packet ID included) in a data packet.
maxCryptoDataSize :: Int
maxCryptoDataSize = maxCryptoPacketSize - (1 + 2 + 4 + 4 + 16)

-- | Zero-padding alignment counted down from 'maxCryptoDataSize'.
cryptoMaxPadding :: Int
cryptoMaxPadding = 8

packetIdRequest :: Word8
packetIdRequest = 1


-- | Packets by number, from 'paStart' up to but not including 'paEnd'. Packet
-- number arithmetic wraps around.
data PacketsArray a = PacketsArray
  { paStart   :: Word32
  , paEnd     :: Word32
  , paPackets :: Map Word32 a
  } deriving (Eq, Show)

emptyArray :: PacketsArray a
emptyArray = PacketsArray 0 0 Map.empty

arrayLength :: PacketsArray a -> Word32
arrayLength a = paEnd a - paStart a

arrayRange :: PacketsArray a -> [Word32]
arrayRange a = take (fromIntegral $ arrayLength a) $ iterate (+ 1) (paStart a)

data SentPacket = SentPacket
  { spData      :: ShortByteString
  , spDeparture :: Maybe Departure -- ^ When we last sent it.
  , spResent    :: Bool
  } deriving (Eq, Show)

data ReliabilityState = ReliabilityState
  { rsSend   :: PacketsArray SentPacket
  , rsUnsent :: Set Word32
    -- ^ The packets in 'rsSend' that still need sending, or that we have to send
    -- again.
  , rsRecv   :: PacketsArray ShortByteString
  } deriving (Eq, Show)

initState :: ReliabilityState
initState = ReliabilityState emptyArray Set.empty emptyArray

-- | Filter elements in the half-open range @[from, to)@ using container span
-- and union. This handles 32-bit wrap-around.
keepFrom :: ((Word32 -> Bool) -> c -> (c, c)) -> (c -> c -> c) -> Word32 -> Word32 -> c -> c
keepFrom spanBelow union from to m
  | from <= to = fst . spanBelow (< to) . snd $ spanBelow (< from) m
  | otherwise  = snd (spanBelow (< from) m) `union` fst (spanBelow (< to) m)
\end{code}

How the reliability is achieved:

First it is important to say that packet numbers do roll over, the next number
after 0xFFFFFFFF (maximum value in 4 bytes) is 0.  Hence, all the mathematical
operations dealing with packet numbers are assumed to be done only on unsigned
32 bit integer unless said otherwise.  For example 0 - 0xFFFFFFFF would equal
to 1 because of the rollover.

When sending a lossless packet, the packet is created with its packet number
being the number of the last lossless packet created + 1 (starting at 0).  The
packet numbers are used for both reliability and in ordered delivery and so
must be sequential.

The packet is then stored along with its packet number in order for the peer to
be able to send it again if the receiver does not receive it.  Packets are only
removed from storage when the receiver confirms they have received them.

The receiver receives packets and stores them along with their packet number.
When a receiver receives a packet he stores the packet along with its packet
number in an array.  If there is already a packet with that number in the
buffer, the packet is dropped.  If the packet number is smaller than the last
packet number that was processed, the packet is dropped.  A processed packet
means it was removed from the buffer and passed upwards to the relevant module.

Assuming a new connection, the sender sends 5 lossless packets to the receiver:
0, 1, 2, 3, 4 are the packet numbers sent and the receiver receives: 3, 2, 0, 2
in that order.

The receiver will save the packets and discards the second packet with the
number 2, he has: 0, 2, 3 in his buffer.  He will pass the first packet to the
relevant module and remove it from the array but since packet number 1 is
missing he will stop there.  Contents of the buffer are now: 2, 3.  The
receiver knows packet number 1 is missing and will request it from the sender
by using a packet request packet:

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Sending.
 -
 ------------------------------------------------------------------------------}

-- | Return the assigned packet number.
addSent :: ByteString -> ReliabilityState -> Maybe (Word32, ReliabilityState)
addSent bytes rs
  | arrayLength send >= bufferSize = Nothing
  | otherwise = Just (num, rs
      { rsSend = send
          { paEnd     = num + 1
          , paPackets = Map.insert num (SentPacket (SBS.toShort bytes) Nothing False) (paPackets send)
          }
      , rsUnsent = Set.insert num (rsUnsent rs)
      })
  where
    send = rsSend rs
    num = paEnd send

markSent :: Departure -> Word32 -> ReliabilityState -> ReliabilityState
markSent departure num rs = rs
  { rsSend = send { paPackets = Map.adjust (\p -> p { spDeparture = Just departure }) num (paPackets send) }
  , rsUnsent = Set.delete num (rsUnsent rs)
  }
  where
    send = rsSend rs

-- | We have sent every packet before this number at least once.
sentEnd :: ReliabilityState -> Word32
sentEnd rs = fromMaybe (paEnd send) . Set.lookupMin $ Set.dropWhileAntitone hasLeft (rsUnsent rs)
  where
    send = rsSend rs
    hasLeft num = isJust $ spDeparture =<< Map.lookup num (paPackets send)

-- | Return unsent and requested packets in sequence order.
unsentPackets :: ReliabilityState -> [(Word32, ByteString)]
unsentPackets rs =
  [ (num, SBS.fromShort (spData p)) | num <- Set.toAscList from ++ Set.toAscList wrapped, Just p <- [Map.lookup num (paPackets send)] ]
  where
    send = rsSend rs
    -- Packet numbers below the buffer start have wrapped round. Sort them last.
    (wrapped, from) = Set.spanAntitone (< paStart send) (rsUnsent rs)

-- | How many packets are on the way, and whether the peer waits for one that got
-- lost.
sentWay :: ReliabilityState -> Way
sentWay rs = Way
  { wyPackets = Map.size (paPackets send) - Set.size (rsUnsent rs)
  , wyWaiting = Set.size (rsUnsent rs)
  , wyMissing = maybe False (spResent . snd) (oldest rs)
  }
  where
    send = rsSend rs

-- | Get the oldest packet that the peer hasn't acknowledged.
oldest :: ReliabilityState -> Maybe (Word32, SentPacket)
oldest rs = Map.lookupGE (paStart send) (paPackets send) <|> Map.lookupMin (paPackets send)
  where
    send = rsSend rs

-- | The oldest and the newest packet on the way.
ends :: ReliabilityState -> [(Word32, ByteString)]
ends rs =
  [ (n, SBS.fromShort (spData p)) | n <- nub $ maybe [] ((: [paEnd send - 1]) . fst) (oldest rs), Set.notMember n (rsUnsent rs), Just p <- [Map.lookup n (paPackets send)] ]
  where
    send = rsSend rs

-- | Send the oldest and the newest packet on the way again.
sendEndsAgain :: ReliabilityState -> ReliabilityState
sendEndsAgain rs = rs
  { rsSend = send { paPackets = foldr (Map.adjust $ \p -> p { spResent = True }) (paPackets send) nums }
  , rsUnsent = foldr Set.insert (rsUnsent rs) nums
  }
  where
    send = rsSend rs
    nums = map fst (ends rs)

-- | Send all unconfirmed packets again.
sendAllAgain :: ReliabilityState -> ReliabilityState
sendAllAgain rs = rs
  { rsSend = send { paPackets = (\p -> p { spResent = isJust (spDeparture p) }) <$> paPackets send }, rsUnsent = Map.keysSet (paPackets send) }
  where
    send = rsSend rs

-- | Acknowledge and drop all packets before this sequence number. A smaller number
-- says nothing new. Newer packets overtook that one.
clearSentUntil :: Word32 -> ReliabilityState -> Maybe (ReliabilityState, News)
clearSentUntil num rs
  | paStart send - num <= bufferSize = Just (rs, mempty)
  | num - paStart send > arrayLength send = Nothing
  | otherwise = Just
      ( rs
        { rsSend = send { paStart = num, paPackets = keepFrom Map.spanAntitone Map.union num (paEnd send) (paPackets send) }
        , rsUnsent = keepFrom Set.spanAntitone Set.union num (paEnd send) (rsUnsent rs)
        }
      , foldMap confirmed $ keepFrom Map.spanAntitone Map.union (paStart send) num (paPackets send)
      )
  where
    send = rsSend rs

-- | Report that a packet has arrived.
confirmed :: SentPacket -> News
confirmed p = News 1 (spDeparture p) (if spResent p then Nothing else spDeparture p) 0

-- | Queue requested packets for resend unless we just sent them. How long ago that
-- has to be depends on whether we already sent a packet again. A packet that left
-- before @since@ doesn't count as lost. Treat earlier packets as acknowledged. The
-- numbers count from @start@, so ignore a request that newer packets overtook.
handleRequest :: Timestamp -> Timestamp -> (Bool -> TimeDiff) -> Word32 -> ByteString -> ReliabilityState
              -> Maybe (ReliabilityState, News)
handleRequest now since wait start bytes rs = case BS.unpack bytes of
  ident : nums | ident == packetIdRequest, start == paStart send ->
    (\(ps, unsent, news) -> (rs { rsSend = send { paPackets = ps }, rsUnsent = unsent }, news))
      <$> go 1 nums (arrayRange send) (paPackets send, rsUnsent rs, mempty)
  _ -> Nothing
  where
    send = rsSend rs

    go :: Word32 -> [Word8] -> [Word32] -> (Map Word32 SentPacket, Set Word32, News)
       -> Maybe (Map Word32 SentPacket, Set Word32, News)
    go !n nums@(d:ds) (i:is) (!ps, !unsent, !news)
      | n == fromIntegral d = next 0 ds $ case Map.lookup i ps of
          Just p@SentPacket{ spDeparture = Just departure } | Set.notMember i unsent, Time.addTime (dpTime departure) (wait (spResent p)) < now ->
            ( Map.insert i p { spResent = True } ps, Set.insert i unsent
            , news <> mempty { nwLost = if dpTime departure < since then 0 else 1 } )
          _ -> (ps, unsent, news)
      | Map.null ps && Set.null unsent = next n nums (ps, unsent, news)
      | otherwise = next n nums (Map.delete i ps, Set.delete i unsent, news <> foldMap confirmed (Map.lookup i ps))
      where
        next 255 (0:ds') acc = go 1 ds' is acc
        next 255 _       _   = Nothing
        next n'  ds'     acc = go (n' + 1) ds' is acc
    go _ _ _ acc = Just acc


{-------------------------------------------------------------------------------
 -
 - :: Receiving.
 -
 ------------------------------------------------------------------------------}

-- | Return 'Nothing' for duplicates and for packets that we have no room for.
addReceived :: Word32 -> Word32 -> ByteString -> ReliabilityState -> Maybe ReliabilityState
addReceived room num bytes rs
  | num - paStart recv >= room = Nothing
  | Map.member num (paPackets recv) = Nothing
  | otherwise = Just rs { rsRecv = recv
      { paEnd     = if num - paStart recv >= arrayLength recv then num + 1 else paEnd recv
      , paPackets = Map.insert num (SBS.toShort bytes) (paPackets recv)
      } }
  where
    recv = rsRecv rs

-- | Dequeue up to this many in-order received packets. Remaining packets stay
-- buffered until read.
takeReceived :: Int -> ReliabilityState -> ([ByteString], ReliabilityState)
takeReceived n rs = go n [] (rsRecv rs)
  where
    go left acc recv = case Map.lookup (paStart recv) (paPackets recv) of
      Just bytes | left > 0, paStart recv /= paEnd recv ->
        go (left - 1) (SBS.fromShort bytes : acc) recv
          { paStart   = paStart recv + 1
          , paPackets = Map.delete (paStart recv) (paPackets recv)
          }
      _ -> (reverse acc, rs { rsRecv = recv })

-- | The number of packets that wait in the receive buffer.
receivedCount :: ReliabilityState -> Int
receivedCount = Map.size . paPackets . rsRecv

-- | Return 'True' if 'takeReceived' can yield the next in-order packet.
receivedReady :: ReliabilityState -> Bool
receivedReady rs = paStart recv /= paEnd recv && Map.member (paStart recv) (paPackets recv)
  where
    recv = rsRecv rs

-- | The peer has sent every lossless packet before this number.
setReceivedEnd :: Word32 -> ReliabilityState -> Maybe ReliabilityState
setReceivedEnd num rs
  | num - paStart recv > bufferSize = Nothing
  | num - paEnd recv > bufferSize = Nothing
  | otherwise = Just rs { rsRecv = recv { paEnd = num } }
  where
    recv = rsRecv rs

-- | A request for the packets missing from the receive buffer, at most
-- @maxLength@ bytes long. We only ask for packets that we have room for.
requestPacket :: Word32 -> Int -> ReliabilityState -> ByteString
requestPacket room maxLength rs =
  BS.pack $ packetIdRequest : take (maxLength - 1) (go 1 . take (fromIntegral room) $ arrayRange recv)
  where
    recv = rsRecv rs

    go :: Word32 -> [Word32] -> [Word8]
    go _ [] = []
    go n (i:is)
      | Map.notMember i (paPackets recv) = fromIntegral n : go 1 is
      | n == 255                         = 0 : go 1 is
      | otherwise                        = go (n + 1) is
\end{code}

data ids:

\begin{tabular}{l|l}
  ID   & Data \\
  \hline
  0    & padding (skipped until we hit a non zero (data id) byte) \\
  1    & packet request packet (lossy packet) \\
  2    & connection kill packet (lossy packet) \\
  ...  & ... \\
  16+  & reserved for Messenger usage (lossless packets) \\
  192+ & reserved for Messenger usage (lossy packets) \\
  255  & reserved for Messenger usage (lossless packet) \\
\end{tabular}

Connection kill packets tell the other that the connection is over.

Packet numbers are the first byte of data in the packet.

packet request packet:

\begin{verbatim}
[uint8_t (1)][uint8_t num][uint8_t num][uint8_t num]...[uint8_t num]
\end{verbatim}

Packet request packets are used by one side of the connection to request
packets from the other.  To create a full packet request packet, the one
requesting the packet takes the last packet number that was processed (sent to
the relevant module and removed from the array (0 in the example above)).
Subtract the number of the first missing packet from that number (1 - 0) = 1.
Which means the full packet to request packet number 1 will look like:

\begin{verbatim}
[uint32_t 1]
[uint32_t 0]
[uint8_t 1][uint8_t 1]
\end{verbatim}

If packet number 4 was being requested as well, take the difference between the
packet number and the last packet number being requested (4 - 1) = 3.  So the
packet will look like:

\begin{verbatim}
[uint32_t 1]
[uint32_t 0]
[uint8_t 1][uint8_t 1][uint8_t 3]
\end{verbatim}

But what if the number is greater than 255? Let's say the peer needs to request
packets 3, 6, 1024, the packet will look like:

\begin{verbatim}
[uint32_t 1]
[uint32_t 2]
[uint8_t 1][uint8_t 3][uint8_t 3][uint8_t 0][uint8_t 0][uint8_t 0][uint8_t 253]
\end{verbatim}

Each 0 in the packet represents adding 255 until a non 0 byte is reached which
is then added and the resulting requested number is what is left.

This request is designed to be small when requesting packets in real network
conditions where the requested packet numbers will be close to each other.
Putting each requested 4 byte packet number would be very simple but would make
the request packets unnecessarily large which is why the packets look like
this.

When a request packet is received, it will be decoded and all packets in
between the requested packets will be assumed to be successfully received by
the other.

Packet request packets are sent at least every 1 second in toxcore and more
when packets are being received.

The current formula used is (note that this formula is likely sub-optimal):

\begin{verbatim}
REQUEST_PACKETS_COMPARE_CONSTANT = 50.0 double request_packet_interval =
(REQUEST_PACKETS_COMPARE_CONSTANT /
(((double)num_packets_array(&conn->recv_array) + 1.0) / (conn->packet_recv_rate
+ 1.0)));
\end{verbatim}

\texttt{num\_packets\_array(&conn->recv\_array)} returns the difference between
the highest packet number received and the last one handled.  In the toxcore
code it refers to the total size of the current array (with the holes which are
the placeholders for not yet received packets that are known to be missing).

\texttt{conn->packet\_recv\_rate} is the number of data packets successfully
received per second.

This formula was created with the logic that the higher the 'delay' in packets
(\texttt{num\_packets\_array(&conn->recv\_array)}) vs the speed of packets
received, the more request packets should be sent.

A peer that has heard nothing from another over UDP for 8 seconds, counted in
whole seconds, may send to it through TCP relays instead.  So while a peer wants
to stay on UDP, it should send something there well within 8 seconds, such as a
request packet.

Requested packets are resent every time they can be resent as in they will obey
the congestion control and not bypass it.  They are resent once, subsequent
request packets will be used to know if the packet was received or if it should
be resent.

\begin{code}
{-------------------------------------------------------------------------------
 -
 - :: Data packet contents.
 -
 ------------------------------------------------------------------------------}

encodeData :: Word32 -> Word32 -> ByteString -> ByteString
encodeData bufferStart num bytes = LBS.toStrict . runPut $ do
  putWord32be bufferStart
  putWord32be num
  putByteString $ BS.replicate padding 0
  putByteString bytes
  where
    padding = (maxCryptoDataSize - BS.length bytes) `mod` cryptoMaxPadding

-- | Decode the peer buffer start, packet number and unpadded payload.
decodeData :: ByteString -> Maybe (Word32, Word32, ByteString)
decodeData bytes =
  case runGetOrFail header (LBS.fromStrict bytes) of
    Right (_, _, (bufferStart, num, rest))
      | not (BS.null payload) -> Just (bufferStart, num, payload)
      where
        payload = BS.dropWhile (== 0) $ LBS.toStrict rest
    _ -> Nothing
  where
    header = (,,) <$> getWord32be <*> getWord32be <*> getRemainingLazyByteString
\end{code}
