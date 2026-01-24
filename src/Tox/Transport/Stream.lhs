\section{Congestion control}

Congestion control decides how fast we send to a friend.  Nobody tells us how fast the
way is.  If we send too slowly, a photo takes long.  If we send too fast, our packets
wait in a queue, such as the one in the router at home or in the modem of a phone.
Everything else waits there as well, for example a call.  When the queue is full,
packets get lost.

Only the sender decides how fast it sends.  The packets on the wire stay the same,
so a client can use any algorithm, whatever its friends use.  This section
describes the one that we recommend.  An implementation doesn't have to look like
the code here, but the rules in the text should be the same.

\subsection{Why it measures}

At home and on the road, different things go wrong:

\begin{itemize}
  \item Weak Wi-Fi loses packets while the line is almost empty.  An algorithm that
    slows down after each loss nearly stops there.
  \item In a mobile network, few packets get lost.  But the speed can change by a
    factor of 10 within a second, and packets that are too many pile up in the phone
    itself.
\end{itemize}

We still use the same algorithm in both places.  The slowest part of the way can be
on the other side, while we are at home.  And on a train, everything changes before
a client could notice.  So we keep measuring how fast packets arrive and how long they
take.

\subsection{What we hear from the friend}

Every packet from the friend says up to where it has everything.  A request packet
also lists the packets that are missing after that.  We call both of them a report if
they say something new.  There's one between every 50 milliseconds and every second.

All packets before the last missing one have arrived, except for the ones in the list.
We know nothing about the packets after that.  They may have arrived long ago.

So after a loss, we don't hear about anything new until the missing packet has
arrived.  The rules below allow for that.  An implementation that forgets it gets
slower with each loss.

\subsection{What we measure}

A packet is on the way from the time we send it until a report says that it has
arrived or is missing.  When we send it again, it's on the way again.

\begin{itemize}
  \item \textbf{Round trip:} The time from sending a packet until the report.  We take
    the newest packet that has arrived, but only from those that we sent once,
    because we can't know which copy has arrived.  We need the shortest round trip of
    the last 10 seconds, the shortest one of the last 0.4 seconds, and the average.
    For somebody else's queue, we also need the shortest one of the last two minutes.
    Each new one counts for one eighth of the average.  Before the first one, we use
    0.1 seconds for the shortest and a second for the average.
  \item \textbf{Report interval:} The average time between two reports that say that
    something has arrived, calculated in the same way.  It starts at 50 milliseconds.
    We count at least 10 milliseconds and at most a second, and nothing if no packet
    was on the way in between.
  \item \textbf{Round:} A round ends when a packet arrives that we sent after the last
    round had ended.  The round time is the sum of the shortest round trip and the
    report interval.  That's how long a round takes without a queue.
  \item \textbf{Speed:} How many packets arrive in a second, see below.
  \item \textbf{Queue:} The shortest round trip of the last 0.4 seconds, minus the
    shortest one of the last 10 seconds, minus the time between two packets at our
    speed.  If even the fastest packet had to wait, the queue doesn't go away by
    itself.
\end{itemize}

We don't have to remember all of these values.  For the last 10 seconds, the code here
only knows the shortest round trip of the current 5 seconds and of the 5 seconds
before.  For the last 0.4 seconds, a period is 0.2 seconds long, and for the last two
minutes, it's a minute long.

To measure the speed, we note down four things with each packet when it leaves:

\begin{itemize}
  \item the current time,
  \item the number of packets that have arrived so far,
  \item the time of the last report that something has arrived,
  \item the time when the newest packet that has arrived left.
\end{itemize}

If nothing else is on the way, the last two are the current time.

From each report, we take the newest packet that has arrived, and count how many have
arrived since it left.  We divide their number by the longer one of two times: how
long they took to arrive, and how long we took to send them.

\begin{verbatim}
count    = packets arrived until now - packets arrived when it left
interval = max(now          - last report when it left,
               when it left - when the newest one that had arrived by then left)
speed    = count / interval
\end{verbatim}

For example, a packet leaves at 1.00 s.  By then, 200 packets have arrived.  The last
report came at 0.98 s, and the newest packet in it had left at 0.92 s.  At 1.10 s, we
hear that our packet has arrived, and that makes 260.  So 60 packets arrived in the
longer one of 0.12 s and 0.08 s, and the speed is 500 packets per second.

One measurement can be far too low, because a loss hides the packets after it.  Then
the missing packet arrives, all of them count at once, and the next measurement is
far too high.  If we believed it, we would lose twice as many packets.  So we do two
things:

\begin{itemize}
  \item We don't believe more than 1.1 times the average speed of the last 0.4
    seconds.  This doesn't apply during the start and during a call, because we change
    our own speed too much then.
  \item We use the best speed of a longer time, see below.
\end{itemize}

\subsection{How fast we send}

We are in one of three modes:

\begin{tabular}{l|l|l}
  Mode     & We send at                 & It ends \\
  \hline
  Start    & 2 times the best speed     & when 3 rounds in a row weren't faster, \\
           &                            & or one if the queue grows \\
  Steady   & the best speed             & after 3 rounds \\
  Try      & 1.25 times the best speed  & after 2 rounds \\
\end{tabular}

A round of the start is faster if the best speed is a quarter higher than after the
last faster one.  The queue grows if the last two reports came late: their round trips
were more than 20 milliseconds longer than the shortest one of the round before.  Then
the line is full, and we would only lose packets.  If the queue grows but the round was
faster, we go on.  Somebody else may fill it, and we only get our part of the line if we
send more.

After the start, steady rounds and tries follow each other.
There's no try while the queue is longer than 20 milliseconds.  Steady rounds are
15\% slower then, until it's gone.

A try takes two rounds, because its packets arrive one round later.  If two tries in a
row raise the best speed by a tenth each, we go back to the start, because the line
has much more room.

Three steady rounds are a cycle, together with the try after them if there's one.  The
start is part of the first cycle.  The best speed is the highest one that we measured
in this cycle and the one before.  We never send less than 8 packets in a round time.
If we did, the friend would report less often, and we could never get faster again.

\subsection{How much we send}

We save up credit at this speed.  Each packet costs one, even if we send it again.  We
can have credit for 0.1 seconds, or for 8 packets if that's more.  So clients that only
run every 50 milliseconds can use the whole line.  At first, we have credit for 8
packets.

It's better to send a few packets often than many at once, because a long burst doesn't
fit into a short queue.  So we send again once we have credit for 16 packets, or after
10 milliseconds if that's sooner.  It doesn't have to be more often than every
millisecond.

Packets that were reported missing go first.  New packets of a file also have to wait
for a limit, because the line can get slower at any time.  So many packets may be on
the way:

\begin{verbatim}
limit = speed * (round time + 50 ms)
        + speed * round time,          if something is missing
        twice as much,                 during the start
        1.5 times as much,             if somebody else fills the queue
        at least 8,
        16 before we have measured anything
\end{verbatim}

While something is missing, we hear about later packets one round later.  That's why
the limit is higher then.

The limit is only for new packets.  If a missing packet had to wait for it, nothing
would move for a while.  Everything that has arrived after the missing packet counts
as on the way until the friend gets it.

The connection to a relay can be busy.  The packets that wait for it count as well, for
the credit and for the limit.  If they didn't, there would always be room for one more,
and the next message would have to wait behind a whole film.

When a packet is reported missing, later ones have arrived.  So we send it again if we
sent it longer ago than the shortest round trip.  If we already sent it again, that
has to be longer ago than the average round trip.  Before that, the report can be
older than the last copy.

Text messages and other small packets don't wait for credit or the limit.  But they
use up credit as well.

\subsection{When the friend is silent}

If nothing arrives at the friend, it only reports once a second, or never.  A missing
packet can get lost again, and so can a report.  If the last packets of a file get
lost, the friend doesn't even know about them.

So if we sent something and haven't heard anything for two average round trips and 0.1
seconds, we send the oldest and the newest packet on the way again.  The friend waits for
the oldest one, and the newest one tells it what else is missing.  Two new packets may
leave as well, whatever the limit is, because a friend that has everything only reports
after something new.  As long as we don't hear anything, we wait twice as long each time,
but at most 2 seconds.

The 0.1 seconds are for friends that wait a bit before they report a single packet.

The friend can do the same.  If we get a packet that we already have, we report again.

When the friend answers after such a silence, the packets that left before say nothing
about the line.  If a phone slept for 12 seconds, the line didn't need 12 seconds for
them.  The phone also missed thousands of packets.  A report can only name some of them,
and names others each time when one arrives.  So these packets don't count as lost, and
their round trips don't count.  Only the average gets them, as two average round trips
and 0.1 seconds at most.  We also forget the queue.

\subsection{When the line gets slower}

If the queue is longer than 0.25 seconds, the line is busy all the time.  Then it can't
carry more than the packets that arrive.  With each report, we lower the best speed to
the average speed of the last 0.4 seconds, but by at most 30\% in 0.1 seconds.

This can't wait for the end of a round.  If the line gets 40 times slower, the queue
is suddenly some seconds long, and a round takes just as long.

\subsection{When somebody else fills the queue}

TCP only slows down when packets get lost.  While somebody uploads a backup, the queue of
many routers is longer than 0.1 seconds all the time.  If we slowed down for it, the
backup would get nearly the whole line, and a photo would take minutes.

Our own queue goes away when we slow down for it.  So if the queue has been longer than
0.1 seconds for a second, we find out whose it is.  The shortest round trip of the last
10 seconds can already include such a queue.  That's why we compare with the shortest
one of the last two minutes here.

\begin{enumerate}
  \item We send at half the best speed for a second.
  \item Our own queue would be half a second shorter then, or gone.  If the line got
    slower, the queue would be longer.  If it lost less than half of its length and
    less than 0.25 seconds, and isn't 1.3 times as long, somebody else filled the gap.
\end{enumerate}

Then we ignore the queue, and the limit is 1.5 times as high.  We check again after 10
seconds.  When the queue was shorter than 0.1 seconds for 2 seconds, we go back to the
usual rules.

There are two cases in which we can't find out anything, so the usual rules apply:

\begin{itemize}
  \item We sent files to other friends in the last second.  Those would fill the gap.
  \item The queue is longer than 2 seconds.  Then all packets that we hear about left
    before we slowed down.
\end{itemize}

\subsection{When packets get lost}

We look at the loss at the end of a round, once 200 packets or more have arrived or
got lost.  The usual loss is the lowest one of the last 8 times, or nothing the first
two times, but at most 5\%.  It's what the line loses anyway, such as weak Wi-Fi.  If
more than that always gets lost, we always send too fast.

If we lose more than 3 times the usual loss plus 3\%, we send too fast.  We lower the
best speed to 70\% and go to the steady mode.  During the start, we only go to the
steady mode.  Without this rule, other people on a fast line get much less.

A packet only counts as lost if we hear about it within two average round trips and 0.1
seconds.  A request can only name some of the missing packets, and names others when
those have arrived.  If thousands of them got lost at once, we would slow down again and
again for the same loss.

\subsection{During a call}

A call matters more than a file, and it doesn't matter which friend gets the file.
While we send sound or video to anybody, and for a second after that:

\begin{itemize}
  \item Steady rounds are 20\% slower.
  \item The limit doesn't include the extra 50 milliseconds.
  \item We follow a slower line when the queue is longer than 20 milliseconds, not
    only at 0.25 seconds.
  \item We don't check whose queue it is.  All of it delays the call.
\end{itemize}

\subsection{When there's little to send}

If the client has less to send than the line can carry, the speed that we measure is
the speed of the client.  There's nothing more to send if there has been room for new
packets for 0.1 seconds without a break.  So a file has to use all of the room, not
all but a few packets.

We mark all packets that leave from then on, until everything on the way has arrived.
Text messages don't wait for the limit, so thousands of them can be on the way if the
friend's client is slow.  Then we stop after as many packets as the limit allows.
A measurement with a marked packet only counts if it's higher than the best speed.  A
round that ends with a marked packet doesn't change the mode, unless we lost too much.
Our own computer can be too slow for the best speed, and still too fast for the friend.

If no measurement counts for 10 seconds, we forget the speed and start again without
marks.  When the
way to the friend changes, such as from a relay to a direct one, we forget everything
except the average round trip.  The packets that left before say nothing about the new
way, as after a silence.

\subsection{Step by step}

With each report, we do this in order:

\begin{itemize}
  \item Count the packets that have arrived and those that got lost, and add the report
    interval.
  \item Add the round trip.
  \item Measure the speed.
  \item If the queue is longer than 0.1 seconds, find out whose it is.
  \item If the queue is too long and not somebody else's, follow the slower line.
  \item If the newest packet left after the last round had ended, end this round.  First
    look at the loss, then change the mode.
  \item Save up credit, and send the missing packets.
\end{itemize}

Before we send something, we save up credit and check if the friend has been silent for
too long.  Missing packets go before new ones.

\subsection{Values}

The exact values don't matter much.  We tried half and twice as much for most of them,
and the results changed by a few percent.  Two rules matter most.  The best speed must
remember more than one try, and the usual loss must not slow us down.  Without one of
them, a file takes three times as long on bad Wi-Fi.  And we must find out whose queue
it is even if it's short.  If we only do that from 0.25 seconds on, a film from a phone
takes twice as long while somebody else uploads something.

To check an implementation, let it send a file over a simulated line.  The file takes 2
seconds on an empty line.  Until all of it has arrived, it should use at least this
part of the line.  The losses are random, so a few of 100 runs can be slower.

\begin{tabular}{l|l|l|l|l|l|r}
  Line            & Speed      & Round trip & Jitter & Loss  & Queue  & Part \\
  \hline
  DSL             & 2 Mbit/s   & 40 ms      &        &       & 1 s    & 90\% \\
  Wi-Fi           & 10 Mbit/s  & 20 ms      & 3 ms   & 1\%   & 0.1 s  & 65\% \\
  weak Wi-Fi      & 10 Mbit/s  & 20 ms      & 5 ms   & 5\%   & 0.1 s  & 60\% \\
  far away        & 5 Mbit/s   & 250 ms     &        & 0.3\% & 0.2 s  & 40\% \\
\end{tabular}

\begin{code}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE StrictData #-}
module Tox.Transport.Stream
    ( Congestion (..)
    , Trips (..)
    , Mark (..)
    , Mode (..)
    , Departure (..)
    , News (..)
    , Way (..)
    , Queue (..)
    , Load (..)
    , initState
    , unknown
    , speed
    , pace
    , roundTime
    , queueTime
    , limit
    , credit
    , room
    , nextCredit
    , nextRoom
    , resendAfter
    , knownSince
    , lostSince
    , silentAt
    , patience
    , bePatient
    , refill
    , depart
    , silent
    , hear
    , changeWay
    ) where

import           Data.Maybe    (fromMaybe, isJust)

import qualified Tox.Core.Time as Time
import           Tox.Core.Time (TimeDiff, Timestamp)

-- | Packets per second.
type Speed = Double

data Mode
  = Start
  | Steady Int -- ^ For this many rounds, the current one included.
  | Try Int
  deriving (Eq, Show)

-- | The shortest round trip of this period, and of the one before.
data Trips = Trips
  { trSince  :: Timestamp
  , trNow    :: TimeDiff
  , trBefore :: Maybe TimeDiff
  } deriving (Eq, Show)

-- | How many packets had arrived at the first report of a period.
data Mark = Mark Timestamp Int
  deriving (Eq, Show)

-- | State of the connection when a packet left.
data Departure = Departure
  { dpTime    :: Timestamp
  , dpArrived :: Int       -- ^ How many packets had arrived by then.
  , dpHeard   :: Timestamp -- ^ When we heard about the last one of them.
  , dpNewest  :: Timestamp -- ^ When the newest one of them had left.
  , dpIdle    :: Bool      -- ^ The client had nothing more to send.
  } deriving (Eq, Show)

-- | Count of the packets between us and the friend.
data Way = Way
  { wyPackets :: Int  -- ^ On the way.
  , wyWaiting :: Int  -- ^ We couldn't send them yet, for example because the relay is busy.
  , wyMissing :: Bool -- ^ Whether the friend waits for a packet that got lost.
  } deriving (Eq, Show)

-- | Summary of a report.
data News = News
  { nwArrived :: Int             -- ^ How many packets it confirms.
  , nwNewest  :: Maybe Departure -- ^ The newest one of them.
  , nwOnce    :: Maybe Departure -- ^ The newest one that we sent only once.
  , nwLost    :: Int             -- ^ How many packets we have to send again.
  } deriving (Eq, Show)

instance Semigroup News where
  a <> b = News
    { nwArrived = nwArrived a + nwArrived b
    , nwNewest  = newest nwNewest
    , nwOnce    = newest nwOnce
    , nwLost    = nwLost a + nwLost b
    }
    where newest f = if fmap dpTime (f a) > fmap dpTime (f b) then f a else f b

instance Monoid News where
  mempty = News 0 Nothing Nothing 0

-- | The kind of data that we send to all friends together.
data Load
  = Normal       -- ^ Messages, and files to one friend at most.
  | SeveralFiles -- ^ Files to several friends.
  | Call         -- ^ Sound or video.
  deriving (Eq, Show)

-- | A queue that doesn't go away.
data Queue = Queue
  { quForeign :: Bool      -- ^ Somebody else fills it.
  , quChecked :: Timestamp -- ^ When we last checked that or had no such queue.
  , quLong    :: Timestamp -- ^ When it was last longer than 0.1 seconds.
  , quSlow    :: Maybe (Timestamp, Double)
    -- ^ Since when we send slowly to find out, and how long the queue was then.
  } deriving (Eq, Show)

data Congestion = Congestion
  { ccMode      :: Mode
  , ccBest      :: Speed           -- ^ The best speed since the last try.
  , ccOldBest   :: Speed           -- ^ The best speed between the two tries before.
  , ccCompare   :: Speed           -- ^ What a round of the start or a try has to beat.
  , ccCount     :: Int             -- ^ Rounds of the start that weren't faster, or good tries in a row.
  , ccRoundEnd  :: Int             -- ^ The round ends with a packet that left after this many had arrived.
  , ccArrived   :: Int             -- ^ How many packets have arrived.
  , ccHeard     :: Timestamp       -- ^ When we heard about the last one.
  , ccNewest    :: Timestamp       -- ^ When the newest one of them had left.
  , ccSent      :: Timestamp       -- ^ When we first sent something after that, or when the friend was last silent.
  , ccSilences  :: Int             -- ^ How often the friend was silent since the last report.
  , ccSince     :: Timestamp       -- ^ We learn nothing about the line from packets that left before this.
  , ccLeast     :: Double          -- ^ The limit is never lower.
  , ccMeasured  :: Timestamp       -- ^ When a measurement last counted.
  , ccShortest  :: Maybe Trips     -- ^ In periods of 5 seconds.
  , ccRecent    :: Maybe Trips     -- ^ In periods of 0.2 seconds.
  , ccAverage   :: Maybe TimeDiff
  , ccThisRound :: Maybe TimeDiff  -- ^ The shortest round trip of this round.
  , ccLastRound :: Maybe TimeDiff  -- ^ The shortest one of the round before.
  , ccLate      :: Int             -- ^ How many reports in a row came late.
  , ccInterval  :: TimeDiff
  , ccMark      :: Mark            -- ^ In periods of 0.2 seconds.
  , ccOldMark   :: Mark            -- ^ The one before.
  , ccLowest    :: Maybe Trips     -- ^ The shortest round trips of the last two minutes.
  , ccQueue     :: Queue
  , ccFollowed  :: Timestamp       -- ^ When we last compared our speed with a slower line.
  , ccLost      :: Int             -- ^ Packets since we last looked at the loss.
  , ccCounted   :: Int
  , ccLosses    :: [Double]        -- ^ The last 8 times that we looked.
  , ccCredit    :: Double
  , ccRefilled  :: Timestamp
  , ccRoomSince :: Maybe Timestamp -- ^ Since when there has been room for new packets.
  , ccIdleUntil :: Int             -- ^ The client had nothing more to send, until more packets than this have arrived.
  , ccLoad      :: Load
  } deriving (Eq, Show)

initState :: Timestamp -> Congestion
initState now = Congestion
  { ccMode      = Start
  , ccBest      = 0
  , ccOldBest   = 0
  , ccCompare   = 0
  , ccCount     = 0
  , ccRoundEnd  = 0
  , ccArrived   = 0
  , ccHeard     = now
  , ccNewest    = now
  , ccSent      = now
  , ccSilences  = 0
  , ccSince     = now
  , ccLeast     = leastPackets
  , ccMeasured  = now
  , ccShortest  = Nothing
  , ccRecent    = Nothing
  , ccAverage   = Nothing
  , ccThisRound = Nothing
  , ccLastRound = Nothing
  , ccLate      = 0
  , ccInterval  = Time.milliseconds 50
  , ccMark      = Mark now 0
  , ccOldMark   = Mark now 0
  , ccLowest    = Nothing
  , ccQueue     = Queue False now now Nothing
  , ccFollowed  = now
  , ccLost      = 0
  , ccCounted   = 0
  , ccLosses    = []
  , ccCredit    = leastPackets
  , ccRefilled  = now
  , ccRoomSince = Nothing
  , ccIdleUntil = -1
  , ccLoad      = Normal
  }

-- | Before we have measured anything, this many packets may be on the way.
firstPackets :: Double
firstPackets = 16

-- | We always send this many packets in a round time.
leastPackets :: Double
leastPackets = 8

-- | We made a queue of this length ourselves, so we slow down until it's gone.
longQueue, tooLongQueue :: TimeDiff
longQueue    = Time.milliseconds 20
tooLongQueue = Time.milliseconds 250

-- | We remember the shortest round trip and the speed for two long periods, and recent
-- values for two short ones.
long, short :: TimeDiff
long  = Time.seconds 5
short = Time.milliseconds 200

steady :: Mode
steady = Steady 3


{-------------------------------------------------------------------------------
 -
 - :: Sending.
 -
 ------------------------------------------------------------------------------}

shortest :: Trips -> TimeDiff
shortest trips = maybe id min (trBefore trips) (trNow trips)

shortestTrip :: Congestion -> TimeDiff
shortestTrip = maybe (Time.milliseconds 100) shortest . ccShortest

-- | Get the duration of a round without a queue in seconds.
roundTime :: Congestion -> Double
roundTime cc = Time.toSeconds (shortestTrip cc + ccInterval cc)

-- | Check that we haven't measured anything yet.
unknown :: Congestion -> Bool
unknown cc = ccBest cc <= 0 && ccOldBest cc <= 0

inCall :: Congestion -> Bool
inCall cc = ccLoad cc == Call

-- | The best speed.
speed :: Congestion -> Speed
speed cc = maximum [leastPackets / roundTime cc, ccBest cc, ccOldBest cc]

-- | Get the time that even the fastest packets have to wait in seconds.
queueTime :: Congestion -> Double
queueTime cc = case ccRecent cc of
  Nothing     -> 0
  Just recent -> Time.toSeconds (shortest recent - shortestTrip cc) - 1 / speed cc

hasQueue :: Congestion -> Bool
hasQueue cc = queueTime cc > Time.toSeconds longQueue

-- | Check if we should slow down for the queue.
yields :: Congestion -> Bool
yields cc = hasQueue cc && not (quForeign $ ccQueue cc)

-- | How fast we send.
pace :: Congestion -> Speed
pace cc = speed cc * case ccMode cc of
  _ | isJust (quSlow $ ccQueue cc) -> 0.5
  Start    -> 2
  Try _    -> 1.25
  Steady _ -> (if yields cc then 0.85 else 1) * (if inCall cc then 0.8 else 1)

-- | How many packets may be on the way before we send a new one.
limit :: Way -> Congestion -> Double
limit way cc = max (ccLeast cc) $
  if unknown cc then firstPackets else start * speed cc * (roundTime cc + extra + hidden)
  where
    start | ccMode cc == Start = 2
          | quForeign (ccQueue cc) = 1.5
          | otherwise = 1
    extra = if inCall cc then 0 else 0.05
    -- We hear about later packets when the missing one has arrived.
    hidden = if wyMissing way then roundTime cc else 0

-- | How many packets we may send now. This is for the missing ones. They don't
-- wait for the limit.
credit :: Congestion -> Int
credit = max 0 . floor . ccCredit

-- | How many new packets we may send now.
room :: Way -> Congestion -> Int
room way cc = max 0 $ min (credit cc) (floor (limit way cc) - wyPackets way) - wyWaiting way

-- | When we have credit for the next packets. We wait for a few at once, so that we
-- don't wake up for each of them. A longer burst doesn't fit into a short queue.
nextCredit :: Congestion -> Maybe Timestamp
nextCredit cc
  | ccCredit cc >= few = Nothing
  | otherwise = Just . Time.addTime (ccRefilled cc) . Time.milliseconds . ceiling $ 1000 * (few - ccCredit cc) / pace cc
  where
    few = max 1 $ min 16 (pace cc / 100)

-- | When there's room for new packets. If the limit holds us back, we wait for the
-- next report.
nextRoom :: Way -> Congestion -> Maybe Timestamp
nextRoom way cc
  | fromIntegral (wyPackets way) + 1 > limit way cc = Nothing
  | otherwise = nextCredit cc

-- | Send a missing packet again if we last sent it longer ago than this. It depends
-- on whether we already sent it again.
resendAfter :: Bool -> Congestion -> TimeDiff
resendAfter again
  | again = fromMaybe (Time.seconds 1) . ccAverage
  | otherwise = shortestTrip

-- | When the friend has been silent for too long. Then we send the oldest and the
-- newest packet on the way again.
silentAt :: Way -> Congestion -> Maybe Timestamp
silentAt way cc
  | wyPackets way == 0 = Nothing
  | otherwise = Just . Time.addTime (max (ccHeard cc) (ccSent cc)) . max (patience cc) . min (Time.seconds 2) $
      2 ^ min 5 (ccSilences cc) * patience cc

-- | The friend should answer within this time.
patience :: Congestion -> TimeDiff
patience cc = Time.ofSeconds $ 2 * Time.toSeconds (resendAfter True cc) + 0.1

-- | The friend was silent for this time, but only needs longer to answer. If we send a
-- packet again, we can't measure how long.
bePatient :: Congestion -> Congestion
bePatient cc = cc { ccAverage = Just $! patience cc }

-- | Get 'ccSince' for a report that arrives now. If the friend was silent for too long,
-- that's the current time.
knownSince :: Timestamp -> Congestion -> Timestamp
knownSince now cc
  | ccSilences cc > 0 || Time.addTime (max (ccHeard cc) (ccSent cc)) (patience cc) < now = now
  | otherwise = ccSince cc

-- | Packets that left before this don't count as lost. If they got lost now, the friend
-- would have told us sooner.
lostSince :: Timestamp -> Congestion -> Timestamp
lostSince now cc = max (knownSince now cc) . Time.addTime now . negate $ patience cc

-- | Save up credit. Call this before asking for 'credit' or 'room'.
refill :: Timestamp -> Load -> Way -> Congestion -> Congestion
refill now load way cc0 = cc
  { ccCredit = min most (ccCredit cc + pace cc * Time.toSeconds (Time.diffTime now (ccRefilled cc)))
  , ccRefilled = now
  , ccRoomSince = since
  , ccIdleUntil = if maybe False (\t -> Time.addTime t (Time.milliseconds 100) <= now) since
      then ccArrived cc + min (wyPackets way) (floor usual)
      else ccIdleUntil cc
  }
  where
    cc = forget cc0 { ccLoad = load }
    most = max leastPackets (pace cc / 10)
    -- While the friend is silent, the limit is higher.
    usual = limit way cc { ccLeast = leastPackets }
    -- Nobody used the room from the last time.
    since
      | room way cc > 0 = Just $! fromMaybe now (ccRoomSince cc)
      | otherwise = Nothing
    forget c
      | not (unknown c) && Time.addTime (ccMeasured c) (long + long) < now = c { ccMode = Start, ccBest = 0, ccOldBest = 0, ccCompare = 0, ccCount = 0, ccIdleUntil = -1 }
      | otherwise = c

-- | Note down a waiting packet that leaves now.
depart :: Timestamp -> Way -> Congestion -> (Departure, Congestion)
depart now way cc0 =
  ( Departure
      { dpTime    = now
      , dpArrived = ccArrived cc
      , dpHeard   = ccHeard cc
      , dpNewest  = ccNewest cc
      , dpIdle    = ccIdleUntil cc >= ccArrived cc
      }
  , paid { ccRoomSince = if room way { wyPackets = wyPackets way + 1, wyWaiting = wyWaiting way - 1 } paid > 0 then ccRoomSince cc else Nothing }
  )
  where
    paid = cc { ccCredit = max 0 (ccCredit cc - 1), ccSent = if ccSent cc >= ccHeard cc then ccSent cc else now }
    -- If nothing is on the way, a new measurement starts here. Until the next report,
    -- both times are the same.
    cc | wyPackets way == 0 = cc0 { ccHeard = now, ccNewest = now }
       | otherwise = cc0

-- | Allow two new packets and wait twice as long for the next report.
silent :: Timestamp -> Way -> Congestion -> Congestion
silent now way cc = cc { ccSent = now, ccSilences = ccSilences cc + 1, ccLeast = fromIntegral (wyPackets way) + 2 }

-- | Start again because the way to the friend changed. Packets that already left still
-- count.
changeWay :: Timestamp -> Congestion -> Congestion
changeWay now cc = (initState now)
  { ccArrived = ccArrived cc, ccRoundEnd = ccArrived cc, ccLoad = ccLoad cc, ccAverage = ccAverage cc
  , ccMark = Mark now (ccArrived cc), ccOldMark = Mark now (ccArrived cc)
  }


{-------------------------------------------------------------------------------
 -
 - :: Hearing from the friend.
 -
 ------------------------------------------------------------------------------}

-- | Add a round trip. Start a new period once this one is so long.
addTrip :: TimeDiff -> Timestamp -> TimeDiff -> Maybe Trips -> Trips
addTrip period now time = \case
  Just (Trips since this before)
    | now < Time.addTime since period -> Trips since (min time this) before
    | now < Time.addTime since (period + period) -> Trips now time (Just this)
  _ -> Trips now time Nothing

-- | Add a new value with a weight of one eighth.
average :: TimeDiff -> TimeDiff -> TimeDiff
average old new = Time.ofSeconds $ (7 * Time.toSeconds old + Time.toSeconds new) / 8

-- | Handle a report.
hear :: Timestamp -> News -> Congestion -> Congestion
hear now news cc
  | nwArrived news == 0 && nwLost news == 0 = cc
  | maybe False ((>= ccRoundEnd cc) . dpArrived) (nwNewest news) = endRound news heard
  | otherwise = heard
  where
    heard = follow now . check now . measure . trip $ count cc

    count c = c
      { ccArrived  = arrived
      , ccLost     = ccLost c + nwLost news
      , ccCounted  = ccCounted c + nwLost news + nwArrived news
      , ccInterval = if nwArrived news == 0 || ccHeard c == ccNewest c then ccInterval c else
          average (ccInterval c) . max (Time.milliseconds 10) . min (Time.seconds 1) $ Time.diffTime now (ccHeard c)
      , ccHeard    = if nwArrived news > 0 then now else ccHeard c
      , ccSilences = 0
      , ccSince    = since
      , ccRecent   = if since > ccSince c then Nothing else ccRecent c
      , ccLeast    = leastPackets
      , ccNewest   = maybe (ccNewest c) (max (ccNewest c) . dpTime) (nwNewest news)
      , ccMark     = if newMark then Mark now arrived else ccMark c
      , ccOldMark  = if newMark then ccMark c else ccOldMark c
      }
    arrived = ccArrived cc + nwArrived news
    since = knownSince now cc
    newMark = let Mark at _ = ccMark cc in Time.addTime at short <= now

    trip c = case nwOnce news of
      Just dp
        | dpTime dp < since -> averaged (min (patience cc) time)
        | otherwise -> (averaged time)
          { ccLowest    = Just $! addTrip (Time.seconds 60) now time (ccLowest c)
          , ccShortest  = Just $! addTrip long now time (ccShortest c)
          , ccRecent    = Just $! addTrip short now time (ccRecent c)
          , ccThisRound = Just $! maybe time (min time) (ccThisRound c)
          , ccLate      = if maybe False (\before -> time > before + longQueue) (ccLastRound c) then ccLate c + 1 else 0
          }
        where
          time = Time.diffTime now (dpTime dp)
          averaged t = c { ccAverage = Just $! maybe t (`average` t) (ccAverage c) }
      Nothing -> c

    measure c = case nwNewest news of
      Just dp
        | interval > 0 && (not (dpIdle dp) || measured > speed c) -> c { ccBest = max measured (ccBest c), ccMeasured = now }
        where
          measured = believed $ fromIntegral (arrived - dpArrived dp) / interval
          -- Don't believe a burst after a gap.
          believed
            | ccMode c == Start || inCall c = id
            | otherwise = maybe id (min . (1.1 *)) (arriving now c)
          interval = Time.toSeconds $ max (Time.diffTime now (dpHeard dp)) (Time.diffTime (dpTime dp) (dpNewest dp))
      _ -> c

-- | How fast packets have arrived in the last 0.4 seconds.
arriving :: Timestamp -> Congestion -> Maybe Speed
arriving now cc
  | time < 0.2 = Nothing
  | otherwise = Just (fromIntegral (ccArrived cc - before) / time)
  where
    Mark at before = ccOldMark cc
    time = Time.toSeconds (Time.diffTime now at)

-- | Find out if somebody else fills the queue. Our own one gets shorter when we send
-- slowly.
check :: Timestamp -> Congestion -> Congestion
check now cc
  | unknown cc || ccMode cc == Start || ccLoad cc /= Normal || time > 2 = usual
  | time > 0.1 = cc { ccQueue = checked { quLong = now } }
  | quForeign queue && not (after 2 $ quLong queue) = cc { ccQueue = queue { quSlow = Nothing } }
  | otherwise = usual
  where
    usual = cc { ccQueue = Queue False now now Nothing }
    queue = ccQueue cc
    time = maybe 0 Time.toSeconds $ (-) <$> (shortest <$> ccRecent cc) <*> (shortest <$> ccLowest cc)
    after s t = Time.addTime t (Time.seconds s) <= now
    checked = case quSlow queue of
      Just (since, before)
        | after 1 since -> queue { quForeign = isLeft before, quChecked = now, quSlow = Nothing }
      Nothing
        | after (if quForeign queue then 10 else 1) (quChecked queue) -> queue { quSlow = Just (now, time) }
      _ -> queue
    -- We sent less for a second. That makes our own queue shorter.
    isLeft before = time > max (before / 2) (before - 0.25) && time < 1.3 * before

-- | While the queue is too long, the line is busy, and what arrives is all that it
-- can do.
follow :: Timestamp -> Congestion -> Congestion
follow now cc
  | unknown cc || quForeign (ccQueue cc) || queueTime cc <= Time.toSeconds tooLong = cc { ccFollowed = now }
  | otherwise = cc { ccBest = max least $ maybe id min (arriving now cc) (speed cc), ccOldBest = 0, ccFollowed = now }
  where
    tooLong = if inCall cc then longQueue else tooLongQueue
    least = speed cc * 0.7 ** (10 * min 0.5 (Time.toSeconds (Time.diffTime now (ccFollowed cc))))

endRound :: News -> Congestion -> Congestion
endRound news cc
  | tooMuchLoss = case ccMode cc of
      Start -> next { ccMode = steady, ccCount = 0 }
      _     -> next { ccMode = steady, ccCount = 0, ccBest = 0.7 * speed cc, ccOldBest = 0 }
  | maybe False dpIdle (nwNewest news) = next
  | otherwise = case ccMode cc of
      Start
        | ccBest cc >= 1.25 * ccCompare cc -> next { ccCompare = ccBest cc, ccCount = 0 }
        | ccCount cc < 2 && ccLate cc < 2 -> next { ccCount = ccCount cc + 1 }
        | otherwise -> next { ccMode = steady, ccCount = 0 }
      Steady n
        | n > 1 -> next { ccMode = Steady (n - 1) }
        | yields next -> endCycle next
        | otherwise -> next { ccMode = Try 2, ccCompare = speed next }
      Try n
        | n > 1 -> next { ccMode = Try (n - 1) }
        | ccBest cc < 1.1 * ccCompare cc -> (endCycle next) { ccCount = 0 }
        | ccCount cc < 1 -> (endCycle next) { ccCount = 1 }
        | otherwise -> next { ccMode = Start, ccOldBest = ccBest cc, ccCompare = ccBest cc, ccCount = 0 }
  where
    next = counted { ccRoundEnd = ccArrived cc, ccLastRound = ccThisRound cc, ccThisRound = Nothing }
    endCycle c = c { ccMode = steady, ccOldBest = ccBest c, ccBest = 0 }

    looks = ccCounted cc >= 200
    loss = fromIntegral (ccLost cc) / fromIntegral (max 1 (ccCounted cc)) :: Double
    usual = if length (ccLosses cc) < 2 then 0 else minimum (0.05 : ccLosses cc)
    tooMuchLoss = looks && loss > 3 * usual + 0.03
    counted
      | looks = cc { ccLost = 0, ccCounted = 0, ccLosses = let new = take 8 (loss : ccLosses cc) in foldr seq new new }
      | otherwise = cc
\end{code}
