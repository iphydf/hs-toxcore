\chapter{DHT Group Chats}

This document details the groupchat implementation, giving a high level
overview of all the important features and aspects, as well as some
important low level implementation details. This documentation reflects
what is currently implemented at the time of writing; it is not
speculative. For detailed API docs see the groupchats section of the
tox.h header file.

\section{Features}

\begin{itemize}
  \item Plain and action messages (/me)
  \item Private messages
  \item Public groups (peers may join via a public key of group)
  \item Private groups (require a friend invite for join)
  \item Permanence (a group cannot 'die' as long as at least one peer retains
  their group credentials)
  \item Persistence across client restarts
  \item Ability to set peer limits
  \item Group roles (founder, moderators, users, observers)
  \item Moderation (kicking, silencing, controlling which roles may speak)
  \item Permanent group names (set on creation)
  \item Topics (permission to modify is set by founder)
  \item Password protection
  \item Self-repairing (auto-rejoin on disconnect, group split protection,
  state syncing)
  \item Identity separation from the Tox ID
  \item Ability to ignore peers
  \item Nicknames can be set on a per-group basis
  \item Peer statuses (online, away, busy) which can be set on a per-group basis
  \item Sending group name in invites
  \item Ability to disconnect from group and join later with the same credentials
\end{itemize}

\section{Group roles}

There are four distinct roles which are hierarchical in nature (higher roles
have all the privileges of lower roles).

\begin{itemize}
  \item \textbf{\verb'Founder'} - The group's creator. May set the role of all other
  peers to anything except founder. May modify the shared state (password,
  privacy state, topic lock, peer limit).
  \item \textbf{\verb'Moderator'} - Promoted by the founder. May kick peers below this
  role, as well as set peers with the user role to observer, and vice versa.
  May also set the topic when the topic lock is enabled.
  \item \textbf{\verb'User'} - Default non-founder role. May communicate with other
  peers normally. May set the topic when the topic lock is disabled.
  \item \textbf{\verb'Observer'} - Demoted by moderators and the founder. May observe
  the group and ignore peers; may not communicate with other peers or with the
  group.
\end{itemize}

\section{Group types}

Groups can have two types: private and public. The type can be set on
creation, and may also be toggled by the group founder at any point
after creation. (\emph{Note: password protection is independent of the
group type})

\subsection{Public}

Anyone may join the group using the Chat ID. If the group is public,
information about peers inside the group, including their IP addresses
and group public keys (but not their Tox ID's) is visible to anyone with
access to a node storing their DHT announcement.

\subsection{Private}

The only way to join a private group is by having someone in your friend
list send you an invite. If the group is private, no peer/group
information (mentioned in the Public section) is present in the DHT; the
DHT is not used for any purpose at all. If a public group is set to
private, all DHT information related to the group will expire within a
few minutes.

\section{Voice state}

The voice state, which may only be set by the founder, determines which
group roles have permission to speak. There are three voice states:

\begin{itemize}
  \item \textbf{\verb'Founder'} - Only the founder may speak.
  \item \textbf{\verb'Moderator'} - The founder and moderators may speak.
  \item \textbf{\verb'All'} - Everyone except observers may speak.
\end{itemize}

The voice state does not affect topic setting or private messages, and is
set to \textbf{\verb'All'} by default.

\section{Cryptography}

Groupchats use the
\href{https://en.wikipedia.org/wiki/NaCl_(software)}{NaCl/libsodium
cryptography library} for all cryptography related operations. All group
communication is end-to-end encrypted. Message confidentiality,
integrity, and repudability are guaranteed via
\href{https://en.wikipedia.org/wiki/Authenticated_encryption}{authenticated
encryption}, and
\href{https://en.wikipedia.org/wiki/Forward_secrecy}{perfect forward
secrecy} is also provided.

One of the most important security improvements from the old groupchat
implementation is the removal of a message-relay mechanism that uses a
group-wide shared key. Instead, connections are 1-to-1 (a complete
graph), meaning an outbound message is sent once per peer, and
encrypted/decrypted using a session key unique to each pair of peers.
This prevents MITM attacks that were previously possible. This
additionally ensures that private messages are truly private.

Groups make use of 11 unique keys in total: Two permanent keypairs
(encryption and signature), two group keypairs (encryption and
signature), one session keypair (encryption), and one shared symmetric
key (encryption).

The Tox ID/Tox public key is not used for any purpose. As such, neither
peers in a given group nor in the group DHT can be matched with their
Tox ID. In other words, there is no way of identifying a peer aside from
their IP address, nickname, and group public key. (\emph{Note: group
nicknames can be different from the client's main nickname that their
friends see}).

\subsection{Permanent keypairs}

When a peer creates or joins a group they generate two permanent
keypairs: an encryption keypair and a signature keypair, both of which
are unique to the group. The two public keys are the only guaranteed way
to identify a peer, and both keypairs will persist for as long as a peer
remains in the group (even across client restarts). If a peer exits the
group these keypairs will be lost forever.

This encryption keypair is not used for any encryption operations except
for the initial handshake when connecting to another peer. For usage
details on the signature key, see the
\href{#moderation}{\texttt{Moderation}} section.

\subsection{Session keypair/shared symmetric key}

When two peers establish a connection they each generate an ephemeral
session encryption keypair and share one another's resulting public key.
With their own session secret key and the other's session public key,
they will both generate the same symmetric encryption key. This symmetric
key, which must not be exposed to anyone else, will be used for all
further encryption and decryption operations between the two peers for
the duration of the session.

The purpose of this extra key exchange is to prevent an adversary from
decrypting messages from previous sessions in event that a secret
encryption key becomes compromised. This is known as forward secrecy.

Session keys are periodically rotated to further reduce the potential
damage in the event of a security breach, as well as to mitigate certain
types of data-based cryptography attacks. One peer sends its new key, and the
other one answers with its own. That answer can get lost, so the peer that sent
it keeps using the old session key until the other one uses the new one. This one
switches as soon as it gets the answer, even if it misses a packet before that.
Older versions of toxcore resend all packets with the new key.

\subsection{Group keypairs}

The group founder generates two additional permanent keypairs when the
group is created: an encryption keypair, and a signature keypair. The
public signature key is considered the \textbf{\verb'Chat ID'} and is used as
the group's permanent identifier, allowing other peers to join public
groups via the DHT. Every peer in the group holds a copy of the group's
public encryption key along with the public signature key/Chat ID.

The group secret keys are similar to the permanent keypairs in that they
will persist across client restarts, but will be lost forever if the
founder exits the group. This is particularly important as
administration related functionality will not work without these keys.

See the \href{#founders}{\texttt{Founders}} section for usage details.

\section{Founders}

The peer who creates the group is the group's founder. Founders have a
set of admin privileges, including:

\begin{itemize}
  \item Promoting and demoting moderators
  \item The ability to kick moderators along-side non-moderators
  \item Setting the peer limit
  \item Setting the group's privacy state
  \item Setting group passwords
  \item Toggling the topic lock
  \item Setting the voice state
\end{itemize}

\subsection{Shared state}

Groups contain a data structure called the \textbf{\verb'shared state'}
which is given to every peer who joins the group. Within this structure
resides all data pertaining to the group that may only be modified by
the group founder. This includes the group name, the group type, the
peer limit, the topic lock, the password, and the voice state. The shared
state holds a copy of the group founder's public encryption and signature
keys, which is how other peers in the group are able to verify the identity
of the group founder. It also contains a hash of the moderator list.

The shared state is signed by the founder using the group secret
signature key. As the founder is the only peer who holds this secret
key, the shared state can be shared with new peers and cryptographically
verified even in the absence of the founder.

When the founder modifies the shared state, he increments the shared
state version, signs the new shared state data with the group secret
signature key, and broadcasts the new shared state data along with its
signature to the entire group. When a peer receives this broadcast, he
uses the group public signature key to verify that the data was signed
with the group secret signature key, and also verifies that the new
version is not older than the current version.

\subsection{Moderation}

The founder has the ability to promote other peers to the moderator
role. Moderators have all the privileges of normal users. In addition,
they have the power to kick peers whose role is below moderator, as well
as set their roles to anything below moderator. Moderators may also modify
the group topic when it is locked. Moderators have no power over one
another; only the founder can kick or change the role of a moderator.

\subsection{Kicks}

When a peer is kicked from the group, he will be disconnected from all
group peers, his role will be set to user, and his chat instance will be
left in a disconnected state. His public key will not be lost; he will
be able to reconnect to a public group with the same identity. A private
group only takes him back after a new invite.

The peer can be offline when he is kicked. The one who kicked him keeps the
connection until he has heard of it, for up to a minute. In a private group, he
also remembers whom he kicked, and tells every peer that joins or comes back.
If another peer missed the kick and introduces the kicked one again, he repeats
the kick for everybody. If the kicked one comes back to him, he tells him and
rejects him, at most once a minute. All others only forget the kicked peer,
because they can't know if everybody accepted the kick.

The founder can invite the kicked peer again. The one who kicked him can tell, because
the founder introduces a peer although he knows of the kick. He then forgets the kick.
This only counts if all others heard of the kick, too. Otherwise, one of them may have
introduced the kicked peer to the founder. It also doesn't count within a minute after
he told somebody who missed a kick. If the peer is faster than the founder, the
one who kicked him waits for 10 seconds before he rejects him.

The kicked peer keeps his group, so he joins with the same key after a new invite.

Observers and moderators lose their role before a kick. The kicked peer can miss
that, so he leaves if anyone with a higher role kicks him. All others ignore a
kick if the peer has a role. A kick stops counting if the one who did it is not a
moderator any more, or if somebody gave the peer a role at the same moment. If the
group was public and got private while we were alone, we forget our kicks.
Everybody could come back until then.

\subsection{Moderator list}

Each peer holds a copy of the \textbf{\verb'moderator list'}, which is
an array of public signature keys of peers who currently have the moderator
role (including those who are offline). A hash (sha256) of this list called
the \textbf{\verb'mod_list_hash'} is stored in the shared state, which is
itself signed by the founder using the group secret signature key. This
allows the moderator list to be shared between untrusted peers, even in
the absence of the founder, while maintaining moderator verifiability.

When the founder modifies the moderator list, he updates the
\verb'mod_list_hash', increments the shared state version, signs the new
shared state, broadcasts the new shared state data along with its
signature to the entire group, then broadcasts the new moderator list to
the entire group. When a peer receives this moderator list (having
already verified the new shared state), he creates a hash of the new
list and verifies that it is identical to the \verb'mod_list_hash'.

\subsection{Sanctions list}

Each peer holds a copy of the \textbf{\verb'sanctions list'}. This list
is comprised of peers who have been demoted to the observer role.

Entries contain the public key of the sanctioned peer, a timestamp of
the time the entry was made, the public signature key of the peer who
set the sanction, and a signature of the entry's data, which is signed
by the peer who created the entry using their secret signature key.
Individual entries are verified by ensuring that the entry's public
signature key belongs to the founder or is present in the moderator
list, and then verifying that the entry's data was signed by the owner
of that key.

Although each individual entry can be verified, we still need a way to
verify that the list as a whole is complete, and identical for every
peer, otherwise any peer would be able to remove entries arbitrarily, or
replace the list with an older version. Therefore each peer holds a copy
of the \textbf{\verb'sanctions list credentials'}. This is a data
structure that holds a version number, a hash (sha256) of all combined
sanctions list entries, a 16-bit checksum of the hash, the public
signature key of the last peer to have modified the list, and a signature
of the hash, which is signed by the private signature key associated with
the aforementioned public signature key.

When a moderator or founder modifies the sanctions list, he will
increment the version, create a new hash of the list, make a checksum of
the hash, sign the hash+version with his secret signature key, and
replace the old public signature key with his own. He will then
broadcast the new changes (not the entire list) to the entire group
along with the new credentials. When a peer receives this broadcast, he
will verify that the new credentials version is not older than the
current version, validate the hash and checksum, and verify that the
changes were made by a moderator or the founder. If adding an entry, he
will verify that the entry was signed by the signature key of the
entry's creator.

If a peer receives sanctions credentials with a version equal to their
own but with a different checksum, they will ignore the changes if the
new checksum is a smaller value than the checksum for their current
sanctions credentials.

When the founder kicks or demotes a moderator, he will first go through
the sanctions list and re-sign each entry made by that moderator using
the founder key, then re-broadcast the sanctions list to the entire
group. This is necessary to guarantee that all sanctions list entries
and its credentials are signed by a current moderator or the founder at
all times.

\emph{Note: toxcore does not save the sanctions list to the Tox save file,
meaning that if the group ever becomes empty, the sanctions list will be
reset. This is in contrast to the shared state and moderator list, which
are both saved and will persist even if the group becomes empty. We save the
sanctions list in a section that toxcore skips.}

\section{Topics}

The topic is an arbitrary string of characters with a maximum length of
512 bytes. The topic has two states: locked and unlocked. When locked,
only moderators and the founder may modify it. When unlocked, all peers
except observers may modify it. The integrity of the topic is maintained
in a similar manner as sanctions entries, using a data structure called
\textbf{\verb'topic_info'}. This is a struct which contains the topic, a
version, a 16-bit checksum of the topic, and the public key of the peer
who last set the topic.

The topic lock state is kept track of in the shared state, and may only
be modified by the founder. If the topic lock is set to zero, this
indicates that the lock is enabled. If non-zero, the value is set to the
topic version of the last topic set when the lock was enabled. This
allows peers to ensure that the topic version is not modified while
the lock is disabled.

When the topic lock is \textbf{\verb'enabled'}, the topic setter will
create a new checksum of the topic and increment the topic version. They
will then sign the topic and version with their secret signature key,
replace the public key with their own, and broadcast the new topic\_info
data along with the signature to the entire group. When a peer receives
this broadcast they will check if the public signature key of the topic
setter either belongs to the founder or is in the moderator list, and
ensure that the version is not older than the current topic version.
They will then verify the signature using the setter's public signature
key and validate the checksum. If the received topic has the same version
as their own but a different checksum, they will ignore the new topic if
its checksum value is smaller than the checksum value for their current
topic.

When the topic lock is \textbf{\verb'disabled'}, the topic setter will
create a new checksum of the topic and leave the version unchanged. They
will then sign the topic and version with their secret signature key,
replace the public key with their own, and broadcast the new topic\_info
data along with the signature to the entire group. When a peer receives
this broadcast they will ensure that the topic setter is not in the
sanctions list, and ensure that the version is equal to the value that
the topic lock is set to, unless the setter has the Founder role, in
which case they will ignore the version. They will then verify the
signature using the setter's public signature key and validate the
checksum.

If the peer who set the current topic is kicked or demoted, or if the
topic lock is enabled, the peer who initiated the action will re-sign
the topic using his own signature key and rebroadcast it to the entire
group.

A new topic can cross such a change. Some peers accept it then, and others
don't. If our topic doesn't follow the rules any more, we ask the others for
theirs, and take it even if it is older.

\section{State syncing}

Peers send four unsigned 16-bit integers and three unsigned 32-bit
integers along with their ping packets: Their peer count\footnote{We
use a "real" peer count, which is the number of confirmed peers in the
peerlist (that is, peers who you have successfully handshaked and
exchanged peer info with).}, a checksum of their peer list, their shared
state version, their sanctions credentials version, their peer roles
checksum\footnote{The peer roles checksum is calculated as follows:
Make an unsigned 16-bit sum of each confirmed peer's role plus the
first byte of their respective public key, then add to this an unsigned
16-bit sum of the sanctions credentials hash.}, their topic version,
and their topic checksum. If a peer receives a ping in which any of the
versions are greater than their own, or if their peer list checksum does
not match and their peer count is not greater than the peer count
received, this indicates that they may be out of sync with the rest of
the group. In this case they will send a sync request to the respective
peer, with the appropriate sync flags set to indicate what group
information they need.

In certain scenarios a peer may receive a topic version or sanctions
credentials version that is equal to their own, but with a different
checksum. This may occur if two or more peers in the group initiate an
action at the exact same time. If such a conflict occurs, the peer will
make the appropriate sync request if their checksum is a smaller value
than the one they received.

Peers that are connected to the DHT also occasionally append their IP
and port number to their ping packets for peers with which they do not
have a direct UDP connection established. This gives priority to direct
connections and ensures that TCP relays are used only as a fall-back, or
when a peer explicitly forces a TCP connection.

While we don't hear from a peer directly, we knock at its address once a second.
A knock is a ping that contains only a number. A peer that gets it knows where
we are. toxcore ignores it. If we know a relay of the peer, we send all other
packets only there. toxcore sends everything to our last address as long as it
gets packets from us directly. Nothing arrives after our network changed. Both
would give up after 58 seconds.

Two members at home can often only reach each other in their own network, not at
their public addresses. So we knock at up to four addresses each time:

\begin{itemize}
  \item the one that the peer told us, or where we last heard from it,
  \item the one where the DHT node of a friend answers, if one of us invited the
    other. It uses the same port for its groups,
  \item those of all DHT nodes in our own network, if the group is private and the peer
    told us our own public address. Only the right one can open the knock. The others can
    see the key that we use in the group. In a public group, they could join and find out
    who we are.
\end{itemize}

A peer that gets a knock from a new address answers directly, with a ping and a knock of
its own. We only take an address from a new knock or message, because anybody can send
an old packet again.

If a peer joins a private group through us, we introduce it to all others. toxcore
doesn't do that. Its new peers are strangers to us, and they give up after 12
seconds. If a stranger tries to connect twice, we ask up to three peers for their
list, at most three times a minute. We don't answer the stranger before one of them
introduces it. When it has shown the password, we introduce it to everybody.

If a ping shows that somebody is missing here, we may know who that is, but couldn't
connect. We try again then, and don't ask for a list. toxcore only sends one list
every 3 seconds, and new peers need it more than we do. If a peer only answered our
handshake, it may wait for our password. It has to contact us then.

After two missed pings, we ping a peer every 3 seconds. When we hear from it
again, we answer with a ping at once. This way, nobody leaves the group because
of an outage of up to 40 seconds. If a peer was silent for 5 seconds, we also send
everything again that it didn't acknowledge.

If we lose a peer of a private group, we try to reach it again every 36 seconds
for 15 minutes. Later, we only try one of the missing peers every 10 minutes. They
can have new addresses, so we also ask our friends if they are in the group. If
the founder or another peer is missing, we ask each friend that comes online. In a
private group, we only contact friends that we remember as peers, or the founder.
Others can have been kicked. If we are new, we only contact the friend who invited
us.

If a friend asks us, we only answer if it is a member that we know, or if we invited
it. Otherwise, a friend that was kicked could find out who we are in the group. We don't
ask about a public group that we just join by its ID, because nobody in it knows us yet.

We save the addresses of up to 100 peers. In a private group, we also remember the
keys of up to 4096 members. Without them, nobody would let a member of a bigger
group in again after 100 others have left.

If another peer sends a newer version in its pings, but ignores our sync requests
for a minute, we close the connection. If nobody is left, we ask everybody to let
us in again. A peer that makes a new handshake can have another password now. We
close the connection if it does not introduce itself again within a minute. This
also counts for new peers.

If a peer asks us to let it in before we are in the group, we answer once we are.
A founder on toxcore that restarted alone needs this. It doesn't send any pings
before that.

\section{Passwords}

A peer shows its password when it asks another one to let it in, when it introduces
itself, and when it asks for missing state. The shared state contains the password
as well. One of two peers has to go first, but the other one can have been kicked
before the password changed. We only send ours to the founder, who has set all
passwords, and to peers that are \emph{informed}. They have sent us our password, a
shared state with it, or a proof that they know it. After a new password, all peers
have to show this again. We also go first with these peers:

\begin{itemize}
  \item All, if we are new.
  \item Peers that were informed when we last met.
  \item New peers that an informed peer introduces, but not as the founder.
  \item All peers that we remember, if our user entered a password. In a public
  group, also all others that we contact.
  \item All peers that we contact, if we are alone in a public group and don't
  remember anybody who was informed.
\end{itemize}

If two peers wait for each other, both prove that they have the same shared state.
We also accept a proof for one of the last 8 before that with the same password.
toxcore ignores this packet, but goes first if it contacts us.

Only the founder tells others a new password, because all others can miss that
somebody was kicked. He sends the new shared state to all peers that he sees, and
to those that he lost in the last 15 minutes. If there was a moderator in this
time, he can have missed a kick himself, and only tells the peers that he sees. If
he restored a backup, he doesn't know at all who was kicked since then. He takes
the newer shared state from others, but doesn't tell them its password. Everybody
else needs the new password from their user. Others only send the new shared state
to peers that knew the password when they last met. These lost it, for example in a
crash. A peer that we just went first with can have been kicked.

If a peer is missing, the founder can't set a password while he isn't online, or
in the first minute after he started or met somebody again. He also has to wait if
he just lost all peers and could not tell them the new one, because he can be the
one who is offline.

A minute after a new password, we close the connection to all peers that are not
informed. Until then, we ask for their nick and status with each ping, because
toxcore sends its password with them. The founder keeps the connection.

Before we reject a peer with another password, we send it our proof. It contains
the version of our shared state. If we remember a group, we only listen to peers
that we remember, and ignore them if their shared state isn't newer than ours. If
the founder has a newer one, we give up at once. toxcore doesn't send a proof, so
we also believe his second rejection. All others can have an old password
themselves. If nobody accepts us for a minute, we believe a second peer, or the
only one that we know. In this time, the founder can still tell us the new
password. If our user entered a password, we only wait for 12 seconds, and a
single peer with a newer shared state is enough. If we are new, we also wait for 12
seconds, but believe the friend who invited us at once.

Our user can enter a password for a group that we remember. We use it until we get
a newer shared state. If the founder rejects it, but has the same shared state,
the password in there is right. The founder himself ignores what his user enters.

We always send our password to the founder. If he restored a backup, he has an old
shared state. If we met him before, we send him ours before our password, because
he signed it himself. We let him in with any password.

\section{Lost packets}

Lossless packets have numbers.  A peer handles them in this order, so if one of them
gets lost, all later ones have to wait for it.  Packets of more than 500 bytes are sent
as several fragments, and each fragment has its own number.  toxcore only asks for one
lost packet a second, and only when a later one arrives.  On Wi-Fi that loses 5\% of the
packets, 20 long messages can take half a minute that way.  With the rules below, they
take less than a second.  They also work if the other peer is toxcore.

A peer that receives packets does this:

\begin{itemize}
  \item It acknowledges each packet when it arrives, and keeps it if an earlier one is
    missing.  Then the other peer only sends the missing ones again.  This includes
    fragments.  toxcore doesn't acknowledge early packets, but it understands this.
  \item If a later packet is here, it asks for the missing ones before that, but only
    for 32 at once.  When one of them arrives, it asks for the next one.  If they don't
    arrive in time, it asks for all of them again.
\end{itemize}

A peer that sends packets does this:

\begin{itemize}
  \item If the other peer asks for a packet, it sends that again at once.  The same
    packet only goes again after half a second.
  \item toxcore doesn't keep fragments that come too early.  So the 31 fragments after
    this packet go again as well, unless the other peer already acknowledged a later
    one.
  \item If the oldest packet isn't acknowledged in time, it sends that and the fragments
    after it again.  It waits twice as long each time.  An acknowledgement starts this
    from the beginning.
  \item It sends all packets that aren't acknowledged again 3, 5, 9, 17, and 33 seconds
    after the first time.
\end{itemize}

In time means half a second and two round trips.  For the round trip, we take the
shortest time in which the peer ever acknowledged a packet that we sent once.  Before
the first one, we wait for a second.

Somebody could fake an address and ask for many packets, and all of them would go there.
That's why we only send 64 packets at once if a peer asks for them, and then 100 a
second.

A peer can leave out one packet and send many later ones, and we have to keep them all.
All peers of a group together have room for 8192 such packets.  Each of them can be as many
packets ahead as there is room left, but at least 16.

\section{DHT Announcements}

Public groupchats leverage the Tox DHT network in order to allow for
groups that can be joined by anyone who possesses the
\textbf{\verb'Chat ID'}. Group announcements have the same underlying
functionality as normal Tox friend announcements (including onion routing).

\begin{code}
{-# LANGUAGE FlexibleContexts  #-}
{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE MultiWayIf        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
{-# LANGUAGE TupleSections     #-}
module Tox.Chat.GroupChat where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM, forM_, guard, join,
                                                     unless, void, when)
import qualified Crypto.Saltine.Class               as Sodium
import qualified Data.Binary                        as Binary
import           Data.Binary.Get                    (getWord16be, getWord32be,
                                                     getWord64be, getWord8)
import           Data.Binary.Put                    (putWord16be, putWord32be,
                                                     putWord64be)
import           Data.Bits                          (xor, (.&.))
import           Data.ByteString                    (ByteString)
import qualified Data.ByteString                    as BS
import           Data.List                          (find, nub, sortOn,
                                                     subsequences)
import           Data.Map                           (Map)
import qualified Data.Map                           as Map
import           Data.Maybe                         (catMaybes, fromMaybe,
                                                     isJust, isNothing,
                                                     listToMaybe, mapMaybe,
                                                     maybeToList)
import           Data.Set                           (Set)
import qualified Data.Set                           as Set
import           Data.Text                          (pack)
import           Data.Word                          (Word16, Word32, Word64,
                                                     Word8)

import           Tox.Chat.GroupChatPackets
import           Tox.Core.Log                       (logDebug)
import           Tox.Core.MessageType               (MessageType (..))
import qualified Tox.Core.Schedule                  as Schedule
import           Tox.Core.Schedule                  (Schedule)
import           Tox.Core.Size                      (Size (..))
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import qualified Tox.Crypto.Core.CombinedKey        as CombinedKey
import qualified Tox.Crypto.Core.Key                as Key
import           Tox.Crypto.Core.Key                (CombinedKey, PublicKey)
import           Tox.Crypto.Core.KeyPair            (KeyPair (..))
import           Tox.Crypto.Core.MonadRandomBytes   (MonadRandomBytes (..),
                                                     randomInt, randomNonce,
                                                     randomWord32)
import qualified Tox.Crypto.Core.Sign               as Sign
import qualified Tox.DHT.DhtState                   as DhtState
import qualified Tox.DHT.Operation                  as DHT
import           Tox.Network.Core.Encoding          (putStrict, runGetRest,
                                                     runGetStrict)
import           Tox.Network.Core.Networked         (Networked (..),
                                                     maxLinkQueue)
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo (NodeInfo))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.SocketAddress     (SocketAddress)
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Network.TCP.Connections        as Tcp
import qualified Tox.Network.TCP.Pools              as Pools
import           Tox.Onion.GroupAnnounce            (Announce (..),
                                                     packAnnounce,
                                                     unpackAnnounce,
                                                     unpackAnnounces)
import qualified Tox.Onion.Operation                as Onion
import qualified Tox.Persistence.Groups             as PG


{-------------------------------------------------------------------------------
 -
 - :: Constants.
 -
 ------------------------------------------------------------------------------}

handshakeInterval, pingInterval, pingCheckInterval, unconfirmedTimeout, confirmedTimeout,
  syncRequestLimit, peerSyncLimit, peerListLimit, introducedTtl, keyRotationInterval, keyRotationMinGap,
  keyRotationFailGap, loadPeersInterval, missingPeerInterval, reconnectInterval, reconnectStale,
  maxProbeInterval, returnDelay, directTimeout, directSilence, knockInterval, relayShareInterval, relayCheckInterval,
  answerDelay, repeatCost, repeatBurst, leavingTimeout :: TimeDiff
handshakeInterval   = Time.seconds 3
pingInterval        = Time.seconds 12
pingCheckInterval   = Time.seconds 2
unconfirmedTimeout  = Time.seconds 12
confirmedTimeout    = Time.seconds 58
syncRequestLimit    = Time.seconds 13
peerSyncLimit       = Time.seconds 12
peerListLimit       = Time.seconds 3
introducedTtl       = Time.seconds 60
returnDelay         = Time.seconds 10
keyRotationInterval = Time.seconds 300
keyRotationMinGap   = Time.seconds 150
keyRotationFailGap  = Time.seconds 5
loadPeersInterval   = Time.seconds 22
missingPeerInterval = Time.seconds 600
reconnectInterval   = Time.seconds 36
reconnectStale      = Time.seconds 900
maxProbeInterval    = Time.seconds 300
directTimeout       = Time.seconds 16
directSilence       = Time.seconds 5
knockInterval       = Time.seconds 1
relayShareInterval  = Time.seconds 180
relayCheckInterval  = Time.seconds 10
-- | How long a peer may take for an answer, on top of two round trips. If it asks for the
-- same packet again and again, we only send that this often.
answerDelay         = Time.milliseconds 500
-- | If a peer asks for many packets, each one takes this long, except for the first few.
-- Somebody could fake an address and flood another one that way.
repeatCost          = Time.milliseconds 10
repeatBurst         = Time.milliseconds 640
leavingTimeout      = Time.seconds 12

maxSavedInvites, maxSavedPeers, maxMembers, maxReconnects, maxOldSignatures, maxPeerRelays, maxDoors, maxSharedRelays, bufferSize, maxNewHandshakes, maxNewPeers,
  maxFragments, maxRequests, maxEarlyPackets, syncRetryJitterMs, maxSyncRetries, maxStrangers, maxAsking,
  maxQuestions :: Int
maxSavedInvites   = fromIntegral maxGroupPeers
maxSavedPeers     = 100
-- | The number of members of a private group that we remember. We only save an address
-- for 'maxSavedPeers' of them.
maxMembers        = 4096
-- | The number of lost members that we try to reach at once. Peers only accept a
-- limited number of handshakes, and after an outage everybody tries everybody.
maxReconnects     = 12
maxOldSignatures  = 8
maxPeerRelays     = 6
-- | We knock at this many addresses at once.
maxDoors          = 4
maxSharedRelays   = 3
-- | Lossless packets in flight each way, and how far ahead we buffer.
bufferSize        = 2048
-- | The number of strangers a minute that we ask the members about.
maxStrangers      = 8
-- | About how many members of a big group ask about a stranger.
maxAsking         = 8
-- | The number of times a minute that we ask about strangers. New members need the
-- lists more than we do.
maxQuestions      = 3
-- | The number of new peers that we answer in a second. Each one costs us several key
-- exchanges. With a low limit, strangers could keep others out.
maxNewHandshakes  = 30
-- | Room for new peers besides the members. Each one gets at least 3 seconds to
-- introduce itself.
maxNewPeers       = 100
maxFragments      = 256
-- | The number of missing packets that we ask a peer for at once.
maxRequests       = 32
-- | The number of early packets that we keep for all peers of a group together.
maxEarlyPackets   = 8192
syncRetryJitterMs = 6000
maxSyncRetries    = 3

data Role = Founder | Moderator | User | Observer
  deriving (Eq, Ord, Show, Enum, Bounded)

data ExitType = ExitQuit | ExitTimeout | ExitDisconnected | ExitSelfDisconnected | ExitKicked | ExitSyncError
  deriving (Eq, Show, Enum, Bounded)

data JoinFail = JoinFailFull | JoinFailBadPassword | JoinFailUnknown
  deriving (Eq, Show, Enum, Bounded)

data GroupState = Connecting | Connected | Disconnected
  deriving (Eq, Show)

type GroupNumber = Word32
type PeerId = Word32

-- | Match toxcore: other peers start at 1.
selfPeerId :: PeerId
selfPeerId = 0


{-------------------------------------------------------------------------------
 -
 - :: State.
 -
 ------------------------------------------------------------------------------}

-- | Lossless packet awaiting a peer ack.
data Sent = Sent
  { sentType    :: Word8
  , sentPayload :: ByteString
  , sentAdded   :: Timestamp
  , sentLastTry :: Timestamp
  } deriving (Eq, Show)

-- | The second key during a key rotation. If we send the answer, we keep using the
-- old key until the peer uses the new one, because our answer can get lost.
data OtherShared
  = OldShared CombinedKey -- ^ The peer can still use this key.
  | NewShared CombinedKey -- ^ We use this key when the peer does.
  deriving (Eq, Show)

data Peer = Peer
  { peerId               :: PeerId
  , peerEncPk            :: PublicKey
  , peerSigPk            :: Maybe ByteString
  , peerAddr             :: Maybe SocketAddress
  , peerFriend           :: Maybe PublicKey   -- ^ Friend who invited us, or who we invited.
  , peerSession          :: KeyPair
  , peerShared           :: Maybe CombinedKey
  , peerOtherShared      :: Maybe OtherShared
  , peerTheirSession     :: Maybe PublicKey
  , peerPendingSession   :: Maybe (PublicKey, KeyPair, CombinedKey, Timestamp)
  , peerHandshaked       :: Bool
  , peerPendingReply     :: Bool              -- ^ We owe the peer a handshake response.
  , peerPendingType      :: Word8
  , peerInformed         :: Bool              -- ^ It has shown that it knows our current password.
  , peerGoFirst          :: Bool              -- ^ We send it our password even if it isn't informed.
  , peerInviteWithheld   :: Bool              -- ^ It gets our invite request once it is informed.
  , peerWantsIn          :: Bool              -- ^ It asked us to let it in before we were in the group.
  , peerLastHandshake    :: Maybe Timestamp
  , peerSendId           :: Word64
  , peerRecvId           :: Word64
  , peerSendArray        :: Map Word64 Sent
  , peerRecvArray        :: Map Word64 (Word8, ByteString)
  , peerFragments        :: Maybe (Int, Int, [ByteString]) -- ^ Count, bytes and chunks so far, newest first.
  , peerLastRecv         :: Timestamp
  , peerLastAckReq       :: Maybe Timestamp   -- ^ When we last asked for all packets that we miss.
  , peerAskedTo          :: Word64            -- ^ We have asked for the ones before this since then.
  , peerResendAt         :: Timestamp         -- ^ We don't have to send all packets again before this.
  , peerLastAck          :: Maybe Timestamp   -- ^ When it last acknowledged a packet.
  , peerTrip             :: Maybe TimeDiff    -- ^ The shortest time that it needed for that.
  , peerAckedTo          :: Word64            -- ^ The newest packet that it acknowledged.
  , peerRepeatedTo       :: Timestamp         -- ^ How long everything takes that it asked for, see 'repeatCost'.
  , peerConfirmed        :: Bool
  , peerAwaitedSince     :: Maybe Timestamp   -- ^ When we started to wait for its introduction. A new handshake needs a new one.
  , peerKicked           :: Bool              -- ^ We kicked it, and only keep it until it has heard of that.
  , peerIntroduced       :: Bool              -- ^ We sent it our nick and status in this session.
  , peerInfoRequested    :: Bool              -- ^ We asked for its nick and status in this session.
  , peerJoinReported     :: Bool
  , peerNick             :: ByteString
  , peerStatus           :: Word8
  , peerLastPing         :: Timestamp
  , peerLastSyncReply    :: Maybe Timestamp
  , peerVersion          :: Maybe Word32      -- ^ The version of its settings, if it told us in this session.
  , peerNewerSince       :: Maybe Timestamp   -- ^ When it first had newer settings. We start again when we get some.
  , peerSelfIsCloser     :: Bool              -- ^ We start key rotations.
  , peerLastRotation     :: Timestamp
  , peerLastRotationFail :: Maybe Timestamp
  , peerRotating         :: Maybe KeyPair     -- ^ Our next session keys, until the peer answers.
  , peerRelays           :: [NodeInfo]        -- ^ Relays the peer is on, newest first.
  , peerLastDirect       :: Maybe Timestamp   -- ^ Last packet straight from the peer's address.
  , peerLastKnock        :: Maybe Timestamp   -- ^ When we last knocked at its addresses.
  , peerKnocksBack       :: Bool              -- ^ It knocked from a new address, and we haven't answered yet.
  , peerKnocks           :: Word64            -- ^ The number of our last knock.
  , peerKnocked          :: Word64            -- ^ The number of its newest knock in this session.
  , peerHandshakes       :: Int
  , peerRelaysShared     :: Maybe Timestamp
  , peerRelaysChecked    :: Maybe Timestamp   -- ^ When the peer was last silent and we checked its relays.
  , peerRolesAsked       :: Maybe Word16
    -- ^ Roles checksum the peer sent when we last asked for its state.
  , peerRolesSynced      :: Maybe Word16
    -- ^ The roles checksum from the last full peer state.
  , peerRefusedCreds     :: Maybe Word32
    -- ^ The version of its list of observers, if we didn't take that. We don't ask for it again.
  , peerSyncResponses    :: Maybe Int
    -- ^ Count of sync responses after the last sync request.
  } deriving (Eq, Show)

data Group = Group
  { grChatId        :: ByteString -- ^ Chat's signing key.
  , grChatKeys      :: Maybe Sign.SignKeyPair -- ^ Only the founder has them.
  , grSelf          :: ExtKeys
  , grNonceKey      :: ByteString -- ^ Tags outgoing data nonces so reflected own packets are dropped.
  , grNick          :: ByteString
  , grStatus        :: Word8
  , grState         :: GroupState
  , grJoinType      :: Word8
  , grPassword      :: Maybe ByteString -- ^ The password that our user entered, if it isn't the one in the settings.
  , grSharedState   :: Maybe (SharedState, ByteString) -- ^ With its signed packet.
  , grTopic         :: Maybe (TopicInfo, ByteString)
  , grModList       :: [ByteString]
  , grSanctions     :: ([Sanction], Maybe Creds)
  , grPeers         :: Map PublicKey Peer
  , grInvites       :: [PublicKey] -- ^ Friends that haven't answered our invite yet, newest first.
  , grInvitedBy     :: Maybe PublicKey -- ^ The friend who invited us. No other friend can let us in.
  , grAccepted      :: [PublicKey] -- ^ Group keys of friends that accepted, until they are in the group.
  , grLastSync      :: Maybe Timestamp
  , grSyncRetry     :: Maybe (PublicKey, Timestamp, Int) -- ^ Peer, due time and retry count for an unanswered syncPeers request.
  , grLastPeerList  :: Maybe Timestamp
  , grConnectedAt   :: Maybe Timestamp
  , grSearchKey     :: Maybe PublicKey -- ^ Onion key public groups are found under.
  , grAnnounced     :: Maybe (Announce, Timestamp)
  , grSavedPeers    :: [PG.SavedPeer] -- ^ Peers to reconnect to when we have none, last seen first.
  , grMembers       :: [PublicKey]
    -- ^ All members that we met, newest first. 'grSavedPeers' only has room for some of
    -- them. A private group ignores everybody else. This is empty in a public group.
  , grIntroduced    :: [(Announce, Timestamp)] -- ^ Recently announced/invited members, newest first.
  , grStrangers     :: [(PublicKey, Timestamp)] -- ^ Unknown keys that wanted to connect, newest first.
  , grQuestions     :: [(PublicKey, Timestamp)] -- ^ The strangers that we asked members about, newest first.
  , grLost          :: [(PublicKey, Timestamp)] -- ^ Members that timed out, and when, newest first.
  , grLostTried     :: Maybe Timestamp
  , grUninformed    :: Set PublicKey -- ^ Members that we remember, but that haven't shown that they know the current password.
  , grPasswordAt    :: Maybe Timestamp -- ^ When the password last changed.
  , grSignatures    :: [ByteString] -- ^ Signatures of older settings with the same password, newest first.
  , grModeratedAt   :: Maybe Timestamp -- ^ When we last took the role from a moderator.
  , grAloneUntil    :: Maybe Timestamp -- ^ When we started, or met the first member after we were alone.
  , grRestored      :: Bool -- ^ As the founder, we restored a backup. We don't know who was kicked since then.
  , grKicked        :: [(PublicKey, Maybe Timestamp)] -- ^ Members that we kicked, and when we last told them, newest first.
  , grReturning     :: [(PublicKey, Timestamp)] -- ^ Kicked members that contacted us lately, and when they did that first.
  , grMissedKicks   :: Set PublicKey -- ^ Lost members that didn't acknowledge a kick.
  , grKickMissed    :: Maybe Timestamp -- ^ When we last told somebody about a kick that it can have missed.
  , grRejectedBy    :: Maybe (PublicKey, Timestamp) -- ^ The first member that rejected us, until somebody accepts us.
  , grPeersLoaded   :: Maybe Timestamp
  , grLastProbe     :: Maybe Timestamp
  , grProbeBackoff  :: TimeDiff
  , grRelaysChecked :: Maybe Timestamp
  , grHandshakes    :: Maybe (Timestamp, Int) -- ^ Handshakes of new peers in the last second, and when that began.
  , grTopicSet      :: Maybe (Word16, Timestamp) -- ^ Checksum of the previous topic, and when it changed.
  } deriving (Eq, Show)

-- | Group we're joining, before we know anything about it.
newGroup :: ByteString -> ExtKeys -> ByteString -> Word8 -> ByteString -> Group
newGroup chatId self nick joinType password = Group
  { grChatId       = chatId
  , grChatKeys     = Nothing
  , grSelf         = self
  , grNonceKey     = BS.empty
  , grNick         = nick
  , grStatus       = 0
  , grState        = Connecting
  , grJoinType     = joinType
  , grPassword     = BS.take maxPasswordSize password <$ guard (not (BS.null password))
  , grSharedState  = Nothing
  , grTopic        = Nothing
  , grModList      = []
  , grSanctions    = ([], Nothing)
  , grPeers        = Map.empty
  , grInvites      = []
  , grInvitedBy    = Nothing
  , grAccepted     = []
  , grLastSync     = Nothing
  , grSyncRetry    = Nothing
  , grLastPeerList = Nothing
  , grConnectedAt  = Nothing
  , grSearchKey    = Nothing
  , grAnnounced    = Nothing
  , grSavedPeers   = []
  , grMembers      = []
  , grIntroduced   = []
  , grStrangers    = []
  , grQuestions    = []
  , grLost         = []
  , grLostTried    = Nothing
  , grUninformed   = Set.empty
  , grPasswordAt   = Nothing
  , grSignatures   = []
  , grModeratedAt  = Nothing
  , grAloneUntil   = Nothing
  , grRestored     = False
  , grKicked       = []
  , grReturning    = []
  , grMissedKicks  = Set.empty
  , grKickMissed   = Nothing
  , grRejectedBy   = Nothing
  , grPeersLoaded  = Nothing
  , grLastProbe    = Nothing
  , grProbeBackoff = loadPeersInterval
  , grRelaysChecked = Nothing
  , grHandshakes   = Nothing
  , grTopicSet     = Nothing
  }

data Groups = Groups
  { groups     :: Map GroupNumber Group
  , leftGroups :: Map GroupNumber (Timestamp, Group) -- ^ When we left, until our exit message arrived.
  , groupJobs  :: Schedule GroupJob -- ^ When each group and peer next needs us.
  }

data GroupJob = GroupWork GroupNumber | PeerWork GroupNumber PublicKey | LeftWork GroupNumber
  deriving (Eq, Ord, Show)

emptyGroups :: Groups
emptyGroups = Groups Map.empty Map.empty Schedule.empty

data GroupEvent
  = GroupInvite PublicKey ByteString ByteString -- ^ Friend, invite data and group name.
  | GroupSelfJoin GroupNumber
  | GroupJoinFail GroupNumber JoinFail
  | GroupPeerJoin GroupNumber PeerId PublicKey
  | GroupPeerExit GroupNumber PeerId ExitType ByteString ByteString -- ^ Name and part message.
  | GroupPeerName GroupNumber PeerId ByteString
  | GroupPeerStatus GroupNumber PeerId Word8
  | GroupMessage GroupNumber PeerId MessageType ByteString Word32
  | GroupPrivateMessage GroupNumber PeerId MessageType ByteString Word32
  | GroupTopic GroupNumber (Maybe PeerId) ByteString
  | GroupModeration GroupNumber (Maybe PeerId) (Maybe PeerId) Moderation -- ^ Setter and target, 'Nothing' for us.
  | GroupPrivacy GroupNumber Bool -- ^ Whether it is private now.
  | GroupPeerLimit GroupNumber Word16
  | GroupPassword GroupNumber ByteString
  | GroupTopicLock GroupNumber Bool
  | GroupVoiceState GroupNumber Voice
  | GroupCustomPacket GroupNumber PeerId ByteString
  | GroupCustomPrivatePacket GroupNumber PeerId ByteString
  deriving (Eq, Show)

-- | Numbered as in toxcore.
data Moderation = ModKick | ModObserver | ModUser | ModModerator
  deriving (Eq, Show, Enum, Bounded)

-- | Enum values match the shared state.
data Voice = VoiceAll | VoiceModerators | VoiceFounder
  deriving (Eq, Show, Enum, Bounded)

-- | We exchange invites with friends. The messenger checks friend keys,
-- resolves friend addresses and sends friend packets.
class (Networked m, Onion.OnionNodeMonad m, DHT.DhtNodeMonad m, Tcp.TcpMonad m, Pools.PoolsMonad m)
      => GroupMonad m where
  getGroups :: m Groups
  putGroups :: Groups -> m ()
  groupUdp :: m Bool
  -- | Get our Tox public key.
  ourRealKey :: m PublicKey
  isFriend :: PublicKey -> m Bool
  onlineFriends :: m [PublicKey]
  friendAddress :: PublicKey -> m (Maybe SocketAddress)
  -- | Send a lossless friend packet with packet ID.
  sendToFriend :: PublicKey -> ByteString -> m Bool

getGroup :: GroupMonad m => GroupNumber -> m (Maybe Group)
getGroup g = Map.lookup g . groups <$> getGroups

modifyGroup :: GroupMonad m => GroupNumber -> (Group -> Group) -> m ()
modifyGroup g f = getGroup g >>= mapM_ (setGroup g . Just . f)

-- | The only way to change 'groups', so the jobs of each group stay in step.
-- Peers keep their own in step with 'reschedulePeer', and all of them are
-- rescheduled when the group is added, removed or changes state.
setGroup :: GroupMonad m => GroupNumber -> Maybe Group -> m ()
setGroup g new = do
  now <- askTime
  Groups gs left jobs <- getGroups
  let old = Map.lookup g gs
      peers gr = [ (PeerWork g pk, peerDue now gr p) | (pk, p) <- Map.toList (grPeers gr) ]
      again = (grState <$> old) /= (grState <$> new)
      jobs' = case new of
        Nothing -> foldr Schedule.cancel jobs (GroupWork g : maybe [] (map fst . peers) old)
        Just gr -> Schedule.at (groupDue now gr) (GroupWork g)
          $ if again then foldr (\(job, (from, by)) -> Schedule.within from by job) jobs (peers gr) else jobs
  putGroups $ Groups (Map.alter (const new) g gs) left jobs'

modifyPeer :: GroupMonad m => GroupNumber -> PublicKey -> (Peer -> Peer) -> m ()
modifyPeer g pk f = modifyGroup g (\gr -> gr { grPeers = Map.adjust f pk (grPeers gr) }) >> reschedulePeer g pk

-- | Call this after anything that changes or removes the peer.
reschedulePeer :: GroupMonad m => GroupNumber -> PublicKey -> m ()
reschedulePeer g pk = do
  now <- askTime
  Groups gs left jobs <- getGroups
  let job = PeerWork g pk
      due = do
        gr <- Map.lookup g gs
        peerDue now gr <$> Map.lookup pk (grPeers gr)
  putGroups . Groups gs left $ maybe (Schedule.cancel job) (\(from, by) -> Schedule.within from by job) due jobs

getPeer :: GroupMonad m => GroupNumber -> PublicKey -> m (Maybe Peer)
getPeer g pk = (>>= Map.lookup pk . grPeers) <$> getGroup g

selfEncPk :: Group -> PublicKey
selfEncPk = extEncPk . grSelf

confirmedPeers :: Group -> [Peer]
confirmedPeers = filter peerConfirmed . Map.elems . grPeers

stateVersion :: Group -> Word32
stateVersion = maybe 0 (ssVersion . fst) . grSharedState

isSynced :: Group -> Bool
isSynced = (> 0) . stateVersion

isPrivate :: Group -> Bool
isPrivate gr = maybe (grJoinType gr == joinPrivate) ((== 1) . ssPrivacy . fst) (grSharedState gr)

-- | Whether a peer key is recognised in a private group: saved from an earlier
-- connection, or recently introduced via a sync response or invite. A friend that
-- accepted our invite can come back later.
isKnownPrivate :: Timestamp -> Group -> PublicKey -> Bool
isKnownPrivate now gr pk =
  isRemembered gr pk
    || elem pk (grAccepted gr)
    || pk `elem` map anPk (introducedPeers now gr)

-- | Check if we tell a friend with these keys that we are in the group. We only tell
-- members that we know.
mayAsk :: Timestamp -> Group -> (ByteString, PublicKey) -> Bool
mayAsk now gr (sigPk, pk) = pk /= selfEncPk gr && not (isKicked gr pk)
  && (isHere gr pk || isKnownPrivate now gr pk || isJust (lookup pk (grLost gr)) || roleOf gr pk (Just sigPk) <= Moderator)

isSaved :: Group -> PublicKey -> Bool
isSaved gr pk = any ((== pk) . PG.savedPublicKey) (grSavedPeers gr)

-- | Check if a peer is a member that we met before, even if we don't have an address.
isRemembered :: Group -> PublicKey -> Bool
isRemembered gr pk = isSaved gr pk || elem pk (grMembers gr)

-- | Remember a member of a private group.
rememberMember :: PublicKey -> Group -> Group
rememberMember pk gr
  | isSynced gr && not (isPrivate gr) || elem pk (grMembers gr) = gr
  | otherwise = gr { grMembers = pk : take (maxMembers - 1) (grMembers gr) }

isHere :: Group -> PublicKey -> Bool
isHere gr pk = maybe False peerConfirmed (Map.lookup pk (grPeers gr))

isFounder :: Group -> PublicKey -> Bool
isFounder gr pk = maybe False ((== pk) . ssFounderEnc . fst) (grSharedState gr)

-- | Check if we kicked a member from this private group. It needs a new invite.
-- Other peers ignore our kick if we aren't a moderator any more, or if the member
-- got a role at the same moment.
isKicked :: Group -> PublicKey -> Bool
isKicked gr pk = isPrivate gr && isJust (lookup pk (grKicked gr))
  && selfRole gr <= Moderator && memberRole gr pk == User

-- | Remember a recently introduced member for 'introducedTtl', pruning expired
-- entries and bounding the list.
recordIntroduced :: Timestamp -> Announce -> Group -> Group
recordIntroduced now a gr
  | anPk a == selfEncPk gr || isHere gr (anPk a) = gr
  | otherwise = gr
      { grIntroduced = take maxSavedPeers $ (a, now) : filter ((/= anPk a) . anPk . fst) (lately now $ grIntroduced gr) }

-- | Get the introduced members that aren't here yet.
introducedPeers :: Timestamp -> Group -> [Announce]
introducedPeers now = map fst . lately now . grIntroduced

-- | Let a member contact us. It answered our handshake, but we can't send our
-- password first. toxcore waits for that, unless it contacts us.
letContact :: PublicKey -> Group -> Group
letContact pk gr = gr
  { grIntroduced = [ (if anPk a == pk then Announce pk Nothing Nothing else a, t) | (a, t) <- grIntroduced gr ] }

lately :: Timestamp -> [(a, Timestamp)] -> [(a, Timestamp)]
lately now = filter (not . Time.due now introducedTtl . Just . snd)

-- | Forget that somebody was introduced, invited or kicked.
forgetIntroduced :: PublicKey -> Group -> Group
forgetIntroduced pk gr = gr
  { grIntroduced = filter ((/= pk) . anPk . fst) (grIntroduced gr)
  , grStrangers = filter ((/= pk) . fst) (grStrangers gr)
  , grAccepted = filter (/= pk) (grAccepted gr)
  , grKicked = filter ((/= pk) . fst) (grKicked gr)
  , grReturning = filter ((/= pk) . fst) (grReturning gr)
  }

-- | Forget a kicked member. We don't contact it again.
forgetMember :: PublicKey -> Group -> Group
forgetMember pk gr = (forgetIntroduced pk gr)
  { grSavedPeers = filter ((/= pk) . PG.savedPublicKey) (grSavedPeers gr)
  , grMembers = filter (/= pk) (grMembers gr)
  , grLost = filter ((/= pk) . fst) (grLost gr)
  }

-- | Remember the key of a friend that accepted our invite.
acceptedBy :: PublicKey -> PublicKey -> Group -> Group
acceptedBy friend pk gr = known
  { grInvites = filter (/= friend) (grInvites gr)
  , grAccepted = take maxSavedInvites $ pk : grAccepted known
  }
  where known = forgetIntroduced pk gr

-- | Remember that we just told a member that we kicked it.
recordKick :: Timestamp -> PublicKey -> Group -> Group
recordKick now pk gr = gr { grKicked = take maxSavedPeers $ (pk, Just now) : filter ((/= pk) . fst) (grKicked gr) }

-- | Check if a member has acknowledged our kick. We tell it all our kicks when it joins.
knowsKick :: PublicKey -> Peer -> Bool
knowsKick pk = all ((/= kickOf pk) . sentPayload) . peerSendArray

-- | Check if this member invited the kicked one again if it introduces it. If somebody
-- didn't hear of the kick, the kicked one can also have come back without an invite.
mayInvite :: Timestamp -> PublicKey -> Group -> Peer -> Bool
mayInvite now pk gr p = peerRole gr p == Founder && peerConfirmed p && all (knowsKick pk) (confirmedPeers gr)
  && Time.due now confirmedTimeout (grKickMissed gr)
  && not (any ((`Set.member` grMissedKicks gr) . fst) (grLost gr))

-- | Check if the founder may still tell us that he invited a kicked member again.
mayBeInvited :: Timestamp -> PublicKey -> Group -> Bool
mayBeInvited now pk gr = any (mayInvite now pk gr) (Map.elems $ grPeers gr)
  && maybe True (\since -> now < Time.addTime since returnDelay) (lookup pk (grReturning gr))

-- | Remember when a kicked member first contacted us.
recordReturning :: Timestamp -> PublicKey -> Group -> Group
recordReturning now pk gr
  | not (isKicked gr pk) || isJust (lookup pk recent) = gr { grReturning = recent }
  | otherwise = gr { grReturning = take maxStrangers $ (pk, now) : recent }
  where recent = filter (not . Time.due now confirmedTimeout . Just . snd) (grReturning gr)

-- | Remember a peer, so that we can contact it later.
savePeer :: Peer -> Group -> Group
savePeer p gr = case reachable p of
  Just saved -> gr { grSavedPeers = take maxSavedPeers $ saved : filter ((/= peerEncPk p) . PG.savedPublicKey) (grSavedPeers gr) }
  Nothing    -> gr

-- | We accepted an invite, but aren't in yet. If we were in this group before, we still
-- have its old state.
isJoining :: Group -> Bool
isJoining gr = not (isSynced gr) || isJust (grInvitedBy gr) && isNothing (grConnectedAt gr)

-- | Take a new shared state. Only the sender is informed after a new password. We
-- don't know if the others already have it. If the group becomes private, only those
-- who are here can come back.
withSharedState :: Timestamp -> Maybe PublicKey -> SharedState -> ByteString -> Group -> Group
withSharedState now sender s signed gr = foldr (rememberMember . peerEncPk) next (confirmedPeers gr)
  where
    next = gr
      { grSharedState = Just (s, signed)
      , grPeers = peers
      , grMembers = if ssPrivacy s == 1 then grMembers gr else []
      , grPasswordAt = if new then Just now else grPasswordAt gr
      , grSignatures = if changed then [] else take maxOldSignatures (older ++ grSignatures gr)
      , grUninformed = if changed then Set.fromList uninformed else grUninformed gr
      }
    -- Our user can have entered this password before.
    new = ssPassword s /= passwordOf gr
    changed = ssPassword s /= settingsPassword gr
    peers = renewed <$> grPeers gr
    renewed p = p
      { peerNewerSince = Nothing
      , peerInformed = Just (peerEncPk p) == sender || peerInformed p && not new
      , peerGoFirst = peerGoFirst p && not new
      , peerWantsIn = peerWantsIn p && not new
      }
    uninformed = [ pk | not (BS.null $ ssPassword s), PG.SavedPeer _ _ pk <- savedPeersOf gr
                      , Just pk /= sender, not (maybe False peerInformed (Map.lookup pk peers)) ]
    older = [ signature | Just (_, old) <- [grSharedState gr], let signature = signatureOf old, signature /= signatureOf signed ]

-- | The signature at the start of a signed packet.
signatureOf :: ByteString -> ByteString
signatureOf = BS.take Sign.signatureLength

settingsPassword :: Group -> ByteString
settingsPassword = maybe BS.empty (ssPassword . fst) . grSharedState

-- | The password for joining, and for checking other peers.
passwordOf :: Group -> ByteString
passwordOf gr = fromMaybe (settingsPassword gr) (grPassword gr)

roleOf :: Group -> PublicKey -> Maybe ByteString -> Role
roleOf gr encPk sigPk
  | isFounder gr encPk = Founder
  | maybe False (`elem` grModList gr) sigPk = Moderator
  | any ((== encPk) . snTarget) (fst $ grSanctions gr) = Observer
  | otherwise = User

selfRole :: Group -> Role
selfRole gr = roleOf gr (selfEncPk gr) (Just . extSigPk $ grSelf gr)

peerRole :: Group -> Peer -> Role
peerRole gr p = roleOf gr (peerEncPk p) (peerSigPk p)

-- | The role of a member who may not be here.
memberRole :: Group -> PublicKey -> Role
memberRole gr pk = roleOf gr pk (find (validSigPk pk) (grModList gr))

confirmedPeer :: Group -> PeerId -> Maybe Peer
confirmedPeer gr n = find ((== n) . peerId) (confirmedPeers gr)

sanctionSetters :: Group -> [ByteString]
sanctionSetters gr = maybe [] ((: grModList gr) . ssFounderSig . fst) (grSharedState gr)

-- | Whether our sanctions were all set and signed by the founder and moderators.
-- They stop counting when one of these loses that role.
sanctionsCount :: Group -> Bool
sanctionsCount gr = case grSanctions gr of
  (sanctions, Just creds) -> all (`elem` sanctionSetters gr) (crSigPk creds : map snSetter sanctions)
  _                       -> False

-- | Same rule as toxcore for sanctions that count.
replacesCreds :: Group -> Creds -> Bool
replacesCreds gr creds = not (sanctionsCount gr) || maybe True newer (snd $ grSanctions gr)
  where newer o = crVersion creds > crVersion o || (crVersion creds == crVersion o && crChecksum creds > crChecksum o)

topicLocked :: Group -> Bool
topicLocked = maybe True ((== 0) . ssTopicLock . fst) . grSharedState

-- | Check if the owner of a signing key can set the topic.
maySetTopic :: Group -> ByteString -> Bool
maySetTopic gr setter
  | topicLocked gr = setter `elem` sanctionSetters gr
  | otherwise = maybe False (\pk -> roleOf gr pk (Just setter) /= Observer) (Sign.encPublicKey setter >>= Sodium.decode)

-- | Replace the topic. Other members may still have the last one, so we remember it. The
-- founder can also sign the same topic again. Then we still need the one before it.
takeTopic :: Timestamp -> TopicInfo -> ByteString -> Group -> Group
takeTopic now info signed gr = gr
  { grTopic = Just (info, signed)
  , grTopicSet = if dataChecksum (tiTopic info) == old then (now <$) <$> grTopicSet gr else Just (old, now)
  }
  where old = maybe 0 (dataChecksum . tiTopic . fst) (grTopic gr)

-- | Check if other peers accept our topic. The lock or a role can have changed at
-- the same moment as the topic.
topicAllowed :: Group -> Bool
topicAllowed gr = case (grSharedState gr, grTopic gr) of
  (Just (s, _), Just (t, _)) -> maySetTopic gr (tiSetter t) && (ssTopicLock s == 0 || tiVersion t == ssTopicLock s)
  _                          -> False

-- | Check if a peer has shown that it knows our password. We don't need this in a
-- group without a password.
isInformed :: Group -> Peer -> Bool
isInformed gr p = BS.null (passwordOf gr) || peerInformed p

-- | Check if we can send our password to a peer. Anyone can handshake with us. The
-- founder has set all passwords.
canSendPassword :: Group -> Peer -> Bool
canSendPassword gr p = isInformed gr p || peerGoFirst p || isFounder gr (peerEncPk p)

-- | The same for a peer that may not be here.
canTell :: Group -> PublicKey -> Bool
canTell gr = maybe False (canSendPassword gr) . (`Map.lookup` grPeers gr)

-- | Check if a member knew our password when we last met. It can have lost it since
-- then, for example after a crash.
wasInformed :: Group -> PublicKey -> Bool
wasInformed gr pk = isSaved gr pk && Set.notMember pk (grUninformed gr)

-- | Check if we are the founder and lost a member a short while ago, and nobody
-- else could kick it since then.
canTellLost :: Timestamp -> Group -> PublicKey -> Bool
canTellLost now gr pk = selfRole gr == Founder && not (grRestored gr) && null (grModList gr) && Time.due now reconnectStale (grModeratedAt gr)
  && maybe False (not . Time.due now reconnectStale . Just) (lookup pk (grLost gr))

-- | Check if we send our password to a peer that isn't informed. One of two peers
-- has to go first. Newcomers do. A password from our user goes to all members in
-- 'grSavedPeers', and in a public group to all peers that we contact. Otherwise, we go
-- first with members that were informed when we last met. If we don't remember any
-- of them and are alone in a public group, we try all peers that we find.
goesFirst :: Timestamp -> Group -> PublicKey -> Bool -> Bool
goesFirst now gr pk weContact
  | not (isSynced gr) = True
  | isJust (grPassword gr) = isSaved gr pk || found
  | otherwise = wasInformed gr pk || canTellLost now gr pk
      || (found && selfRole gr /= Founder && not (isSaved gr pk) && null (confirmedPeers gr) && not (any (wasInformed gr . PG.savedPublicKey) (grSavedPeers gr)))
  where found = weContact && not (isPrivate gr)

-- | Check if we can send our settings to a peer. It can enter the group with the
-- password in there. Only the founder tells a new password, because other members
-- can miss that somebody was kicked. He tells all members that he sees, and some
-- that he just lost. If he restored a backup, he can get newer settings from others,
-- but doesn't tell their password. He doesn't know who was kicked since the backup.
canSendSettings :: Timestamp -> Group -> Peer -> Bool
canSendSettings now gr p = BS.null (settingsPassword gr)
  || (isNothing (grPassword gr) && (peerInformed p || wasInformed gr (peerEncPk p)))
  || (selfRole gr == Founder && not (grRestored gr) && peerConfirmed p)
  || canTellLost now gr (peerEncPk p)
  || isFounder gr (peerEncPk p)

optionalPassword :: ByteString -> ByteString
optionalPassword pw = if BS.null pw then BS.empty else packPassword pw

hasVoice :: Group -> Role -> Bool
hasVoice gr role = case voiceOf . ssVoice . fst =<< grSharedState gr of
  Just VoiceModerators -> role <= Moderator
  Just VoiceFounder    -> role == Founder
  _                    -> role <= User

-- | Whether the group accepts messages from the peer. Clients check files
-- shared in custom packets themselves.
canSpeak :: Group -> Peer -> Bool
canSpeak gr p = peerRole gr p /= Observer && hasVoice gr (peerRole gr p)

isFull :: Group -> Peer -> Bool
isFull gr p = not (peerConfirmed p) && peerRole gr p /= Founder && length (confirmedPeers gr) + 1 >= peerLimit gr

peerLimit :: Group -> Int
peerLimit = min (fromIntegral maxGroupPeers)
  . maybe (fromIntegral defaultMaxPeers) (fromIntegral . ssMaxPeers . fst) . grSharedState

maxTrackedPeers :: Group -> Int
maxTrackedPeers gr = 2 * peerLimit gr + maxNewPeers

findGroupByChatId :: GroupMonad m => ByteString -> m (Maybe GroupNumber)
findGroupByChatId chatId = do
  gs <- groups <$> getGroups
  return $ fst <$> find ((== chatId) . grChatId . snd) (Map.toList gs)

-- | Get a number that no group uses. This includes groups we left.
freeGroupNumber :: GroupMonad m => m (Maybe GroupNumber)
freeGroupNumber = do
  gs <- getGroups
  return . freeNumber $ Map.union (() <$ groups gs) (() <$ leftGroups gs)

freeNumber :: (Ord k, Enum k, Bounded k) => Map k a -> Maybe k
freeNumber m = find (`Map.notMember` m) [minBound .. maxBound]


{-------------------------------------------------------------------------------
 -
 - :: Peers.
 -
 ------------------------------------------------------------------------------}

-- | Implement toxcore peer_add. If there's no room, drop the peer that has tried to
-- join for the longest time. Joining takes less than a second. toxcore limits the
-- number of handshakes instead. Then strangers can keep others out.
addPeer :: GroupMonad m
        => GroupNumber -> PublicKey -> Maybe SocketAddress -> Maybe PublicKey -> m (Maybe Peer)
addPeer g pk addr friend = getGroup g >>= \case
  Nothing -> return Nothing
  Just gr | pk == selfEncPk gr -> return Nothing
  Just gr -> case Map.lookup pk (grPeers gr) of
    Just p -> return (Just p)
    Nothing
      | Map.size (grPeers gr) >= maxTrackedPeers gr -> case sortOn peerAwaitedSince (filter (not . peerConfirmed) (Map.elems $ grPeers gr)) of
          []      -> return Nothing
          old : _ -> deletePeer g (peerEncPk old) ExitDisconnected "" >> addPeer g pk addr friend
      | otherwise -> do
      now <- askTime
      session <- newKeyPair
      let taken = (selfPeerId, ()) : [ (peerId q, ()) | q <- Map.elems (grPeers gr) ]
          n = fromMaybe selfPeerId . freeNumber $ Map.fromList taken
          closer = closerTo (grChatId gr) (keyBytes $ selfEncPk gr) (keyBytes pk)
          p = Peer
            { peerId            = n
            , peerEncPk         = pk
            , peerSigPk         = Nothing
            , peerAddr          = addr
            , peerFriend        = friend
            , peerSession       = session
            , peerShared        = Nothing
            , peerOtherShared   = Nothing
            , peerTheirSession  = Nothing
            , peerPendingSession = Nothing
            , peerHandshaked    = False
            , peerPendingReply  = False
            , peerPendingType   = requestInvite
            , peerInformed      = False
            , peerGoFirst       = False
            , peerInviteWithheld = False
            , peerWantsIn       = False
            , peerLastHandshake = Nothing
            , peerSendId        = 1
            , peerRecvId        = 0
            , peerSendArray     = Map.empty
            , peerRecvArray     = Map.empty
            , peerFragments     = Nothing
            , peerLastRecv      = now
            , peerLastAckReq    = Nothing
            , peerAskedTo       = 0
            , peerResendAt      = now
            , peerLastAck       = Nothing
            , peerTrip          = Nothing
            , peerAckedTo       = 0
            , peerRepeatedTo    = now
            , peerConfirmed     = False
            , peerAwaitedSince  = Just now
            , peerKicked        = False
            , peerIntroduced    = False
            , peerInfoRequested = False
            , peerJoinReported  = False
            , peerNick          = ""
            , peerStatus        = 0
            , peerLastPing      = Time.addTime now (Time.seconds (fromIntegral (n `mod` 6) - 6))
            , peerLastSyncReply = Nothing
            , peerVersion       = Nothing
            , peerNewerSince    = Nothing
            , peerSelfIsCloser  = closer
            , peerLastRotation  = now
            , peerLastRotationFail = Nothing
            , peerRotating      = Nothing
            , peerRelays        = []
            , peerLastDirect    = Nothing
            , peerLastKnock     = Nothing
            , peerKnocksBack    = False
            , peerKnocks        = 0
            , peerKnocked       = 0
            , peerHandshakes    = 0
            , peerRelaysShared  = Nothing
            , peerRelaysChecked = Nothing
            , peerRolesAsked    = Nothing
            , peerRolesSynced   = Nothing
            , peerRefusedCreds  = Nothing
            , peerSyncResponses = Nothing
            }
      modifyGroup g $ \gr' -> gr' { grPeers = Map.insert pk p (grPeers gr') }
      reschedulePeer g pk
      return (Just p)

closerTo :: ByteString -> ByteString -> ByteString -> Bool
closerTo base a b = BS.zipWith xor base a < BS.zipWith xor base b

-- | Get the shared key for a session. A peer can't use our own public key.
sharedWith :: KeyPair -> PublicKey -> Maybe CombinedKey
sharedWith keys theirs = guard (theirs /= publicKey keys) >> CombinedKey.precompute (secretKey keys) theirs

-- | Start a new session with a peer. We forget everything about the last session.
startSession :: Timestamp -> PublicKey -> CombinedKey -> Peer -> Peer
startSession now theirs shared p = p
  { peerShared = Just shared
  , peerOtherShared = Nothing
  , peerTheirSession = Just theirs
  , peerPendingSession = Nothing
  , peerSendArray = Map.empty
  , peerRecvArray = Map.empty
  , peerFragments = Nothing
  , peerLastAckReq = Nothing
  , peerAskedTo = 0
  , peerLastAck = Nothing
  , peerAckedTo = 0
  , peerKnocked = 0
  , peerWantsIn = False
  , peerIntroduced = False
  , peerInfoRequested = False
  , peerSyncResponses = Nothing
  , peerVersion = Nothing
  , peerRotating = Nothing
  , peerLastRotation = now
  }

deletePeer :: GroupMonad m => GroupNumber -> PublicKey -> ExitType -> ByteString -> m [GroupEvent]
deletePeer g pk exit part = getPeer g pk >>= \case
  Nothing -> return []
  Just p -> do
    now <- askTime
    -- Peers that answer a sync request are members, too.
    let isMember = exit /= ExitKicked && not (peerKicked p) && (peerConfirmed p || maybe False (> 0) (peerSyncResponses p))
    getGroup g >>= mapM_ (\gr -> groupTcp gr $ Tcp.removePeer pk)
    when (exit == ExitTimeout && peerConfirmed p) . modifyGroup g $ \gr -> gr
      { grLost = take maxSavedPeers $ (pk, now) : filter ((/= pk) . fst) (grLost gr), grLostTried = Nothing
      , grMissedKicks = (if all ((`knowsKick` p) . fst) (grKicked gr) then id else Set.insert pk)
          $ Set.filter (`elem` map fst (grLost gr)) (grMissedKicks gr)
      }
    when (exit == ExitTimeout && waitsForProof p) $ modifyGroup g (letContact pk)
    modifyGroup g $ \gr -> gr
      { grPeers = Map.delete pk (grPeers gr)
      , grSyncRetry = case grSyncRetry gr of
          Just (rk, _, _) | rk == pk -> Nothing
          other                      -> other
      }
    when isMember $ modifyGroup g (rememberMember pk . savePeer p)
    reschedulePeer g pk
    return [ GroupPeerExit g (peerId p) exit (peerNick p) part | peerJoinReported p ]

-- | Stop taking part in the group, but keep it.
disconnect :: GroupMonad m => GroupNumber -> m [GroupEvent]
disconnect g = do
  peers <- maybe [] (Map.keys . grPeers) <$> getGroup g
  exits <- concat <$> mapM (\pk -> deletePeer g pk ExitSelfDisconnected "") peers
  stopSearch g
  modifyGroup g $ \gr -> gr { grState = Disconnected, grSyncRetry = Nothing, grIntroduced = [], grStrangers = [], grQuestions = [] }
  return exits

-- | Return saved peers for reconnecting after restart. This includes the ones
-- that are offline.
savedPeersOf :: Group -> [PG.SavedPeer]
savedPeersOf gr = take maxSavedPeers $ here ++ filter ((`notElem` map PG.savedPublicKey here) . PG.savedPublicKey) (grSavedPeers gr)
  where here = mapMaybe reachable (confirmedPeers gr)

reachable :: Peer -> Maybe PG.SavedPeer
reachable p = case (peerAddr p, listToMaybe $ peerRelays p) of
  (Nothing, Nothing) -> Nothing
  (addr, relay)      -> Just $ PG.SavedPeer addr relay (peerEncPk p)

-- | We are alone in a group that has members, as far as we know: we came back
-- to it and never reached anybody, or we remember members. While we join, we
-- first wait for the peer that invited us.
seeking :: Group -> Bool
seeking gr = null (confirmedPeers gr) && case grState gr of
  Disconnected -> False
  Connecting   -> isSynced gr || Map.null (grPeers gr)
  Connected    -> not (null (grSavedPeers gr))

-- | Check if we ask our friends for a group that we look for. In a public group that we
-- just join, nobody knows us yet.
asksFriends :: Group -> Bool
asksFriends gr = seeking gr && (isPrivate gr || isSynced gr)

-- | Check if the founder or a member that we remember is missing. This includes
-- members that we are trying to reach.
missesMember :: Group -> Bool
missesMember gr = not (all (isHere gr) (founder ++ remembered))
  where
    founder = [ ssFounderEnc s | Just (s, _) <- [grSharedState gr], ssFounderEnc s /= selfEncPk gr ]
    remembered = map PG.savedPublicKey (grSavedPeers gr)

-- | Ask friends whether they are in the group. A friend can be found wherever
-- it is now, unlike a peer we remember by an address.
probe :: GroupMonad m => Group -> [PublicKey] -> m ()
probe gr = mapM_ $ \friend -> do
  nonce <- randomBytes probeNonceLength
  sendToFriend friend . BS.cons packetIdGroupInvite $
    BS.pack [friendInviteMarker, inviteProbe] <> packProbe (grSelf gr) (grChatId gr) friend nonce

-- | A friend came online. It may be in a group where we are alone, or be a
-- missing member that has a new address now.
probeFriend :: GroupMonad m => PublicKey -> m ()
probeFriend friend = do
  known <- isFriend friend
  when known $ do
    now <- askTime
    gs <- Map.toList . groups <$> getGroups
    forM_ gs $ \(g, gr) -> when (asksFriends gr || isPrivate gr && grState gr == Connected && missesMember gr) $ do
      probe gr [friend]
      modifyGroup g $ \gr' -> gr' { grLastProbe = Just now, grProbeBackoff = loadPeersInterval }

-- | Look for the peers that we remember while we are alone. An outage can also
-- split a private group into parts in which nobody is alone. For that, we try one
-- of the missing peers from time to time.
-- We also ask our friends, because the missing peers can have new addresses.
loadSavedPeers :: GroupMonad m => GroupNumber -> Timestamp -> m ()
loadSavedPeers g now = getGroup g >>= mapM_ (\gr -> do
  let missing = missingPeers gr
      lastTry = grPeersLoaded gr <|> grConnectedAt gr
      load peers = modifyGroup g (\gr' -> gr' { grPeersLoaded = Just now }) >> contactSaved g peers
  if seeking gr
    then when (Time.due now loadPeersInterval (grPeersLoaded gr)) $ load missing
    else when (isPrivate gr && grState gr == Connected && Time.due now missingPeerInterval lastTry) $ do
      n <- randomInt (length missing)
      load . take 1 $ drop n missing
      when (missesMember gr) $ onlineFriends >>= probe gr)

-- | Get the time of our next attempt to reach the members that we just lost. We
-- don't need this in a public group, because we find them in the DHT.
lostDue :: Timestamp -> Group -> Maybe Timestamp
lostDue now gr = maybe now (`Time.addTime` reconnectInterval) (grLostTried gr)
  <$ guard (isPrivate gr && grState gr == Connected && not (null $ grLost gr))

retryLost :: GroupMonad m => GroupNumber -> Timestamp -> m ()
retryLost g now = getGroup g >>= mapM_ (\gr -> when (maybe False (<= now) (lostDue now gr)) $ do
  let away (pk, since) = not (isHere gr pk || Time.due now reconnectStale (Just since))
      lost = filter away (grLost gr)
      missing = filter ((`elem` map fst lost) . PG.savedPublicKey) (missingPeers gr)
  modifyGroup g $ \gr' -> gr' { grLost = lost, grLostTried = Just now }
  n <- randomInt (length missing)
  contactSaved g . take maxReconnects $ drop n missing ++ take n missing)

-- | The peers that we remember and can contact, but that aren't here.
missingPeers :: Group -> [PG.SavedPeer]
missingPeers gr = filter ((`Map.notMember` grPeers gr) . PG.savedPublicKey) (grSavedPeers gr)

contactSaved :: GroupMonad m => GroupNumber -> [PG.SavedPeer] -> m ()
contactSaved g = mapM_ $ \(PG.SavedPeer addr relay pk) -> addPeer g pk addr Nothing >> mapM_ (learnRelay g pk) relay

-- | Re-probe online friends with exponential backoff up to 'maxProbeInterval'
-- while we are alone in a group.
reprobeFriends :: GroupMonad m => GroupNumber -> Timestamp -> m ()
reprobeFriends g now = getGroup g >>= mapM_ (\gr ->
  when (asksFriends gr && Time.due now (grProbeBackoff gr) (grLastProbe gr)) $ do
    let nextBackoff = case grLastProbe gr of
          Nothing -> loadPeersInterval
          Just _  -> min maxProbeInterval (grProbeBackoff gr + grProbeBackoff gr)
    modifyGroup g $ \gr' -> gr' { grLastProbe = Just now, grProbeBackoff = nextBackoff }
    onlineFriends >>= probe gr)


{-------------------------------------------------------------------------------
 -
 - :: Sending.
 -
 ------------------------------------------------------------------------------}

sendRaw :: GroupMonad m => SocketAddress -> PublicKey -> ByteString -> m ()
sendRaw addr pk bytes = case BS.uncons bytes >>= \(b, rest) -> (,) <$> PacketKind.byteToKind b <*> pure rest of
  Just (kind, rest) -> sendPacket (NodeInfo UDP addr pk) (Packet kind (RawPayload rest))
  Nothing -> return ()

-- | Send a handshake to the peer address. Without an address, send via a relay
-- instead. Alternate handshakes also use a relay in case the direct address
-- fails.
sendHandshake :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> Word8 -> m ()
sendHandshake g pk ty requestType = getGroup g >>= mapM_ (\gr -> forM_ (Map.lookup pk (grPeers gr)) $ \p0 -> do
  p <- usable p0
  now <- askTime
  if isNothing (peerAddr p) && null (peerRelays p)
    then modifyPeer g pk $ \p' -> p' { peerLastHandshake = Just now }
    else do
      nonce <- randomNonce
      -- Members of a private group ignore 'joinPublic'. The group can have
      -- changed while we were away.
      let joinType | ty == handshakeResponse = joinPublic
                   | isSynced gr = joinPrivate
                   | otherwise = grJoinType gr
          h = Handshake ty (publicKey $ peerSession p) (extSigPk $ grSelf gr) requestType joinType
                (listToMaybe $ peerRelays p)
          fallback = odd (peerHandshakes p) && not (null $ peerRelays p)
      case wrapHandshake (selfEncPk gr) (extEncSk $ grSelf gr) pk nonce h of
        Nothing -> modifyPeer g pk $ \p' -> p' { peerLastHandshake = Just now }
        Just packet -> do
          forM_ (peerAddr p) $ \addr -> unless fallback $ sendRaw addr pk packet
          when (fallback || isNothing (peerAddr p)) . void $ viaRelay gr p packet
          -- Request and response are messages 1 and 2.
          modifyPeer g pk $ \p' -> p' { peerLastHandshake = Just now, peerHandshakes = peerHandshakes p' + 1
                                     , peerSendId = if ty == handshakeResponse then 3 else 2
                                     , peerGoFirst = peerGoFirst p' || goesFirst now gr pk (ty == handshakeRequest) })

groupNonce :: GroupMonad m => Group -> m Key.Nonce
groupNonce gr
  | BS.null (grNonceKey gr) = randomNonce
  | otherwise = do
      prefix16 <- randomBytes 16
      maybe randomNonce return $ tagNonce (grNonceKey gr) prefix16

transmit :: GroupMonad m => Group -> Peer -> Bool -> Word8 -> Maybe Word64 -> ByteString -> m ()
transmit gr p lossless ty msgId payload = forM_ (peerShared p) $ \shared -> do
  nonce <- groupNonce gr
  deliver gr p (not lossless && ty `elem` [gpCustomPacket, gpCustomPrivatePacket]) $
    wrapPacket lossless (selfEncPk gr) shared nonce ty msgId payload

retransmit :: GroupMonad m => Group -> Peer -> Word64 -> Sent -> m ()
retransmit gr p msgId s = transmit gr p True (sentType s) (Just msgId) (sentPayload s)

-- | Send to the direct peer address while active. Otherwise knock there and send
-- via a relay. Without a relay, always use the direct address. We drop files while
-- the relay is busy, because they would delay all messages.
deliver :: GroupMonad m => Group -> Peer -> Bool -> ByteString -> m ()
deliver gr p0 isFile bytes = do
  p <- usable p0
  now <- askTime
  let direct = not (Time.due now directTimeout (peerLastDirect p))
  case peerAddr p of
    Just addr | direct || null (peerRelays p) -> sendRaw addr (peerEncPk p) bytes
    _                                         -> do
      queue <- if isFile then groupTcp gr $ Tcp.keyQueue (peerEncPk p) (relayKeys p) else return 0
      unless (queue > maxLinkQueue) . void $ viaRelay gr p bytes
  when (not direct || peerKnocksBack p) $ knock gr (peerEncPk p) now

-- | Knock at the direct addresses of a peer. We do this at most once a second.
-- toxcore ignores the packet because it's too short for a ping. With other packets,
-- toxcore would think that the direct address works in both directions. Nobody can
-- repeat an old knock from another address, because the number goes up.
knock :: GroupMonad m => Group -> PublicKey -> Timestamp -> m ()
knock gr pk now = findGroupByChatId (grChatId gr) >>= mapM_ (\g -> getPeer g pk >>= mapM_ (\p ->
  forM_ (peerShared p) $ \shared -> when (Time.due now knockInterval (peerLastKnock p)) $ do
    doors <- doorsOf gr p
    unless (null doors) $ do
      let number = peerKnocks p + 1
      forM_ doors $ \addr -> do
        nonce <- groupNonce gr
        sendRaw addr pk . wrapPacket False (selfEncPk gr) shared nonce gpPing Nothing $ packKnock number
      modifyPeer g pk $ \p' -> p' { peerLastKnock = Just now, peerKnocks = number, peerKnocksBack = False }))

-- | Get the addresses where the peer may be. If there are too many, we get other ones
-- for the next knock.
doorsOf :: GroupMonad m => Group -> Peer -> m [SocketAddress]
doorsOf gr p = groupUdp >>= \udp -> if not udp then return [] else do
  friend <- join <$> mapM friendAddress (peerFriend p)
  ours <- DHT.getsDht DhtState.dhtSelfAddress
  let isHome = isPrivate gr && or (SocketAddress.sameHost <$> ours <*> peerAddr p)
  home <- if isHome then DHT.getsDht DhtState.localAddresses else return []
  let doors = nub $ catMaybes [friend, peerAddr p] ++ home
      (before, after) = splitAt (fromIntegral (peerKnocks p) * maxDoors `mod` max 1 (length doors)) doors
  return . take maxDoors $ after ++ before

usable :: GroupMonad m => Peer -> m Peer
usable p = (\udp -> if udp then p else p { peerAddr = Nothing }) <$> groupUdp

viaRelay :: GroupMonad m => Group -> Peer -> ByteString -> m Bool
viaRelay gr p = groupTcp gr . Tcp.sendToKey (peerEncPk p) (relayKeys p)

relayKeys :: Peer -> [PublicKey]
relayKeys = map NodeInfo.publicKey . peerRelays

-- | Run on the relay connections that the group made with its own keys.
groupTcp :: GroupMonad m => Group -> Pools.InPool m a -> m a
groupTcp gr = Pools.inPool (grChatId gr) (KeyPair (extEncSk $ grSelf gr) (extEncPk $ grSelf gr))

-- | Connect to the peer relay and request a route.
learnRelay :: GroupMonad m => GroupNumber -> PublicKey -> NodeInfo -> m ()
learnRelay g pk relay = when (NodeInfo.protocol relay == TCP) $
  getGroup g >>= mapM_ (\gr -> forM_ (Map.lookup pk (grPeers gr)) $ \p0 -> do
    let rpk = NodeInfo.publicKey relay
    ours <- Tcp.connectedRelays
    forM_ (find ((== rpk) . NodeInfo.publicKey) ours) (groupTcp gr . Tcp.addRelay)
    groupTcp gr $ Tcp.addPeerRelay pk relay
    accepted <- groupTcp gr $
      find ((== rpk) . NodeInfo.publicKey) . Map.findWithDefault [] pk . Tcp.tsPeers <$> Tcp.getTcpState
    forM_ accepted $ \stored -> do
      u <- usable p0
      let wasUnreachable = isNothing (peerAddr u) && null (peerRelays u)
      modifyPeer g pk $ \p -> p
        { peerRelays = take maxPeerRelays $
            stored : filter ((/= rpk) . NodeInfo.publicKey) (peerRelays p)
        , peerLastHandshake = if wasUnreachable && not (peerHandshaked p) then Nothing else peerLastHandshake p
        })

packRelays :: [NodeInfo] -> ByteString
packRelays = putStrict . mapM_ Binary.put . take maxSharedRelays

sendLossy :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> ByteString -> m ()
sendLossy g pk ty payload = getGroup g >>= mapM_ (\gr -> forM_ (Map.lookup pk (grPeers gr)) $ \p ->
  when (peerHandshaked p) $ transmit gr p False ty Nothing payload)

sendLossless :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> ByteString -> m ()
sendLossless g pk ty = void . trySendLossless g pk ty

-- | Send a lossless packet, in fragments if it's long. If the send window has
-- no room for all of it, nothing is sent, because a partial message would hold
-- up everything after it. Returns whether we sent it.
trySendLossless :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> ByteString -> m Bool
trySendLossless g pk ty payload = getGroup g >>= \case
  Just gr | Just p <- Map.lookup pk (grPeers gr), sentSpan p + length pieces < bufferSize ->
    True <$ mapM_ sendOne pieces
  _ -> return False
  where
    pieces
      | BS.length payload <= maxChunkSize = [(ty, payload)]
      | otherwise = map (gpFragment,) $
          BS.cons ty (BS.take (maxChunkSize - 1) payload) : chunks (BS.drop (maxChunkSize - 1) payload) ++ [BS.empty]
    chunks bs | BS.null bs = []
              | otherwise = BS.take maxChunkSize bs : chunks (BS.drop maxChunkSize bs)
    sendOne (t, bytes) = getGroup g >>= mapM_ (\gr -> forM_ (Map.lookup pk (grPeers gr)) $ \p -> do
      now <- askTime
      let msgId = peerSendId p
          sent = Sent t bytes now now
      modifyPeer g pk $ \p' -> p'
        { peerSendId = msgId + 1
        , peerSendArray = Map.insert msgId sent (peerSendArray p')
        , peerResendAt = (if Map.null (peerSendArray p') then id else min (peerResendAt p')) (resendDue sent)
        }
      transmit gr p True t (Just msgId) bytes)

-- | Count the packets from the oldest unacknowledged one to the newest. A peer doesn't keep
-- more than that, even if it acknowledged some of them.
sentSpan :: Peer -> Int
sentSpan p = maybe 0 (\(oldest, _) -> fromIntegral (peerSendId p - oldest)) (Map.lookupMin (peerSendArray p))

-- | Send a lossless packet to all members. Returns whether one of them had room for it.
sendToConfirmed :: GroupMonad m => GroupNumber -> Word8 -> ByteString -> m Bool
sendToConfirmed g ty payload = maybe [] confirmedPeers <$> getGroup g
  >>= fmap anySent . mapM (\p -> trySendLossless g (peerEncPk p) ty payload)

-- | An empty group takes every message.
anySent :: [Bool] -> Bool
anySent sent = null sent || or sent

broadcast :: GroupMonad m => GroupNumber -> Word8 -> ByteString -> m Bool
broadcast g bc body = sendToConfirmed g gpBroadcast (BS.cons bc body)

-- | Send our new nick or status to all peers that got the old one. We don't have
-- the peer info of all of them yet.
broadcastInfo :: GroupMonad m => GroupNumber -> Word8 -> ByteString -> m ()
broadcastInfo g bc body = getGroup g >>= mapM_ (\gr -> forM_ (filter peerIntroduced . Map.elems $ grPeers gr) $ \p ->
  sendLossless g (peerEncPk p) gpBroadcast (BS.cons bc body))

sendAck :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> Word64 -> m ()
sendAck g pk ty = sendLossy g pk gpMessageAck . packAck ty

packAck :: Word8 -> Word64 -> ByteString
packAck ty msgId = BS.singleton ty <> putStrict (putWord64be msgId)

-- | Acknowledge a packet we handled. The peer may be gone now, for example after
-- an exit message, but still waits for this.
ackHandled :: GroupMonad m => GroupNumber -> Peer -> Word64 -> m ()
ackHandled g p msgId = getPeer g (peerEncPk p) >>= \case
  Just _  -> sendAck g (peerEncPk p) ackRecv msgId
  Nothing -> getGroup g >>= mapM_ (\gr -> transmit gr p False gpMessageAck Nothing (packAck ackRecv msgId))

-- | Introduce ourselves to a peer. This contains our password. If the peer can't
-- have that yet, we only prove that we know it.
sendPeerInfo :: GroupMonad m => GroupNumber -> PublicKey -> m ()
sendPeerInfo g pk = getGroup g >>= mapM_ (\gr -> if canTell gr pk
  then do
    sendLossless g pk gpPeerInfoResponse $
      optionalPassword (passwordOf gr) <> packPeerInfo (grNick gr) (grStatus gr)
    modifyPeer g pk $ \p -> p { peerIntroduced = True }
  else do
    modifyPeer g pk $ \p -> p { peerInviteWithheld = not (peerConfirmed p) }
    sendProof g pk)

-- | Introduce ourselves to a peer and ask for its info, once in each session. This
-- makes us members for each other. toxcore only introduces itself again after a
-- restart if we ask.
exchangePeerInfo :: GroupMonad m => GroupNumber -> PublicKey -> m ()
exchangePeerInfo g pk = getPeer g pk >>= mapM_ (\p -> when (peerHandshaked p && not (peerKicked p)) $ do
  unless (peerIntroduced p) $ sendPeerInfo g pk
  when (isJust (peerAwaitedSince p) && not (peerInfoRequested p)) $ do
    modifyPeer g pk $ \p' -> p' { peerInfoRequested = True }
    sendLossless g pk gpPeerInfoRequest BS.empty)

-- | Return whether we sent the request. We rate-limit sync requests. They contain
-- our password.
sendSyncRequest :: GroupMonad m => GroupNumber -> PublicKey -> Word16 -> m Bool
sendSyncRequest g pk flags = sendSyncRequestWith g pk flags 0

sendSyncRequestWith :: GroupMonad m => GroupNumber -> PublicKey -> Word16 -> Int -> m Bool
sendSyncRequestWith g pk flags retries = getGroup g >>= \case
  Nothing -> return False
  Just gr -> do
    now <- askTime
    let due = canTell gr pk && Time.due now syncRequestLimit (grLastSync gr)
        wantPeers = flags .&. syncPeers /= 0
    when due $ do
      retry <- if not wantPeers
        then return (grSyncRetry gr)
        else if grState gr == Connecting
          then return $ Just (pk, Time.addTime now syncRequestLimit, 0)
          else if retries < maxSyncRetries
            then do
              jitter <- randomInt syncRetryJitterMs
              let dueAt = Time.addTime now (syncRequestLimit + Time.milliseconds (fromIntegral jitter))
              return $ Just (pk, dueAt, retries)
            else return Nothing
      modifyGroup g $ \gr' -> gr' { grLastSync = Just now, grSyncRetry = retry }
      requestSync g flags pk
    return due

-- | Find out if a stranger is a new member. toxcore doesn't introduce those. If a
-- stranger tries to connect again, ask up to three members for a list. We don't answer
-- before one of them introduces the stranger. In a big group, only some of us have to
-- ask, because we introduce new members to everybody.
askWho :: GroupMonad m => GroupNumber -> PublicKey -> m ()
askWho g pk = getGroup g >>= mapM_ (\gr -> do
  now <- askTime
  let strangers = lately now (grStrangers gr)
      asked = lately now (grQuestions gr)
      again = any ((== pk) . fst) strangers
      canAsk = length asked < maxQuestions && Time.due now peerListLimit (snd <$> listToMaybe asked)
      others = filter (canTell gr) . map peerEncPk $ confirmedPeers gr
  when (isSynced gr && not (isKicked gr pk) && (again || length strangers < maxStrangers)) $ do
    modifyGroup g $ \gr' -> gr' { grStrangers = (pk, now) : filter ((/= pk) . fst) strangers }
    chance <- randomInt (max maxAsking (length others))
    when (again && canAsk && chance < maxAsking) $ do
      modifyGroup g $ \gr' -> gr' { grQuestions = (pk, now) : asked }
      start <- randomInt (max 1 (length others))
      mapM_ (requestSync g syncPeers) . take (min 3 (length others)) . drop start $ others ++ others)

requestSync :: GroupMonad m => GroupNumber -> Word16 -> PublicKey -> m ()
requestSync g flags pk = getGroup g >>= mapM_ (\gr -> do
  modifyPeer g pk $ \p -> p { peerSyncResponses = Just 0 }
  sendLossless g pk gpSyncRequest $ putStrict (putWord16be flags) <> optionalPassword (passwordOf gr))

-- | Ask a peer to let us in. This contains our password. If the peer can't have
-- that yet, we only prove that we know it.
sendInviteRequest :: GroupMonad m => GroupNumber -> PublicKey -> m ()
sendInviteRequest g pk = getGroup g >>= mapM_ (\gr -> do
  let withheld = not (canTell gr pk)
  modifyPeer g pk $ \p -> p { peerInviteWithheld = withheld }
  if withheld then sendProof g pk else do
    -- If the founder restored a backup, our settings can be newer. toxcore closes the
    -- connection after a wrong password, so he has to get them first. If we never met
    -- him, he only expects our invite request.
    when (isFounder gr pk && (isSaved gr pk || isHere gr pk)) $ sendSettings g pk
    sendLossless g pk gpInviteRequest (optionalPassword (passwordOf gr)))

-- | Prove that we have our settings. A peer with the same ones then knows that we
-- have the same password. It also hears the version.
sendProof :: GroupMonad m => GroupNumber -> PublicKey -> m ()
sendProof g pk = getGroup g >>= mapM_ (\gr -> forM_ (grSharedState gr) $ \(s, signed) -> unless (BS.null $ passwordOf gr) $
  sendLossy g pk gpSettingsProof . packProof (ssVersion s) $ settingsProof (signatureOf signed) (selfEncPk gr) pk)

-- | Send our settings to a peer that can have them. We only queue them once.
sendSettings :: GroupMonad m => GroupNumber -> PublicKey -> m ()
sendSettings g pk = do
  now <- askTime
  getGroup g >>= mapM_ (\gr -> forM_ ((,) <$> Map.lookup pk (grPeers gr) <*> grSharedState gr) $ \(p, (_, signed)) ->
    when (canSendSettings now gr p && all ((/= signed) . sentPayload) (peerSendArray p)) $ sendLossless g pk gpSharedState signed)

-- | Note that a peer has shown that it knows our password. Send the invite request
-- if it waited for this.
inform :: GroupMonad m => GroupNumber -> PublicKey -> m ()
inform g pk = do
  -- The password from our user can be wrong.
  modifyGroup g $ \gr -> if isJust (grPassword gr) then gr else gr { grUninformed = Set.delete pk (grUninformed gr) }
  modifyPeer g pk $ \p -> p { peerInformed = True }
  getPeer g pk >>= mapM_ (\p -> when (peerInviteWithheld p) $ sendInviteRequest g pk)

sendSync :: GroupMonad m => GroupNumber -> PublicKey -> Word16 -> m ()
sendSync g pk flags = getGroup g >>= mapM_ (\gr -> do
  now <- askTime
  let sentState = flags .&. syncState /= 0 && isJust (grSharedState gr)
      sentTopic = flags .&. syncTopic /= 0 && isJust (grConnectedAt gr)
        && maybe False ((> 0) . tiVersion . fst) (grTopic gr)
      first = maybe True (isNothing . peerLastSyncReply) (Map.lookup pk (grPeers gr))
      limited = not (Time.due now peerListLimit (grLastPeerList gr))
      sentPeers = flags .&. syncPeers /= 0 && (first || not limited)
  when sentState $ forM_ (grSharedState gr) $ \(_, signed) -> do
    sendLossless g pk gpSharedState signed
    sendLossless g pk gpModList (packModList $ grModList gr)
    forM_ (snd $ grSanctions gr) $ \creds -> when (crVersion creds > 0) $
      sendLossless g pk gpSanctionsList (packSanctionsList (fst $ grSanctions gr) creds)
  when sentTopic $ forM_ (grTopic gr) $ \(t, signed) ->
    when (tiVersion t > 0) $ sendLossless g pk gpTopic signed
  when sentPeers $ do
    modifyGroup g $ \gr' -> gr' { grLastPeerList = Just now }
    -- After a new password, some of them can have the old one.
    let others = filter (\p -> peerEncPk p /= pk && isInformed gr p) (confirmedPeers gr)
    if null others
      then sendLossless g pk gpSyncResponse BS.empty
      else mapM_ (sendLossless g pk gpSyncResponse . announcePeer) others
  when (sentState || sentTopic || sentPeers) $
    modifyPeer g pk $ \p -> p { peerLastSyncReply = Just now })

announcePeer :: Peer -> ByteString
announcePeer p = packAnnounce $ Announce (peerEncPk p) (peerAddr p) (listToMaybe $ peerRelays p)

-- | We don't answer sync requests again for some time.
syncedRecently :: Timestamp -> Peer -> Bool
syncedRecently now = not . Time.due now peerSyncLimit . peerLastSyncReply

-- | Announce a new peer to all peers that don't know it yet.
announceNewPeer :: GroupMonad m => GroupNumber -> PublicKey -> m ()
announceNewPeer g pk = getGroup g >>= mapM_ (\gr -> forM_ (Map.lookup pk (grPeers gr)) $ \new -> do
  now <- askTime
  let needsIt p
        -- It knows our members from our peer list. In a private group, they
        -- ignore peers they don't know. We also tell them about a stranger that we
        -- asked about.
        | peerConfirmed p && (isJust (peerLastSyncReply new) || isJust (lookup pk . lately now $ grQuestions gr)) = isPrivate gr
        -- These got our peer list before and can't ask for it again yet.
        | otherwise = syncedRecently now p
  forM_ (Map.elems . Map.delete pk $ grPeers gr) $ \p ->
    when (peerHandshaked p && not (peerKicked p) && needsIt p) $
      sendLossless g (peerEncPk p) gpSyncResponse (announcePeer new))

sendReject :: GroupMonad m => GroupNumber -> PublicKey -> JoinFail -> m ()
sendReject g pk = sendLossy g pk gpInviteResponseReject . BS.singleton . fromIntegral . fromEnum

-- | Tell a peer that its password is wrong. Our proof contains the version of our
-- settings. The peer then knows if its password is an old one.
rejectPassword :: GroupMonad m => GroupNumber -> PublicKey -> m ()
rejectPassword g pk = sendProof g pk >> sendReject g pk JoinFailBadPassword

-- | Tell a peer that somebody was kicked.
sendKick :: GroupMonad m => GroupNumber -> PublicKey -> PublicKey -> m ()
sendKick g pk = sendLossless g pk gpBroadcast . kickOf

kickOf :: PublicKey -> ByteString
kickOf = BS.cons bcKickPeer . keyBytes

-- | Refuse a member that we kicked. It can have missed the kick, so we tell it again.
-- toxcore only listens to peers that introduced themselves, so we do that first if the
-- member has the right password.
refuseKicked :: GroupMonad m => GroupNumber -> Group -> Peer -> Word8 -> ByteString -> m [GroupEvent]
refuseKicked g gr p ty body = do
  let pk = peerEncPk p
  when (ty `elem` [gpInviteRequest, gpPeerInfoResponse] && sentPassword gr body) $ do
    modifyPeer g pk $ \q -> q { peerInformed = True }
    sendPeerInfo g pk
  sendKick g pk pk
  sendReject g pk JoinFailUnknown
  deletePeer g pk ExitKicked ""


{-------------------------------------------------------------------------------
 -
 - :: Commands.
 -
 ------------------------------------------------------------------------------}

newExtKeys :: MonadRandomBytes m => m ExtKeys
newExtKeys = do
  keys <- Sign.newSignKeyPair
  maybe newExtKeys return (extKeysFromSign keys)

firstSharedState :: PublicKey -> ByteString -> Bool -> SharedState
firstSharedState founderEnc founderSig private = SharedState
  { ssVersion     = 1
  , ssFounderEnc  = founderEnc
  , ssFounderSig  = founderSig
  , ssMaxPeers    = defaultMaxPeers
  , ssGroupName   = BS.empty
  , ssPrivacy     = if private then 1 else 0
  , ssPassword    = BS.empty
  , ssModListHash = modListHash []
  , ssTopicLock   = 0
  , ssVoice       = 0
  }

createGroup :: GroupMonad m => Bool -> ByteString -> ByteString -> m (Maybe GroupNumber)
createGroup private name nick
  | BS.null name || BS.length name > maxGroupNameSize || BS.null nick || BS.length nick > maxNickSize = return Nothing
  | otherwise = do
      chat <- newExtKeys
      self <- newExtKeys
      now <- askTime
      number <- freeGroupNumber
      forM number $ \g -> do
        nonceKey <- randomBytes 32
        let chatKeys = extSign chat
            state = (firstSharedState (extEncPk self) (extSigPk self) private) { ssGroupName = name }
            topic = TopicInfo 1 BS.empty (extSigPk self)
            gr = (newGroup (extSigPk chat) self nick (if private then joinPrivate else joinPublic) BS.empty)
                   { grChatKeys    = Just chatKeys
                   , grNonceKey    = nonceKey
                   , grState       = Connected
                   , grSharedState = Just (state, signSharedState chatKeys state)
                   , grTopic       = Just (topic, signTopic (extSign self) topic)
                   , grSanctions   = ([], Just $ emptyCreds (extSign self) 1)
                   , grConnectedAt = Just now
                   , grAloneUntil  = Just now
                   }
        setGroup g (Just gr)
        unless private $ startSearch g (extSigPk chat)
        return g

inviteFriend :: GroupMonad m => GroupNumber -> PublicKey -> m Bool
inviteFriend g friend = getGroup g >>= \case
  Just gr | grState gr /= Disconnected, Just (s, _) <- grSharedState gr -> do
    sent <- sendToFriend friend . BS.cons packetIdGroupInvite $
      BS.pack [friendInviteMarker, inviteGroup] <> grChatId gr <> keyBytes (selfEncPk gr) <> ssGroupName s
    when sent $ modifyGroup g $ \gr' -> gr' { grInvites = take maxSavedInvites $ friend : filter (/= friend) (grInvites gr') }
    return sent
  _ -> return False

-- | Forget all invites for a friend that we deleted.
forgetInvites :: GroupMonad m => PublicKey -> m ()
forgetInvites friend = do
  numbers <- Map.keys . groups <$> getGroups
  forM_ numbers $ \g -> modifyGroup g $ \gr -> gr { grInvites = filter (/= friend) (grInvites gr) }

data AcceptError = AcceptBadInvite | AcceptAlreadyJoined | AcceptBadNick | AcceptTooMany | AcceptFailed
  deriving (Eq, Show)

acceptInvite :: GroupMonad m
             => PublicKey -> ByteString -> ByteString -> ByteString
             -> m (Either AcceptError GroupNumber)
acceptInvite friend inviteData nick password
  | BS.length inviteData < inviteLength = return $ Left AcceptBadInvite
  | BS.null nick || BS.length nick > maxNickSize = return $ Left AcceptBadNick
  | otherwise = do
      let chatId = BS.take chatIdLength inviteData
      existing <- findGroupByChatId chatId
      state <- maybe (return Nothing) (fmap (fmap grState) . getGroup) existing
      forgetLeft chatId
      number <- freeGroupNumber
      case (existing, keyAt chatIdLength inviteData, number) of
        -- We were kicked, or left without deleting the group.
        (Just g, Just inviterPk, _) | state == Just Disconnected -> do
          _ <- rejoin g nick (BS.take maxPasswordSize password)
          modifyGroup g $ \gr -> gr { grInvitedBy = Just friend }
          sent <- meetFriend g friend inviterPk
          if sent then return (Right g) else Left AcceptFailed <$ disconnect g
        (Just _, _, _) -> return $ Left AcceptAlreadyJoined
        (_, Nothing, _) -> return $ Left AcceptBadInvite
        (_, _, Nothing) -> return $ Left AcceptTooMany
        (Nothing, Just inviterPk, Just g) -> do
          self <- newExtKeys
          nonceKey <- randomBytes 32
          now <- askTime
          setGroup g . Just $ (newGroup chatId self nick joinPrivate password)
            { grNonceKey = nonceKey, grInvitedBy = Just friend, grAloneUntil = Just now }
          sent <- meetFriend g friend inviterPk
          if sent then return (Right g) else do
            setGroup g Nothing
            return $ Left AcceptFailed

-- | Connect to a friend that is in the group. Until we are in, we also tell it
-- that we accept its invite.
meetFriend :: GroupMonad m => GroupNumber -> PublicKey -> PublicKey -> m Bool
meetFriend g friend pk = do
  now <- askTime
  addr <- friendAddress friend
  modifyGroup g . recordIntroduced now $ Announce pk addr Nothing
  _ <- addPeer g pk addr (Just friend)
  -- We may be trying an old address of this peer. Start again.
  modifyPeer g pk $ \p -> if peerHandshaked p then p else
    p { peerAddr = addr <|> peerAddr p, peerFriend = Just friend, peerLastHandshake = Nothing, peerLastRecv = now }
  getGroup g >>= \case
    Just gr | isJoining gr -> sendToFriend friend . BS.cons packetIdGroupInvite $
      BS.pack [friendInviteMarker, inviteAccepted] <> grChatId gr <> keyBytes (selfEncPk gr)
    _ -> return True

-- | We find peers through the onion, and announce ourselves there too.
joinPublicGroup :: GroupMonad m
                => ByteString -> ByteString -> ByteString -> m (Either AcceptError GroupNumber)
joinPublicGroup chatId nick password
  | BS.length chatId /= chatIdLength || isNothing (chatEncPk chatId) = return $ Left AcceptBadInvite
  | BS.null nick || BS.length nick > maxNickSize = return $ Left AcceptBadNick
  | otherwise = do
      existing <- findGroupByChatId chatId
      forgetLeft chatId
      number <- freeGroupNumber
      case (existing, number) of
        (Just _, _) -> return $ Left AcceptAlreadyJoined
        (_, Nothing) -> return $ Left AcceptTooMany
        (Nothing, Just g) -> do
          self <- newExtKeys
          nonceKey <- randomBytes 32
          now <- askTime
          setGroup g . Just $ (newGroup chatId self nick joinPublic password)
            { grNonceKey = nonceKey, grAloneUntil = Just now }
          startSearch g chatId
          return $ Right g

-- | Connect to a group again. We take a new nick and a password if they aren't
-- empty. All members leave our list first, without an event for each. If somebody
-- lets us in, the password was right.
rejoin :: GroupMonad m => GroupNumber -> ByteString -> ByteString -> m Bool
rejoin g nick password = getGroup g >>= \case
  Just gr | BS.length nick <= maxNickSize, BS.length password <= maxPasswordSize -> do
    now <- askTime
    unless (grState gr == Disconnected) . void $ broadcast g bcPeerExit BS.empty
    _ <- disconnect g
    modifyGroup g $ \gr' -> gr'
      { grState = Connecting
      , grNick = if BS.null nick then grNick gr else nick
      -- A founder doesn't need this.
      , grPassword = password <$ guard (not (BS.null password) && not (isSynced gr && (selfRole gr == Founder || password == settingsPassword gr)))
      , grConnectedAt = Nothing
      , grAloneUntil = Just now
      , grRejectedBy = Nothing
      , grLastSync = Nothing
      , grPeersLoaded = Nothing
      , grLastProbe = Nothing
      , grProbeBackoff = loadPeersInterval
      , grLost = []
      }
    True <$ unless (isPrivate gr) (startSearch g (grChatId gr))
  _ -> return False

startSearch :: GroupMonad m => GroupNumber -> ByteString -> m ()
startSearch g chatId = forM_ (Sodium.decode chatId) $ \searchKey -> do
  Onion.addGroupSearch searchKey
  modifyGroup g $ \gr -> gr { grSearchKey = Just searchKey }
  askTime >>= announceSelf g

stopSearch :: GroupMonad m => GroupNumber -> m ()
stopSearch g = getGroup g >>= mapM_ (\gr -> do
  mapM_ Onion.removeGroupSearch (grSearchKey gr)
  Onion.setOwnGroupAnnounce (grChatId gr) Nothing
  modifyGroup g $ \gr' -> gr' { grSearchKey = Nothing, grAnnounced = Nothing })

announceSelf :: GroupMonad m => GroupNumber -> Timestamp -> m ()
announceSelf g now = getGroup g >>= mapM_ (\gr -> forM_ (grSearchKey gr) $ \searchKey -> do
  addr <- DHT.getsDht DhtState.dhtSelfAddress
  relay <- listToMaybe <$> groupTcp gr Tcp.connectedRelays
  let announce = Announce (selfEncPk gr) addr relay
      due = announceChanged addr relay gr || maybe False ((<= now) . (`Time.addTime` announceInterval) . snd) (grAnnounced gr)
  if isNothing addr && isNothing relay
    -- Nobody can reach us now. We announce ourselves again as soon as that changes.
    then do
      Onion.setGroupAnnounce searchKey Nothing
      Onion.setOwnGroupAnnounce (grChatId gr) Nothing
      modifyGroup g $ \gr' -> gr' { grAnnounced = Nothing }
    else when (searchable gr && due) $ do
      let packed = packAnnounce announce
      Onion.setGroupAnnounce searchKey . Just $ grChatId gr <> packed
      Onion.setOwnGroupAnnounce (grChatId gr) (Just (selfEncPk gr, packed))
      modifyGroup g $ \gr' -> gr' { grAnnounced = Just (announce, now) })

-- | Search via onion frequently while the group is empty.
searchForPeers :: GroupMonad m => GroupNumber -> m ()
searchForPeers g = getGroup g >>= mapM_ (\gr ->
  mapM_ (`Onion.setGroupSearching` null (confirmedPeers gr)) (grSearchKey gr))

-- | A public group, found under its search key.
searchable :: Group -> Bool
searchable gr = isJust (grSearchKey gr) && not (isPrivate gr) && grState gr /= Disconnected

announceChanged :: Maybe SocketAddress -> Maybe NodeInfo -> Group -> Bool
announceChanged addr relay gr = searchable gr && (isJust addr || isJust relay)
  && Just (Announce (selfEncPk gr) addr relay) /= (fst <$> grAnnounced gr)

announceInterval :: TimeDiff
announceInterval = Time.seconds 50

meetAnnounced :: GroupMonad m => GroupNumber -> Announce -> m ()
meetAnnounced g a = when (isJust (anAddr a) || isJust (anRelay a)) $ do
  _ <- addPeer g (anPk a) (anAddr a) Nothing
  mapM_ (learnRelay g (anPk a)) (anRelay a)

-- | Contact an introduced member. We are both in the group and only have to exchange
-- infos.
meetIntroduced :: GroupMonad m => GroupNumber -> Announce -> Bool -> m ()
meetIntroduced g a goFirst = do
  meetAnnounced g a
  modifyPeer g (anPk a) $ \p -> p { peerPendingType = requestPeerInfoExchange, peerGoFirst = goFirst }

handleOnionEvent :: GroupMonad m => Onion.OnionEvent -> m [GroupEvent]
handleOnionEvent = \case
  Onion.GroupAnnouncesFound chatId bytes -> do
    mg <- findGroupByChatId chatId
    forM_ ((,) <$> mg <*> unpackAnnounces bytes) $ \(g, announces) -> getGroup g >>= mapM_ (\gr ->
      unless (isPrivate gr || grState gr == Disconnected) $ forM_ (take Onion.maxSentAnnounces announces) $ \a ->
        when (anPk a /= selfEncPk gr && Map.notMember (anPk a) (grPeers gr)) $ meetAnnounced g a)
    return []
  _ -> return []

data GroupSendError
  = GroupSendNoGroup | GroupSendTooLong | GroupSendEmpty | GroupSendNotConnected | GroupSendNoPeer | GroupSendNoVoice | GroupSendQueueFull
  deriving (Eq, Show)

-- | Return the random message ID.
sendMessage :: GroupMonad m
            => GroupNumber -> MessageType -> ByteString
            -> m (Either GroupSendError Word32)
sendMessage g ty msg = getGroup g >>= \case
  Nothing -> return $ Left GroupSendNoGroup
  Just gr
    | BS.null msg -> return $ Left GroupSendEmpty
    | BS.length msg > maxMessageSize -> return $ Left GroupSendTooLong
    -- Members can be confirmed before the first sync response arrives.
    | grState gr == Disconnected || (grState gr == Connecting && null (confirmedPeers gr)) -> return $ Left GroupSendNotConnected
    | selfRole gr == Observer || not (hasVoice gr $ selfRole gr) -> return $ Left GroupSendNoVoice
    | otherwise -> do
        msgId <- randomWord32
        let kind = if ty == MessageNormal then bcPlainMessage else bcActionMessage
        unlessFull msgId <$> broadcast g kind (putStrict (putWord32be msgId) <> msg)

sendPrivateMessage :: GroupMonad m
                   => GroupNumber -> PeerId -> MessageType -> ByteString
                   -> m (Either GroupSendError Word32)
sendPrivateMessage g n ty msg = getGroup g >>= \case
  Nothing -> return $ Left GroupSendNoGroup
  Just gr -> case confirmedPeer gr n of
    _ | BS.null msg -> return $ Left GroupSendEmpty
    _ | BS.length msg > maxMessageSize -> return $ Left GroupSendTooLong
    _ | selfRole gr == Observer -> return $ Left GroupSendNoVoice
    Nothing -> return $ Left GroupSendNoPeer
    Just p -> do
      msgId <- randomWord32
      fmap (unlessFull msgId) . trySendLossless g (peerEncPk p) gpBroadcast $
        BS.pack [bcPrivateMessage, if ty == MessageNormal then 0 else 1]
          <> putStrict (putWord32be msgId) <> msg

sendCustomPacket :: GroupMonad m
                 => GroupNumber -> Maybe PeerId -> Bool -> ByteString
                 -> m (Either GroupSendError ())
sendCustomPacket g to lossless bytes = getGroup g >>= \case
  Nothing -> return $ Left GroupSendNoGroup
  Just gr
    | BS.null bytes -> return $ Left GroupSendEmpty
    | BS.length bytes > maxCustomPacketSize -> return $ Left GroupSendTooLong
    | grState gr == Disconnected -> return $ Left GroupSendNotConnected
    | otherwise -> case to of
        Nothing -> unlessFull () . anySent <$> mapM (send gpCustomPacket) (confirmedPeers gr)
        Just n -> maybe (return $ Left GroupSendNoPeer) (fmap (unlessFull ()) . send gpCustomPrivatePacket) (confirmedPeer gr n)
  where
    send ty p
      | lossless = trySendLossless g (peerEncPk p) ty bytes
      | otherwise = True <$ sendLossy g (peerEncPk p) ty bytes

unlessFull :: a -> Bool -> Either GroupSendError a
unlessFull a sent = if sent then Right a else Left GroupSendQueueFull

mayTopic :: Group -> Bool
mayTopic gr = isJust (grSharedState gr) && isJust (grTopic gr) && maySetTopic gr (extSigPk $ grSelf gr)

setTopic :: GroupMonad m => GroupNumber -> ByteString -> m Bool
setTopic g topic = getGroup g >>= \case
  Just gr | BS.length topic <= maxTopicSize, mayTopic gr
          , Just (s, _) <- grSharedState gr, Just (old, _) <- grTopic gr
          , not (ssTopicLock s == 0 && tiVersion old == maxBound) -> do
    let version = if ssTopicLock s == 0 then tiVersion old + 1 else ssTopicLock s
        info = TopicInfo version topic (extSigPk $ grSelf gr)
        signed = signTopic (extSign $ grSelf gr) info
    freeFounder g
    now <- askTime
    modifyGroup g $ takeTopic now info signed
    _ <- sendToConfirmed g gpTopic signed
    return True
  _ -> return False

setNick :: GroupMonad m => GroupNumber -> ByteString -> m Bool
setNick g nick
  | BS.null nick || BS.length nick > maxNickSize = return False
  | otherwise = getGroup g >>= \case
      Nothing -> return False
      Just _ -> do
        modifyGroup g $ \gr -> gr { grNick = nick }
        True <$ broadcastInfo g bcNick nick

setStatus :: GroupMonad m => GroupNumber -> Word8 -> m Bool
setStatus g status
  | status > maxPeerStatus = return False
  | otherwise = getGroup g >>= \case
      Nothing -> return False
      Just _ -> do
        modifyGroup g $ \gr -> gr { grStatus = status }
        True <$ broadcastInfo g bcStatus (BS.singleton status)

data ModError = ModNoGroup | ModNoPeer | ModNotAllowed | ModNoChange | ModFailed
  deriving (Eq, Show)

-- | The member can be cut off from us right now. We keep the connection until it
-- has heard of the kick.
kickPeer :: GroupMonad m => GroupNumber -> PeerId -> m (Either ModError ())
kickPeer g n = getGroup g >>= \case
  Nothing -> return $ Left ModNoGroup
  Just gr -> case confirmedPeer gr n of
    Nothing -> return $ Left ModNoPeer
    Just p
      | selfRole gr > Moderator || role == Founder || (selfRole gr /= Founder && role == Moderator) ->
          return $ Left ModNotAllowed
      | otherwise -> do
          demoted <- if role /= User then setRole g n User else return (Right ())
          case demoted of
            Left err -> return $ Left err
            Right () -> do
              now <- askTime
              _ <- broadcast g bcKickPeer (keyBytes pk)
              modifyGroup g $ recordKick now pk . forgetMember pk
              modifyPeer g pk $ \q -> q { peerKicked = True, peerConfirmed = False, peerIntroduced = False, peerJoinReported = False
                                       , peerInformed = False, peerGoFirst = False, peerLastRecv = now, peerAwaitedSince = Just now }
              return $ Right ()
      where role = peerRole gr p
            pk = peerEncPk p

-- | The founder assigns moderators. Moderators assign observers.
setRole :: GroupMonad m => GroupNumber -> PeerId -> Role -> m (Either ModError ())
setRole g n new = getGroup g >>= \case
  Nothing -> return $ Left ModNoGroup
  Just gr -> case confirmedPeer gr n of
    Nothing -> return $ Left ModNoPeer
    Just p
      | new == Founder || current == new -> return $ Left ModNoChange
      | current == Founder || selfRole gr > Moderator -> return $ Left ModNotAllowed
      | selfRole gr /= Founder && (new == Moderator || current == Moderator) -> return $ Left ModNotAllowed
      | otherwise -> do
          ok <- case current of
            Moderator -> setModerator g p False `andThen` when' (new == Observer) (setObserver g p True)
            Observer -> setObserver g p False `andThen` when' (new == Moderator) (setModerator g p True)
            _ -> if new == Moderator then setModerator g p True else setObserver g p True
          return $ if ok then Right () else Left ModFailed
      where current = peerRole gr p
  where
    andThen a b = a >>= \ok -> if ok then b else return False
    when' c a = if c then a else return True

setModerator :: GroupMonad m => GroupNumber -> Peer -> Bool -> m Bool
setModerator g p add = getGroup g >>= \case
  Just gr0 | selfRole gr0 == Founder, grState gr0 /= Disconnected, isJust (grChatKeys gr0)
           , Just sigPk <- peerSigPk p -> do
    room <- if add && length (grModList gr0) >= fromIntegral maxModerators then pruneModList g else return True
    gr <- fromMaybe gr0 <$> getGroup g
    if not room then return False else do
      let mods = (if add then (sigPk :) else id) (filter (/= sigPk) (grModList gr))
      now <- askTime
      modifyGroup g $ \gr' -> gr' { grModList = mods, grModeratedAt = if add then grModeratedAt gr' else Just now }
      unless add $ resignFor g sigPk
      ok <- updateSharedState g $ \s -> s { ssModListHash = modListHash mods }
      when ok . void $ broadcast g bcSetMod (BS.singleton (if add then 1 else 0) <> sigPk)
      return ok
  _ -> return False

-- | Take ourselves off the list of observers. The founder is never one.
freeFounder :: GroupMonad m => GroupNumber -> m ()
freeFounder g = getGroup g >>= mapM_ (\gr -> do
  let (sanctions, ours) = grSanctions gr
      sanctions' = filter ((/= selfEncPk gr) . snTarget) sanctions
      creds = makeCreds (extSign $ grSelf gr) sanctions' (maybe 0 crVersion ours + 1)
  when (selfRole gr == Founder && length sanctions' < length sanctions) $ do
    modifyGroup g $ \gr' -> gr' { grSanctions = (sanctions', Just creds) }
    void $ sendToConfirmed g gpSanctionsList (packSanctionsList sanctions' creds))

-- | Sign again with our own key the sanctions and topic that a former moderator
-- signed. The founder is never an observer.
resignFor :: GroupMonad m => GroupNumber -> ByteString -> m ()
resignFor g sigPk = getGroup g >>= mapM_ (\gr -> do
  let (sanctions, ours) = grSanctions gr
      self = extSign (grSelf gr)
  when (any ((== sigPk) . snSetter) sanctions || fmap crSigPk ours == Just sigPk) $ do
    let sanctions' = [ if snSetter sn == sigPk then resignSanction self sn else sn | sn <- sanctions, snTarget sn /= selfEncPk gr ]
        creds = makeCreds self sanctions' (maybe 0 crVersion ours + 1)
    modifyGroup g $ \gr' -> gr' { grSanctions = (sanctions', Just creds) }
    void $ sendToConfirmed g gpSanctionsList (packSanctionsList sanctions' creds)
  forM_ (grTopic gr) $ \(t, _) -> when (tiSetter t == sigPk) . void $ setTopic g (tiTopic t))

-- | Make room in a full moderator list as toxcore does, by removing the first
-- moderator who isn't here.
pruneModList :: GroupMonad m => GroupNumber -> m Bool
pruneModList g = getGroup g >>= \case
  Just gr | Just sigPk <- find (\k -> all ((/= Just k) . peerSigPk) (Map.elems $ grPeers gr)) (grModList gr) -> do
    let mods = filter (/= sigPk) (grModList gr)
    modifyGroup g $ \gr' -> gr' { grModList = mods }
    ok <- updateSharedState g $ \s -> s { ssModListHash = modListHash mods }
    when ok $ do
      void $ sendToConfirmed g gpModList (packModList mods)
      resignFor g sigPk
    return ok
  _ -> return False

-- | Make room in a full sanctions list like toxcore. The first observer who
-- isn't here stops being one.
pruneSanctions :: GroupMonad m => GroupNumber -> m Bool
pruneSanctions g = getGroup g >>= \case
  Just gr | (sanctions, ours) <- grSanctions gr
          , let gone sn = snTarget sn /= selfEncPk gr && all ((/= snTarget sn) . peerEncPk) (confirmedPeers gr)
          , Just sn <- find gone sanctions -> do
    let sanctions' = filter ((/= snTarget sn) . snTarget) sanctions
        creds = makeCreds (extSign $ grSelf gr) sanctions' (maybe 0 crVersion ours + 1)
    modifyGroup g $ \gr' -> gr' { grSanctions = (sanctions', Just creds) }
    -- toxcore puts the setter key in the target key field.
    void . broadcast g bcSetObserver $ BS.singleton 0 <> keyBytes (snTarget sn) <> snSetter sn <> packCreds creds
    return True
  _ -> return False

-- | Toggle between user and observer.
setObserver :: GroupMonad m => GroupNumber -> Peer -> Bool -> m Bool
setObserver g p add = getGroup g >>= \case
  Just gr0 | selfRole gr0 <= Moderator, Just sigPk <- peerSigPk p -> do
    full <- if add && length (fst $ grSanctions gr0) >= fromIntegral maxSanctions
      then not <$> pruneSanctions g
      else return False
    gr <- fromMaybe gr0 <$> getGroup g
    -- Retain the observer topic under our signature.
    when (add && not full) . forM_ (grTopic gr) $ \(t, _) -> when (tiSetter t == sigPk) . void $ setTopic g (tiTopic t)
    gr' <- fromMaybe gr <$> getGroup g
    let (sanctions, ours) = grSanctions gr'
        self = extSign (grSelf gr')
        target = peerEncPk p
        sanction = makeSanction self sanctionTimeSet target
        sanctions'
          | add = sanctions ++ [sanction]
          | otherwise = filter ((/= target) . snTarget) sanctions
        creds = makeCreds self sanctions' (maybe 0 crVersion ours + 1)
    if full then return False else do
      modifyGroup g $ \gr'' -> gr'' { grSanctions = (sanctions', Just creds) }
      void . broadcast g bcSetObserver $ BS.singleton (if add then 1 else 0) <> keyBytes target <> sigPk
        <> (if add then snPacked sanction else BS.empty) <> packCreds creds
      return True
  _ -> return False

updateSharedState :: GroupMonad m => GroupNumber -> (SharedState -> SharedState) -> m Bool
updateSharedState g f = getGroup g >>= \case
  Just gr | selfRole gr == Founder, grState gr /= Disconnected
          , Just chatKeys <- grChatKeys gr, Just (s, _) <- grSharedState gr -> do
    now <- askTime
    let s' = (f s) { ssVersion = ssVersion s + 1 }
        signed = signSharedState chatKeys s'
    modifyGroup g $ withSharedState now Nothing s' signed
    True <$ (getGroup g >>= mapM_ (mapM_ (sendSettings g . peerEncPk) . confirmedPeers))
  _ -> return False

data PasswordError
  = PasswordNoGroup | PasswordTooLong | PasswordNotAllowed
  | PasswordNotConnected -- ^ We can't tell all members right now.
  deriving (Eq, Show)

-- | Set a new password. We tell it to all members that we see, and to some that we
-- just lost. The others have to enter it. We don't change it while members can still
-- be on their way to us, or while we can be the one who is cut off.
setPassword :: GroupMonad m => GroupNumber -> ByteString -> m (Either PasswordError ())
setPassword g pw = getGroup g >>= \case
  Nothing -> return $ Left PasswordNoGroup
  Just gr
    | BS.length pw > maxPasswordSize -> return $ Left PasswordTooLong
    | selfRole gr /= Founder -> return $ Left PasswordNotAllowed
    | grState gr == Disconnected -> return $ Left PasswordNotConnected
    | otherwise -> do
        now <- askTime
        online <- (||) <$> Onion.getsOnion Onion.isConnected <*> (not . null <$> groupTcp gr Tcp.connectedRelays)
        let lost = [ pk | (pk, since) <- grLost gr, not (Time.due now reconnectStale (Just since)) ]
            cutOff = null (confirmedPeers gr) && not (all (canTellLost now gr) lost)
            early = not (Time.due now confirmedTimeout (grAloneUntil gr))
        if pw /= settingsPassword gr && missesMember gr && (not online || cutOff || early)
          then return $ Left PasswordNotConnected
          else do
            -- All members that we see can have the new password.
            modifyGroup g $ \gr' -> gr' { grRestored = False }
            ok <- updateSharedState g $ \s -> s { ssPassword = pw }
            if not ok then return $ Left PasswordNotAllowed else
              Right () <$ modifyGroup g (\gr' -> gr' { grPassword = Nothing })

setPeerLimit :: GroupMonad m => GroupNumber -> Word16 -> m Bool
setPeerLimit g n
  | n < 1 || n > maxGroupPeers = return False
  | otherwise = updateSharedState g $ \s -> s { ssMaxPeers = n }

setVoice :: GroupMonad m => GroupNumber -> Voice -> m Bool
setVoice g v = updateSharedState g $ \s -> s { ssVoice = fromIntegral (fromEnum v) }

-- | Public groups are announced in the onion.
setPrivacy :: GroupMonad m => GroupNumber -> Bool -> m Bool
setPrivacy g private = getGroup g >>= \case
  Just gr | Just (s, _) <- grSharedState gr -> do
    ok <- updateSharedState g $ \s' -> s' { ssPrivacy = if private then 1 else 0 }
    when ok . void $ stateChanged g s (s { ssPrivacy = if private then 1 else 0 })
    return ok
  _ -> return False

-- | Locking signs the topic again with a new version.
setTopicLock :: GroupMonad m => GroupNumber -> Bool -> m Bool
setTopicLock g locked = getGroup g >>= \case
  Just gr | selfRole gr == Founder, grState gr /= Disconnected
          , Just (s, signed) <- grSharedState gr, Just (t, _) <- grTopic gr ->
    if locked == (ssTopicLock s == 0) then return True else if locked
      then do
        modifyGroup g $ \gr' -> gr' { grSharedState = Just (s { ssTopicLock = 0 }, signed) }
        topicSet <- setTopic g (tiTopic t)
        if topicSet then updateSharedState g id else do
          modifyGroup g $ \gr' -> gr' { grSharedState = Just (s, signed) }
          return False
      else freeFounder g >> updateSharedState g (\s' -> s' { ssTopicLock = tiVersion t })
  _ -> return False

-- | Takes a parting message. We resend it until all peers receive it.
leave :: GroupMonad m => GroupNumber -> ByteString -> m Bool
leave g part = getGroup g >>= \case
  Nothing -> return False
  Just _ -> do
    _ <- broadcast g bcPeerExit (BS.take maxPartSize part)
    now <- askTime
    getGroup g >>= mapM_ (\gr -> do
      mapM_ Onion.removeGroupSearch (grSearchKey gr)
      Onion.setOwnGroupAnnounce (grChatId gr) Nothing
      setGroup g Nothing
      setLeft g gr { grPeers = Map.filter peerConfirmed (grPeers gr) } now)
    return True

-- | Keep a group we left while some peers still need our packets. After
-- 'leavingTimeout', we assume that they are gone.
setLeft :: GroupMonad m => GroupNumber -> Group -> Timestamp -> m ()
setLeft g gr since = do
  now <- askTime
  Groups gs left jobs <- getGroups
  let waiting = Map.filter (not . Map.null . peerSendArray) (grPeers gr)
      end = Time.addTime since leavingTimeout
      due = minimum (end : concatMap (map resendDue . Map.elems . peerSendArray) (Map.elems waiting))
  if Map.null waiting || end <= now
    then do
      putGroups $ Groups gs (Map.delete g left) (Schedule.cancel (LeftWork g) jobs)
      Pools.closePool (grChatId gr)
    else putGroups $ Groups gs (Map.insert g (since, gr { grPeers = waiting }) left) (Schedule.at due (LeftWork g) jobs)

-- | Stop waiting for peers of a group we left, because we're joining it again.
forgetLeft :: GroupMonad m => ByteString -> m ()
forgetLeft chatId = do
  left <- leftGroups <$> getGroups
  forM_ (Map.toList left) $ \(g, (since, gr)) -> when (grChatId gr == chatId) $
    setLeft g gr { grPeers = Map.empty } since

-- | Resend packets that were not acknowledged yet.
leftWork :: GroupMonad m => GroupNumber -> Timestamp -> m ()
leftWork g now = Map.lookup g . leftGroups <$> getGroups >>= mapM_ (\(since, gr) -> do
  let due = (<= now) . resendDue
      sent p = p { peerSendArray = Map.map (\s -> if due s then s { sentLastTry = now } else s) (peerSendArray p) }
  forM_ (grPeers gr) $ \p -> mapM_ (uncurry (retransmit gr p)) . filter (due . snd) $ Map.toList (peerSendArray p)
  setLeft g gr { grPeers = Map.map sent (grPeers gr) } since)

-- | We only handle acknowledgements in groups we left.
handleLeftAck :: GroupMonad m => PublicKey -> ByteString -> m ()
handleLeftAck pk payload = do
  left <- leftGroups <$> getGroups
  forM_ (Map.toList left) $ \(g, (since, gr)) -> forM_ (Map.lookup pk (grPeers gr) >>= openPacket (grNonceKey gr) False payload) $ \case
    (p, (ty, _, body)) | ty == gpMessageAck
                       , Just (ackType, msgId) <- runGetStrict ((,) <$> getWord8 <*> getWord64be) body, ackType == ackRecv ->
      setLeft g gr { grPeers = Map.insert pk p { peerSendArray = Map.delete msgId (peerSendArray p) } (grPeers gr) } since
    _ -> return ()


{-------------------------------------------------------------------------------
 -
 - :: Friend invites.
 -
 ------------------------------------------------------------------------------}

-- | Lossless data from a friend. We take group invites.
handleFriendPacket :: GroupMonad m => PublicKey -> ByteString -> m [GroupEvent]
handleFriendPacket friend bytes
  | Just (ident, rest) <- BS.uncons bytes, ident == packetIdGroupInvite = do
      known <- isFriend friend
      -- After the invite marker and type.
      if known && BS.length rest >= 2 + inviteLength && BS.index rest 0 == friendInviteMarker
        then handleFriendInvite friend (BS.index rest 1) (BS.drop 2 rest)
        else return []
  | otherwise = return []

handleFriendInvite :: GroupMonad m => PublicKey -> Word8 -> ByteString -> m [GroupEvent]
handleFriendInvite friend ty payload
  | ty == inviteGroup = findGroupByChatId chatId >>= \case
      Nothing -> return invites
      -- We already accepted an invite, but aren't in yet. Our user has to decide about
      -- an invite from somebody else, because the password was for the first friend.
      Just g -> getGroup g >>= \case
        Just gr | grState gr == Disconnected -> return invites
                | not (isJoining gr) -> return []
                | maybe False (/= friend) (grInvitedBy gr) -> return invites
        _ -> do
          modifyGroup g $ \gr -> gr { grInvitedBy = Just friend }
          [] <$ mapM_ (meetFriend g friend) peerPk
  | ty == inviteAccepted = withGroup $ \g gr -> do
      addr <- friendAddress friend
      relays <- take maxSharedRelays <$> Tcp.connectedRelays
      forM_ peerPk $ \pk -> if
        | grState gr == Disconnected -> return ()
        | friend `notElem` grInvites gr -> return ()
        | otherwise -> do
            modifyGroup g $ acceptedBy friend pk
            _ <- addPeer g pk addr (Just friend)
            -- Its handshake can be faster than this packet. If not, we wait for it. toxcore
            -- waits for our password if we contact it.
            now <- askTime
            modifyPeer g pk $ \p -> p { peerLastHandshake = peerLastHandshake p <|> Just now }
            -- Share relay info to let the peer connect.
            mapM_ (learnRelay g pk) relays
            when (isJust addr || not (null relays)) . void . sendToFriend friend . BS.cons packetIdGroupInvite $
              BS.pack [friendInviteMarker, inviteConfirmation] <> chatId <> keyBytes (selfEncPk gr) <> packRelays relays
      return []
  | ty == inviteConfirmation = withGroup $ \g gr -> do
      when (grState gr /= Disconnected) $ do
        addr <- friendAddress friend
        forM_ peerPk $ \pk -> case Map.lookup pk (grPeers gr) of
          Just p0 | peerFriend p0 == Just friend -> do
            -- It knows us now. It can have ignored our first handshake.
            modifyPeer g pk $ \p -> p
              { peerAddr = peerAddr p <|> addr
              , peerLastHandshake = if peerHandshaked p || peerPendingReply p then peerLastHandshake p else Nothing
              }
            mapM_ (learnRelay g pk) theirRelays
            -- The connection can break before we are in. toxcore doesn't answer our probes.
            when (grState gr == Connecting) $ getPeer g pk >>= mapM_ (modifyGroup g . savePeer)
          _ -> return ()
      return []
  | ty == inviteProbe = do
      now <- askTime
      ourPk <- ourRealKey
      relays <- take maxSharedRelays <$> Tcp.connectedRelays
      let answer gr = BS.pack [friendInviteMarker, inviteProbeResponse] <> grChatId gr <> keyBytes (selfEncPk gr)
            <> packRelays relays
          -- Without the shared state we can't let anybody in.
          canAnswer gr = grState gr /= Disconnected && isJust (grSharedState gr)
      ours <- Map.toList . Map.filter canAnswer . groups <$> getGroups
      forM_ ours $ \(g, gr) -> forM_ (openProbe (grChatId gr) ourPk payload) $ \keys@(_, pk) -> do
        -- We may not have heard that it accepted our invite.
        let invited = friend `elem` grInvites gr
        when invited $ modifyGroup g (acceptedBy friend pk)
        when (invited || mayAsk now gr keys) . void . sendToFriend friend . BS.cons packetIdGroupInvite $ answer gr
      return []
  | ty == inviteProbeResponse = withGroup $ \g gr -> do
      addr <- friendAddress friend
      -- In a private group, a friend that we don't remember can be somebody who was
      -- kicked. Only the friend who invited us can let us in.
      let member pk = isRemembered gr pk || isFounder gr pk
          missing pk = member pk && grState gr /= Disconnected && not (maybe False peerHandshaked $ Map.lookup pk (grPeers gr))
          allowed pk = if isSynced gr then member pk || not (isPrivate gr) else maybe True (== friend) (grInvitedBy gr)
      forM_ peerPk $ \pk -> when ((seeking gr || missing pk) && allowed pk && (isJust addr || not (null theirRelays))) $ do
        _ <- meetFriend g friend pk
        mapM_ (learnRelay g pk) theirRelays
      return []
  | otherwise = return []
  where
    chatId = BS.take chatIdLength payload
    peerPk = keyAt chatIdLength payload
    theirRelays = take maxSharedRelays . fromMaybe [] . runGetStrict NodeInfo.getNodes $ BS.drop inviteLength payload
    invites = [ GroupInvite friend (BS.take inviteLength payload) (BS.drop inviteLength payload)
              | BS.length payload > inviteLength, BS.length payload <= inviteLength + maxGroupNameSize ]
    withGroup f = findGroupByChatId chatId >>= \case
      Nothing -> return []
      Just g -> getGroup g >>= maybe (return []) (f g)


{-------------------------------------------------------------------------------
 -
 - :: Receiving.
 -
 ------------------------------------------------------------------------------}

-- | Handle a packet from the DHT socket or a relay.
handlePacket :: GroupMonad m
             => Maybe SocketAddress -> PacketKind.PacketKind -> ByteString -> m [GroupEvent]
handlePacket from kind payload
  | BS.length payload <= packetOverhead || BS.length payload > maxIncomingChunkSize + packetOverhead + keyLength =
      return []
  | kind == PacketKind.GroupHandshake = case handshakeKeys payload of
      Just (senderPk, receiverPk) | senderPk /= receiverPk -> do
        now <- askTime
        gs <- Map.toList . groups <$> getGroups
        case find ((== receiverPk) . selfEncPk . snd) gs of
          Just (g, gr)
            | grState gr /= Disconnected
            , Map.member senderPk (grPeers gr) || isJust (countHandshake now gr)
            , Just h <- openHandshake (extEncSk $ grSelf gr) payload ->
                handleHandshake g from senderPk h
          _ -> return []
      _ -> return []
  | kind == PacketKind.GroupLossless || kind == PacketKind.GroupLossy = case packetSender payload of
      Nothing -> return []
      Just senderPk -> do
        now <- askTime
        gs <- Map.toList . groups <$> getGroups
        let lossless = kind == PacketKind.GroupLossless
            tryPeer (g, gr) = do
              guard $ grState gr /= Disconnected
              p <- Map.lookup senderPk (grPeers gr)
              let active = (\(p', packet) -> (g, gr, heardFrom now p', packet)) <$> openPacket (grNonceKey gr) lossless payload p
                  staged = do
                    guard lossless
                    (theirs, keys, shared, _) <- peerPendingSession p
                    packet@(ty, Just msgId, _) <- unwrapPacket True shared payload
                    guard $ not (isTaggedNonce (grNonceKey gr) payload)
                    -- This is the third message if the peer also answered an old request.
                    guard $ ty == gpHsResponseAck && msgId `elem` [2, 3]
                    return (g, gr, (renew theirs keys shared p) { peerRecvId = msgId - 1 }, packet)
              active <|> staged
            renew theirs keys shared p = (startSession now theirs shared p)
              { peerSession = keys
              , peerSendId = 3
              , peerPendingType = requestInvite
              , peerLastRecv = now
              , peerAwaitedSince = peerAwaitedSince p <|> Just now
              }
        case mapMaybe tryPeer gs of
          (g, gr, p, packet@(ty, msgId, body)) : _ -> do
            modifyPeer g senderPk . const $ sentFrom now from packet gr p
            case msgId of
              Just i  -> handleLossless g senderPk ty i body
              Nothing -> handleLossy g senderPk ty body
          [] -> [] <$ unless lossless (handleLeftAck senderPk payload)
  | otherwise = return []

-- | Open a packet with one of the session keys that the peer can use now. When it
-- uses the new key of a key rotation, we do the same and forget the old key.
openPacket :: ByteString -> Bool -> ByteString -> Peer -> Maybe (Peer, (Word8, Maybe Word64, ByteString))
openPacket nonceKey lossless payload p = current <|> other
  where
    open shared = do
      packet <- unwrapPacket lossless shared payload
      guard $ not (isTaggedNonce nonceKey payload)
      return packet
    current = (,) p { peerOtherShared = next } <$> (open =<< peerShared p)
    other = case peerOtherShared p of
      Just (OldShared old) -> (,) p <$> open old
      Just (NewShared new) -> (,) p { peerShared = Just new, peerOtherShared = Nothing } <$> open new
      Nothing              -> Nothing
    next = case peerOtherShared p of
      Just (OldShared _) -> Nothing
      unused             -> unused

-- | Remember the address of a peer. Packets from relays don't have one.
seenAt :: Timestamp -> Maybe SocketAddress -> Peer -> Peer
seenAt now from p = p { peerAddr = from <|> peerAddr p, peerLastDirect = (now <$ from) <|> peerLastDirect p }

-- | Remember where a packet came from. Anybody can repeat an old packet from
-- another address. We only take a new address from a new message or knock. We ping a
-- peer at once if it moved. Our last packets went to the old address. If it knocked, it
-- may not know our address either.
sentFrom :: Timestamp -> Maybe SocketAddress -> (Word8, Maybe Word64, ByteString) -> Group -> Peer -> Peer
sentFrom now from (ty, msgId, body) gr p
  | isNothing from || from == peerAddr p = seenAt now from knocked
  | isNew = seenAt now from knocked { peerLastPing = Time.addTime now (negate pingInterval), peerKnocksBack = isJust number, peerLastKnock = Nothing }
  | otherwise = knocked
  where
    number = guard (ty == gpPing) >> unpackKnock body
    knocked = p { peerKnocked = maybe id max number (peerKnocked p) }
    isNew = case msgId of
      Just n  -> n > peerRecvId p && n <= peerRecvId p + receiveWindow gr p && Map.notMember n (peerRecvArray p)
      Nothing -> maybe False (> peerKnocked p) number

-- | How far ahead we keep the messages of a peer. Strangers don't have much to say, and
-- could fill our memory. Many members together could also do that, so each of them can
-- only have as many as there is room left.
receiveWindow :: Group -> Peer -> Word64
receiveWindow gr p
  | peerConfirmed p || isJust (peerSyncResponses p) = fromIntegral . max 16 . min bufferSize $ maxEarlyPackets - early
  | otherwise = 16
  where early = sum (Map.size . peerRecvArray <$> grPeers gr)

handleHandshake :: GroupMonad m
                => GroupNumber -> Maybe SocketAddress -> PublicKey -> Handshake -> m [GroupEvent]
handleHandshake g from senderPk h
  | not (validSigPk senderPk (hsSigPk h)) = return []
  | hsType h == handshakeRequest = getGroup g >>= \case
      Just gr
        | senderPk /= selfEncPk gr
        , hsJoinType h <= joinPrivate
        , not (hsJoinType h == joinPublic && isPrivate gr) -> [] <$ case Map.lookup senderPk (grPeers gr) of
            Just p
              | peerHandshaked p -> stageSession g gr from p h
              -- A kicked member can only try once.
              | isKicked gr senderPk && peerTheirSession p /= Just (hsSessionPk h) -> return ()
              | otherwise -> takeHandshake g from p h
            Nothing -> do
              now <- askTime
              forM_ (countHandshake now gr) $ \counted -> case admits now senderPk counted of
                Nothing -> modifyGroup g (recordReturning now senderPk) >> askWho g senderPk
                Just gr' -> do
                  setGroup g $ Just gr'
                  _ <- addPeer g senderPk from Nothing
                  getPeer g senderPk >>= mapM_ (\p -> takeHandshake g from p h)
      _ -> return []
  | hsType h == handshakeResponse = (,) <$> getGroup g <*> getPeer g senderPk >>= \case
      (Just gr, Just p)
        | senderPk /= selfEncPk gr
        , not (peerHandshaked p)
        , Just shared <- sharedWith (peerSession p) (hsSessionPk h) -> do
            now <- askTime
            modifyPeer g senderPk $ \p' -> seenAt now from (startSession now (hsSessionPk h) shared p')
              { peerSigPk = Just (hsSigPk h)
              , peerRecvId = 2
              , peerHandshaked = True
              , peerPendingReply = False
              , peerLastRecv = now
              }
            mapM_ (learnRelay g senderPk) (hsRelay h)
            sendLossless g senderPk gpHsResponseAck BS.empty
            unless (isKicked gr senderPk) $ if hsRequestType h == requestPeerInfoExchange
              then exchangePeerInfo g senderPk
              else sendInviteRequest g senderPk
            return []
      _ -> return []
  | otherwise = return []

-- | Count the handshake of a new peer, unless there were too many in the last second.
countHandshake :: Timestamp -> Group -> Maybe Group
countHandshake now gr = case grHandshakes gr of
  Just (since, n) | not (Time.due now (Time.seconds 1) (Just since)) ->
    gr { grHandshakes = Just (since, n + 1) } <$ guard (n < maxNewHandshakes)
  _ -> Just gr { grHandshakes = Just (now, 1) }

-- | Check if we respond to the handshake of a new peer. In a private group, we ignore
-- peers that we don't know. If we kicked a member, it can have missed that. We tell it
-- at most once a minute.
admits :: Timestamp -> PublicKey -> Group -> Maybe Group
admits now pk gr
  | isKicked gr pk = recordKick now pk gr
      <$ guard (all (Time.due now confirmedTimeout) (lookup pk (grKicked gr)) && not (mayBeInvited now pk gr))
  | otherwise = gr <$ guard (not (isPrivate gr) || isKnownPrivate now gr pk)

-- | Handle a handshake request. We respond to it in 'doPeer'.
takeHandshake :: GroupMonad m => GroupNumber -> Maybe SocketAddress -> Peer -> Handshake -> m ()
takeHandshake g from p h = case sharedWith (peerSession p) (hsSessionPk h) of
  Nothing -> when (isNothing $ peerTheirSession p) . void $ deletePeer g pk ExitDisconnected ""
  Just shared -> do
    now <- askTime
    modifyPeer g pk $ \p' -> seenAt now from (startSession now (hsSessionPk h) shared p')
      { peerHandshaked = False
      , peerSigPk = Just (hsSigPk h)
      , peerRecvId = 1
      , peerPendingReply = True
      , peerPendingType = hsRequestType h
      , peerLastHandshake = Nothing
      -- Anyone can repeat a handshake.
      , peerLastRecv = if peerTheirSession p == Just (hsSessionPk h) then peerLastRecv p' else now
      }
    mapM_ (learnRelay g pk) (hsRelay h)
  where pk = peerEncPk p

-- | Respond to a new handshake while we have a session with the peer. We switch to
-- the new session when the peer acknowledges our response.
stageSession :: GroupMonad m => GroupNumber -> Group -> Maybe SocketAddress -> Peer -> Handshake -> m ()
stageSession g gr from p h = do
  now <- askTime
  let pk = peerEncPk p
      since = (\(_, _, _, t) -> t) <$> peerPendingSession p
  when (peerTheirSession p /= Just (hsSessionPk h) && Time.due now handshakeInterval since) $ do
    keys <- newKeyPair
    forM_ (sharedWith keys (hsSessionPk h)) $ \shared -> do
      nonce <- randomNonce
      let response = Handshake handshakeResponse (publicKey keys) (extSigPk $ grSelf gr)
            (hsRequestType h) joinPublic (listToMaybe $ peerRelays p)
      forM_ (wrapHandshake (selfEncPk gr) (extEncSk $ grSelf gr) pk nonce response) $ \packet -> do
        modifyPeer g pk $ \p' -> p' { peerPendingSession = Just (hsSessionPk h, keys, shared, now) }
        udp <- groupUdp
        case from of
          Just addr | udp -> sendRaw addr pk packet
          _               -> void $ viaRelay gr p packet

handleLossless :: GroupMonad m
               => GroupNumber -> PublicKey -> Word8 -> Word64 -> ByteString -> m [GroupEvent]
handleLossless g pk ty msgId body = (,) <$> getGroup g <*> getPeer g pk >>= \case
  (Just gr, Just p)
    -- Until the handshake is done, only its ack counts. An invite request that
    -- crosses our own still uses up its number.
    | not (peerHandshaked p) && ty /= gpHsResponseAck && ty /= gpInviteRequest -> return []
    -- Our requests crossed, and the peer's response to ours was lost. It has
    -- ours, which is what it acks here, and it won't send its own again. The
    -- response is message 2, and we have what it holds from the request.
    | not (peerHandshaked p) && ty == gpHsResponseAck && peerPendingReply p && peerRecvId p == 1 && msgId == 3 -> do
        modifyPeer g pk $ \p' -> p' { peerRecvId = 2 }
        handleLossless g pk ty msgId body
    | not (peerHandshaked p) && ty == gpInviteRequest ->
        if msgId /= peerRecvId p + 1 then return [] else modifyPeer g pk (received msgId) >> drainReceived g pk
    | msgId <= peerRecvId p -> [] <$ sendAck g pk ackRecv msgId
    | msgId == peerRecvId p + 1 -> do
        events <- takePacket g pk msgId ty body
        ackHandled g p msgId
        (events ++) <$> drainReceived g pk <* requestMissing g pk
    -- Acknowledge an early packet as well. Then the peer only sends the missing ones again.
    | msgId <= peerRecvId p + receiveWindow gr p -> do
        modifyPeer g pk $ \p' -> p' { peerRecvArray = Map.insert msgId (ty, BS.copy body) (peerRecvArray p') }
        sendAck g pk ackRecv msgId
        when (ty == gpKeyRotation) $ takeRotationAnswer g pk body
        [] <$ requestMissing g pk
  _ -> return []

-- | Ask for the packets that we miss if later ones are here. When one of them arrives,
-- we ask for the next. If they take too long, we ask for all of them again.
requestMissing :: GroupMonad m => GroupNumber -> PublicKey -> m ()
requestMissing g pk = getPeer g pk >>= mapM_ (\p -> forM_ (Map.lookupMax (peerRecvArray p)) $ \(newest, _) -> do
  now <- askTime
  let next = peerRecvId p + 1
      isDue = Time.due now (answerTime p) (peerLastAckReq p)
      from = if isDue then next else max next (peerAskedTo p)
      asked = fromIntegral (from - next) - Map.size (fst (Map.split from (peerRecvArray p)))
      missing = take (maxRequests - asked) $ filter (`Map.notMember` peerRecvArray p) [from .. newest]
  unless (null missing) $ do
    modifyPeer g pk $ \p' -> p' { peerAskedTo = last missing + 1, peerLastAckReq = if isDue then Just now else peerLastAckReq p' }
    mapM_ (sendAck g pk ackReq) missing)

drainReceived :: GroupMonad m => GroupNumber -> PublicKey -> m [GroupEvent]
drainReceived g pk = getPeer g pk >>= \case
  Just p | let msgId = peerRecvId p + 1, Just (ty, body) <- Map.lookup msgId (peerRecvArray p) ->
    (++) <$> takePacket g pk msgId ty body <*> drainReceived g pk
  _ -> return []

-- | Handle the next packet.
takePacket :: GroupMonad m => GroupNumber -> PublicKey -> Word64 -> Word8 -> ByteString -> m [GroupEvent]
takePacket g pk msgId ty body = do
  modifyPeer g pk $ received msgId
  if ty == gpFragment then handleFragment g pk body else dispatchLossless g pk ty body

-- | Use up the next number. Forget the copy of the packet that came too early.
received :: Word64 -> Peer -> Peer
received msgId p = p { peerRecvId = msgId, peerRecvArray = Map.delete msgId (peerRecvArray p) }

-- | Collect the parts of a long packet. An empty one ends it.
handleFragment :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handleFragment g pk body = getPeer g pk >>= maybe (return []) (chunk . fromMaybe (0, 0, []) . peerFragments)
  where
    keep fragments = [] <$ modifyPeer g pk (\p -> p { peerFragments = fragments })
    chunk (count, total, chunks)
      | total + BS.length body > maxReassembledSize || (not (BS.null body) && count >= maxFragments) = keep Nothing
      | not (BS.null body) = keep $ Just (count + 1, total + BS.length body, BS.copy body : chunks)
      | otherwise = do
          _ <- keep Nothing
          let whole = BS.concat (reverse chunks)
          case BS.uncons whole of
            Just (ty, rest) | BS.length whole <= maxReassembledSize -> dispatchLossless g pk ty rest
            _                                                       -> return []

handleLossy :: GroupMonad m => GroupNumber -> PublicKey -> Word8 -> ByteString -> m [GroupEvent]
handleLossy g pk ty body = (,) <$> getGroup g <*> getPeer g pk >>= \case
  (Just gr, Just p) | peerHandshaked p ->
    if | ty == gpMessageAck, Just ((ackType, msgId), rest) <- runGetRest ((,) <$> getWord8 <*> getWord64be) body
       , BS.null rest -> [] <$
           if | ackType == ackRecv -> do
                  now <- askTime
                  let waiting = Map.delete msgId (peerSendArray p)
                  forM_ (Map.lookup msgId (peerSendArray p)) $ \s -> modifyPeer g pk $ \p' -> p'
                    { peerSendArray = waiting
                    , peerLastAck = Just now
                    , peerAckedTo = max msgId (peerAckedTo p')
                    , peerTrip = if isRepeated s then peerTrip p' else
                        let trip = Time.diffTime now (sentAdded s) in Just $ maybe trip (min trip) (peerTrip p')
                    }
                  when (peerKicked p && Map.null waiting) . void $ deletePeer g pk ExitKicked ""
              | ackType == ackReq -> do
                  now <- askTime
                  forM_ (Map.lookup msgId (peerSendArray p)) $ \s ->
                    when (not (isRepeated s) || Time.due now answerDelay (Just (sentLastTry s))) $ do
                      -- A peer that acknowledged a later packet keeps early ones.
                      let wanted = (msgId, s) : if msgId < peerAckedTo p then [] else fragmentsAfter msgId p
                          from = max (peerRepeatedTo p) (Time.addTime now (negate repeatBurst))
                      forM_ (zip wanted . takeWhile (<= now) . drop 1 $ iterate (`Time.addTime` repeatCost) from) $ \((n, s'), until') -> do
                        modifyPeer g pk $ \p' -> p'
                          { peerSendArray = Map.adjust (\t -> t { sentLastTry = now }) n (peerSendArray p'), peerRepeatedTo = until' }
                        retransmit gr p n s'
              | otherwise -> return ()
       | peerKicked p || isKicked gr pk -> return []
       | ty == gpPing, Just (info, address) <- unpackPing body -> mapM_ (learnAddress g pk) address >> handlePing g p info
       | ty == gpSettingsProof, Just (version, hash) <- unpackProof body -> [] <$ handleProof g gr p version hash
       | ty == gpInviteResponseReject, Just reason <- fst <$> BS.uncons body ->
           handleReject g p (toEnum . min (fromEnum (maxBound :: JoinFail)) $ fromIntegral reason)
       | ty == gpCustomPacket || ty == gpCustomPrivatePacket -> return $ customPacket g p ty body
       | otherwise -> return []
  _ -> return []

-- | Handle the proof that a peer has some settings. It can have older ones with
-- the same password.
handleProof :: GroupMonad m => GroupNumber -> Group -> Peer -> Word32 -> ByteString -> m ()
handleProof g gr p version hash = do
  let pk = peerEncPk p
      signatures = [ signatureOf signed | Just (_, signed) <- [grSharedState gr] ] ++ grSignatures gr
      right = any (\signature -> settingsProof signature pk (selfEncPk gr) == hash) signatures
  modifyPeer g pk $ \p' -> p' { peerVersion = Just version }
  -- The password from our user isn't in the settings.
  when (right && isNothing (grPassword gr) && not (isInformed gr p)) $ do
    inform g pk
    -- It can still wait for our proof.
    when (peerConfirmed p) $ sendProof g pk

-- | Handle a rejection. If we were in the group before, that peer can have an old
-- password itself, so we ignore members without newer settings. We give up if the
-- founder has newer ones. toxcore doesn't tell us its version, so we wait for his
-- second rejection then. If nobody accepts us, we also believe two members, or the
-- only one that we know, but the founder has a minute to tell us the new password.
handleReject :: GroupMonad m => GroupNumber -> Peer -> JoinFail -> m [GroupEvent]
handleReject g p reason = (,) <$> askTime <*> getGroup g >>= \case
  (now, Just gr) | canSendPassword gr p, not (isSynced gr) || peerConfirmed p || isSaved gr pk || isFounder gr pk -> do
    let wrong = reason == JoinFailBadPassword
        byFounder = isFounder gr pk
        typed = isJust (grPassword gr)
        (first, since) = fromMaybe (pk, now) (grRejectedBy gr)
        after time = Time.due now time (Just since)
        accepted = grState gr == Connected && any ((/= pk) . peerEncPk) (confirmedPeers gr)
        outdated = wrong && byFounder && (isJust (peerVersion p) || after unconfirmedTimeout)
        -- Newcomers can't ask anybody else.
        isLast = not (isSynced gr) && (isJust (peerFriend p) || Map.size (grPeers gr) == 1)
        onlyOne = all ((== pk) . PG.savedPublicKey) (savedPeersOf gr)
        -- The founder can't tell us if we are new, or if our user knows better.
        patience = if isSynced gr && not typed then confirmedTimeout else unconfirmedTimeout
        sure = outdated || isLast
          || after patience && (byFounder || first /= pk || onlyOne || typed && isJust (peerVersion p))
    -- One of us missed a password change.
    when wrong $ sendSettings g pk
    if | selfRole gr == Founder -> return []
       | wrong && byFounder && typed && peerVersion p == Just (stateVersion gr) -> [] <$ forgetPassword g
       | wrong && isSynced gr && maybe False (<= stateVersion gr) (peerVersion p) -> return []
       | sure && (outdated || not accepted) -> (++ [GroupJoinFail g reason]) <$> disconnect g
       | otherwise -> do
           modifyGroup g $ \gr' -> gr' { grRejectedBy = Just (first, since) }
           -- The founder knows which password is right.
           [] <$ when (accepted && wrong) (contactSaved g $ filter (isFounder gr . PG.savedPublicKey) (missingPeers gr))
  _ -> return []
  where pk = peerEncPk p

-- | Our user entered a wrong password, but the one in our settings is right. Ask all
-- peers again with that one.
forgetPassword :: GroupMonad m => GroupNumber -> m ()
forgetPassword g = do
  now <- askTime
  modifyGroup g $ \gr -> gr { grPassword = Nothing }
  getGroup g >>= mapM_ (\gr -> forM_ (Map.elems $ grPeers gr) $ \p -> do
    modifyPeer g (peerEncPk p) $ \p' -> p' { peerInformed = False, peerGoFirst = goesFirst now gr (peerEncPk p) True }
    when (peerHandshaked p) $ sendInviteRequest g (peerEncPk p))

-- | Let go of a member with newer settings that doesn't answer us.
dropRejecting :: GroupMonad m => GroupNumber -> PublicKey -> m [GroupEvent]
dropRejecting g pk = do
  now <- askTime
  modifyGroup g $ \gr -> gr { grRejectedBy = grRejectedBy gr <|> Just (pk, now) }
  deletePeer g pk ExitDisconnected ""

-- | Learn the address of a peer from a ping. We don't need it if the direct address
-- works.
learnAddress :: GroupMonad m => GroupNumber -> PublicKey -> SocketAddress -> m ()
learnAddress g pk address = do
  now <- askTime
  allowLan <- maybe False SocketAddress.isLan <$> DHT.getsDht DhtState.dhtSelfAddress
  when (SocketAddress.isRoutable allowLan address) . modifyPeer g pk $ \p ->
    if Time.due now directTimeout (peerLastDirect p) then p { peerAddr = Just address } else p

-- | Handle a ping to find missing peer state.
handlePing :: GroupMonad m => GroupNumber -> Peer -> PingInfo -> m [GroupEvent]
handlePing g p info = getGroup g >>= \case
  Nothing -> return []
  Just gr -> do
    now <- askTime
    let pk = peerEncPk p
        ours = pingInfo gr
        newer = piStateVersion info > piStateVersion ours
        newerSince = if newer then peerNewerSince p <|> Just now else Nothing
        -- Members that this peer sees and that aren't here. We may know all of them, but
        -- couldn't reach them. Then we try again, because its list has nothing new.
        missing = piPeersChecksum info - piPeersChecksum ours
        unreached = take 6 (introducedPeers now gr)
        isUnreached = missing `elem` map (sum . map (peerChecksum . anPk)) (subsequences unreached)
        -- Only the answer to a peer list request makes us connected.
        wantPeers = grState gr == Connecting
          || missing /= 0 && piConfirmed info >= piConfirmed ours && not isUnreached
        -- Sync once per roles checksum. The checksum covers sender peers and
        -- syncing cannot change them.
        rolesDiffer = (piCredsVersion info == piCredsVersion ours || not (sanctionsCount gr))
          && piRolesChecksum info /= piRolesChecksum ours
          && peerRolesSynced p /= Just (piRolesChecksum info)
        wantState = piStateVersion info > 0
          && (newer || rolesDiffer || piCredsVersion info > piCredsVersion ours && peerRefusedCreds p /= Just (piCredsVersion info))
        topicOf i = (if topicLocked gr then piTopicVersion i else 0, piTopicChecksum i)
        wantTopic = topicOf info > topicOf ours
          || (piTopicVersion info, piTopicChecksum info) /= (piTopicVersion ours, piTopicChecksum ours) && not (topicAllowed gr)
        flags = sum [ flag | (True, flag) <- [(wantPeers, syncPeers), (wantState, syncState), (wantTopic, syncTopic)] ]
    modifyPeer g pk $ \p' -> p' { peerNewerSince = newerSince, peerVersion = Just (piStateVersion info) }
    if | not (peerConfirmed p) -> return []
       -- It ignores our sync requests. We must have an old password.
       | newer && Time.due now confirmedTimeout newerSince -> dropRejecting g pk
       | otherwise -> [] <$ do
           when (missing /= 0 && isUnreached) . forM_ unreached $ \a ->
             getPeer g (anPk a) >>= maybe (meetIntroduced g a False) (const $ return ())
           -- It can't ask for our settings with an old password.
           when (piStateVersion info < piStateVersion ours && not (BS.null $ settingsPassword gr)) $ sendSettings g pk
           when (flags /= 0) $ do
             sent <- sendSyncRequest g pk flags
             when (sent && wantState) $ modifyPeer g pk $ \p' -> p' { peerRolesAsked = Just (piRolesChecksum info) }

pingInfo :: Group -> PingInfo
pingInfo gr = PingInfo
  { piPeersChecksum = sum (map peerChecksum keys)
  , piConfirmed     = fromIntegral (length keys)
  , piStateVersion  = stateVersion gr
  , piCredsVersion  = maybe 0 crVersion (snd $ grSanctions gr)
  , piRolesChecksum = maybe 0 crChecksum (snd $ grSanctions gr)
      + sum (roleChecksum (fromIntegral . fromEnum $ selfRole gr) (selfEncPk gr)
             : [ roleChecksum (fromIntegral . fromEnum $ peerRole gr p) (peerEncPk p) | p <- confirmedPeers gr ])
  , piTopicVersion  = maybe 0 (tiVersion . fst) (grTopic gr)
  , piTopicChecksum = maybe 0 (dataChecksum . tiTopic . fst) (grTopic gr)
  }
  where
    keys = selfEncPk gr : map peerEncPk (confirmedPeers gr)

peerChecksum :: PublicKey -> Word16
peerChecksum = fromIntegral . jenkinsHash . keyBytes

passwordMatches :: ByteString -> Maybe ByteString -> Bool
passwordMatches expected got = BS.null expected || maybe False (Key.constantTimeEq expected) got

-- | Check the password at the start of an invite request or a peer info.
sentPassword :: Group -> ByteString -> Bool
sentPassword gr body = passwordMatches (passwordOf gr) (fst =<< takePassword True body)

-- | Let a peer in that sent the right password. We always let the founder in,
-- because he can have an old one after he restored a backup.
answerInviteRequest :: GroupMonad m => GroupNumber -> PublicKey -> Bool -> m [GroupEvent]
answerInviteRequest g pk matches = (,,) <$> askTime <*> getGroup g <*> getPeer g pk >>= \case
  (now, Just gr, Just p)
    | isFull gr p -> sendReject g pk JoinFailFull >> hangUp
    | matches || isFounder gr pk -> [] <$ sendLossless g pk gpInviteResponse BS.empty
    | canSendSettings now gr p -> [] <$ sendSettings g pk
    -- A member can still send us newer settings.
    | isKnownPrivate now gr pk || peerConfirmed p -> [] <$ rejectPassword g pk
    | otherwise -> rejectPassword g pk >> hangUp
  _ -> return []
  where hangUp = deletePeer g pk ExitDisconnected ""

dispatchLossless :: GroupMonad m
                 => GroupNumber -> PublicKey -> Word8 -> ByteString -> m [GroupEvent]
dispatchLossless g pk ty body = getGroup g >>= \case
  Nothing -> return []
  Just gr -> if
    | ty == gpHsResponseAck -> do
        modifyPeer g pk $ \p -> p { peerHandshaked = True, peerPendingReply = False, peerKicked = False }
        [] <$ unless (isKicked gr pk) (sendInviteRequest g pk)
    | maybe False peerKicked peer -> return []
    | Just p <- peer, isKicked gr pk -> refuseKicked g gr p ty body
    | ty == gpInviteRequest -> do
        let matches = sentPassword gr body
        when matches $ inform g pk
        if isSynced gr then answerInviteRequest g pk matches
          -- We answer once we are in the group.
          else [] <$ modifyPeer g pk (\p -> p { peerWantsIn = matches })
    | ty == gpInviteResponse -> [] <$ (do
        -- If we know each other already, we hear of its news in pings.
        let known = grState gr == Connected && maybe False (isNothing . peerAwaitedSince) peer
        sent <- if known then return False else sendSyncRequest g pk (syncPeers + syncTopic + syncState)
        -- We're already in the group.
        when (not sent && grState gr == Connected) $ exchangePeerInfo g pk)
    | ty == gpSyncRequest -> do
        now <- askTime
        let flags = fromMaybe 0 (runGetStrict getWord16be body)
        [] <$ when (isSynced gr) (forM_ peer $ \p -> if
          | syncedRecently now p -> return ()
          | sentPassword gr (BS.drop 2 body) -> inform g pk >> sendSync g pk flags
          -- The password has changed since we let the peer in.
          | canSendSettings now gr p -> sendSettings g pk
          | otherwise -> rejectPassword g pk)
    | ty == gpSyncResponse -> handleSyncResponse g pk body
    | ty == gpTcpRelays -> do
        when (isHere gr pk) $
          mapM_ (learnRelay g pk) (take maxSharedRelays . fromMaybe [] $ runGetStrict NodeInfo.getNodes body)
        return []
    | ty == gpPeerInfoRequest -> [] <$ sendPeerInfo g pk
    | ty == gpPeerInfoResponse -> handlePeerInfo g pk body
    | ty == gpSharedState -> do
        -- This also counts as an answer if we can't use the settings.
        modifyPeer g pk $ \p -> p { peerNewerSince = Nothing }
        handleSharedState g pk body
    | ty == gpModList -> do
        when (isSynced gr && selfRole gr /= Founder) $ forM_ (unpackModList body) $ \mods ->
          when (maybe False ((== modListHash mods) . ssModListHash . fst) (grSharedState gr)) $
            modifyGroup g $ \gr' -> gr' { grModList = mods }
        return []
    | ty == gpSanctionsList -> do
        let allowed = sanctionSetters gr
            moderator = maybe False ((<= Moderator) . peerRole gr) peer
        forM_ (openSanctionsList allowed body) $ \(sanctions, creds) -> do
          -- The signature of an empty list doesn't include the version. Any member could
          -- send us an old one, or one with a version so high that we ignore all others.
          let trusted = moderator || not (null sanctions)
          when (trusted && replacesCreds gr creds) $
            modifyGroup g $ \gr' -> gr' { grSanctions = (sanctions, Just creds) }
          -- This is the final state sync packet.
          modifyPeer g pk $ \p ->
            p { peerRolesSynced = peerRolesAsked p <|> peerRolesSynced p, peerRolesAsked = Nothing
              , peerRefusedCreds = crVersion creds <$ guard (not trusted) }
        return []
    | ty == gpTopic -> handleTopic g pk body
    | ty == gpBroadcast -> handleBroadcast g pk body
    | ty == gpKeyRotation -> [] <$ handleKeyRotation g pk body
    | ty == gpCustomPacket || ty == gpCustomPrivatePacket -> return $ maybe [] (\p -> customPacket g p ty body) peer
    | otherwise -> return []
    where peer = Map.lookup pk (grPeers gr)

customPacket :: GroupNumber -> Peer -> Word8 -> ByteString -> [GroupEvent]
customPacket g p ty body =
  [ (if ty == gpCustomPacket then GroupCustomPacket else GroupCustomPrivatePacket) g (peerId p) body
  | peerConfirmed p, not (BS.null body), BS.length body <= maxCustomPacketSize ]

handleSyncResponse :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handleSyncResponse g pk body = (,) <$> getGroup g <*> getPeer g pk >>= \case
  -- One for each of its peers, so a peer can't send more than the limit for
  -- one request. Otherwise it could make us add any number of peers. Members
  -- also tell us about new peers without a request.
  (Just gr, Just p) | Just n <- peerSyncResponses p <|> (0 <$ guard (peerConfirmed p)), n < peerLimit gr -> do
    now <- askTime
    modifyPeer g pk $ \p' -> p' { peerSyncResponses = Just (n + 1) }
    when (grState gr == Connected || isSynced gr) $ modifyGroup g $ \gr' -> case grSyncRetry gr' of
      Just (rk, _, _) | rk == pk -> gr' { grSyncRetry = Nothing }
      _                          -> gr'
    forM_ (if BS.null body then Nothing else unpackAnnounce body) $ \a -> do
      -- The founder knows of the kick, so this member has a new invite.
      let invited = mayInvite now (anPk a) gr p
      when (invited && isKicked gr (anPk a)) $ modifyGroup g (forgetIntroduced (anPk a))
      if
        | anPk a == selfEncPk gr -> return ()
        -- Not everybody heard of the kick.
        | not invited && isKicked gr (anPk a) -> do
            modifyGroup g $ \gr' -> gr' { grKickMissed = Just now }
            _ <- broadcast g bcKickPeer (keyBytes $ anPk a)
            unless (peerConfirmed p) $ sendKick g pk (anPk a)
        | otherwise -> do
            when (isPrivate gr) $ modifyGroup g (recordIntroduced now a)
            getPeer g (anPk a) >>= \case
              -- The introduction can be older than the password. We know better which of our
              -- members missed the change.
              Nothing -> meetIntroduced g a $
                isInformed gr p && (peerConfirmed p || isPrivate gr) && selfRole gr /= Founder && not (isSaved gr (anPk a))
              -- We found each other before one of us was in the group.
              Just _ -> when (isSynced gr) $ exchangePeerInfo g (anPk a)
    if not (isSynced gr) then return [] else do
      modifyGroup g $ \gr' -> gr' { grState = Connected }
      -- In a full group, sync with existing members.
      full <- maybe True (isFull gr) <$> getPeer g pk
      if full then return [] else do
        modifyGroup g $ \gr' -> gr' { grConnectedAt = Just (fromMaybe now $ grConnectedAt gr'), grInvitedBy = Nothing }
        let joining = isNothing (grConnectedAt gr)
            firstAnswer = n == 0 && isJust (peerSyncResponses p)
            waiting = Map.keys . Map.filter peerWantsIn $ grPeers gr
        when (joining || firstAnswer) $ exchangePeerInfo g pk
        -- A founder on toxcore needs an answer after a restart. It doesn't send
        -- pings before that.
        refused <- forM waiting $ \q -> do
          modifyPeer g q $ \p' -> p' { peerWantsIn = False }
          answerInviteRequest g q True
        return $ [ GroupSelfJoin g | joining ] ++ concat refused
  _ -> return []

handlePeerInfo :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handlePeerInfo g pk body = (,,) <$> askTime <*> getGroup g <*> getPeer g pk >>= \case
  (now, Just gr, Just p)
    | isFull gr p -> return []
    -- We also take a new nick from a member with an old password.
    | not matches && not (peerConfirmed p) -> [] <$ if canSendSettings now gr p then sendSettings g pk else rejectPassword g pk
    -- The group had a password before.
    | withPassword && not expected && not (peerConfirmed p) -> [] <$ sendSettings g pk
    | Just (nick, status) <- unpackPeerInfo (if withPassword then BS.drop passwordFieldLength body else body) -> do
        when matches $ inform g pk
        let met = null (confirmedPeers gr)
        modifyGroup g $ \gr' -> (forgetIntroduced pk gr')
          { grLastProbe = Nothing, grProbeBackoff = loadPeersInterval, grAloneUntil = if met then Just now else grAloneUntil gr'
          , grLost = filter ((/= pk) . fst) (grLost gr'), grRejectedBy = if matches then Nothing else grRejectedBy gr' }
        modifyGroup g $ rememberMember pk
        modifyPeer g pk $ \p' ->
          p' { peerConfirmed = True, peerAwaitedSince = if matches then Nothing else peerAwaitedSince p', peerJoinReported = True
             , peerNick = nick, peerStatus = status, peerLastRecv = now }
        -- Our client can send a message as soon as it hears of the new member. That
        -- one ignores us until we introduce ourselves.
        unless (peerIntroduced p) $ sendPeerInfo g pk
        unless (peerConfirmed p) $ do
          -- It can have missed our kicks.
          modifyGroup g $ \gr' -> gr'
            { grKickMissed = if null (grKicked gr') then grKickMissed gr' else Just now
            , grMissedKicks = Set.delete pk (grMissedKicks gr')
            }
          getGroup g >>= mapM_ (\gr' -> forM_ (reverse $ grKicked gr') $ \(k, _) -> when (isKicked gr' k) $ sendKick g pk k)
          announceNewPeer g pk
        -- A returning member resends this packet with any offline changes.
        let known = peerJoinReported p
        return $ [ GroupPeerJoin g (peerId p) pk | not known ]
          <> [ GroupPeerName g (peerId p) nick | known, nick /= peerNick p ]
          <> [ GroupPeerStatus g (peerId p) status | known, status /= peerStatus p ]
    where
      matches = sentPassword gr body
      expected = not . BS.null $ passwordOf gr
      withPassword = BS.length body >= passwordFieldLength + peerInfoLength
  _ -> return []

-- | Take the settings from a peer. It is informed, because it knows the password in
-- there.
handleSharedState :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handleSharedState g pk body = (,) <$> askTime <*> getGroup g >>= \case
  (now, Just gr) | Just (s, signed) <- openSharedState (grChatId gr) body -> do
    let unverified = maybe True (isNothing . openSharedState (grChatId gr) . snd) (grSharedState gr)
        same = ssVersion s == stateVersion gr
    if | ssVersion s < stateVersion gr -> [] <$ sendSettings g pk
       -- The founder didn't set the password that our user entered.
       | ssVersion s == 0 || same && not unverified -> [] <$ when (same && isFounder gr pk && isJust (grPassword gr)) (forgetPassword g)
       | otherwise -> do
           modifyGroup g $ \gr' -> (withSharedState now (Just pk) s signed gr')
             { grPassword = Nothing
             , grRestored = grRestored gr' || selfRole gr == Founder && ssPassword s /= settingsPassword gr
             -- While the group was public, everybody could come back after a kick. If we
             -- missed when it was closed, we don't know who did.
             , grKicked = if closed s gr && wasAlone now gr then [] else grKicked gr' }
           changed <- maybe False ((/= passwordOf gr) . passwordOf) <$> getGroup g
           when (isSynced gr && changed) $ startOver g
           when (ssPrivacy s == 1) $ stopSearch g
           when (ssPrivacy s == 0 && grState gr /= Disconnected && isNothing (grSearchKey gr)) $
             startSearch g (grChatId gr)
           logDebug $ "Group shared state version " <> pack (show $ ssVersion s)
           case fst <$> grSharedState gr of
             Just old | grState gr == Connected -> stateChanged g old s
             _                                  -> return []
  _ -> return []
  where
    closed s gr = ssPrivacy s == 1 && isSynced gr && not (isPrivate gr)
    wasAlone now gr = null (confirmedPeers gr) || not (Time.due now confirmedTimeout (grAloneUntil gr))

-- | We got a new password. Show all members that we know it. Ask the peers again
-- that didn't let us in with the old one.
startOver :: GroupMonad m => GroupNumber -> m ()
startOver g = getGroup g >>= mapM_ (\gr -> do
  modifyGroup g $ \gr' -> gr' { grLastSync = Nothing, grRejectedBy = Nothing }
  forM_ (Map.elems $ grPeers gr) $ \p -> when (peerHandshaked p && not (peerKicked p || isKicked gr (peerEncPk p))) $ if peerConfirmed p
    then sendProof g (peerEncPk p)
    else do
      modifyPeer g (peerEncPk p) $ \p' -> p' { peerIntroduced = False, peerInfoRequested = False }
      sendInviteRequest g (peerEncPk p))

stateChanged :: GroupMonad m => GroupNumber -> SharedState -> SharedState -> m [GroupEvent]
stateChanged g old new = do
  now <- askTime
  when (ssPrivacy old /= ssPrivacy new) $ getGroup g >>= mapM_ (\gr -> if ssPrivacy new == 1
    then do
      stopSearch g
      -- Strangers can't stay.
      forM_ (Map.elems $ grPeers gr) $ \p -> unless (peerConfirmed p || peerKicked p || isKnownPrivate now gr (peerEncPk p)) $
        void $ deletePeer g (peerEncPk p) ExitDisconnected ""
    else when (isNothing $ grSearchKey gr) $ startSearch g (grChatId gr))
  return $ concat
    [ [ GroupPrivacy g (ssPrivacy new == 1) | ssPrivacy old /= ssPrivacy new ]
    , [ GroupPeerLimit g (ssMaxPeers new) | ssMaxPeers old /= ssMaxPeers new ]
    , [ GroupPassword g (ssPassword new) | ssPassword old /= ssPassword new ]
    , [ GroupTopicLock g (ssTopicLock new == 0) | (ssTopicLock old == 0) /= (ssTopicLock new == 0) ]
    , [ GroupVoiceState g v | ssVoice old /= ssVoice new, Just v <- [voiceOf (ssVoice new)] ]
    ]

voiceOf :: Word8 -> Maybe Voice
voiceOf v = if v <= fromIntegral (fromEnum (maxBound :: Voice)) then Just (toEnum $ fromIntegral v) else Nothing

handleTopic :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handleTopic g pk body = getGroup g >>= \case
  Just gr | Just (info, _, signed) <- openTopic body, Just (s, _) <- grSharedState gr -> do
    now <- askTime
    let order t = (tiVersion t, dataChecksum (tiTopic t))
        bySig = find ((== Just (tiSetter info)) . peerSigPk) (Map.elems $ grPeers gr)
        mSender = Map.lookup pk (grPeers gr)
        senderFounder = maybe False ((== Founder) . peerRole gr) mSender
        senderAllowed = maybe False
          (\p -> (peerConfirmed p || isJust (peerSyncResponses p)) && peerRole gr p /= Observer) mSender
        -- Detect a failed sync if the previous topic reappears.
        reverted = maybe False (\(prev, t) -> prev == dataChecksum (tiTopic info) && now < Time.addTime t confirmedTimeout) (grTopicSet gr)
        -- If we took it again, we would refuse it once somebody signs it anew.
        known = (snd <$> grTopic gr) == Just signed
        ok = not known && maySetTopic gr (tiSetter info) && if ssTopicLock s == 0
          then maybe True ((< order info) . order . fst) (grTopic gr) || not (topicAllowed gr)
          else senderAllowed && if tiVersion info == ssTopicLock s
            -- If several members change the topic at once, the founder decides.
            then senderFounder || not (reverted && topicAllowed gr)
            else senderFounder && tiSetter info == ssFounderSig s
              && ssTopicLock s < maxBound && tiVersion info == ssTopicLock s + 1
        changed = maybe True ((/= tiTopic info) . tiTopic . fst) (grTopic gr)
    if not ok then return [] else do
      modifyGroup g $ takeTopic now info signed
      when (changed && grState gr == Connected && selfRole gr == Founder) . void $ sendToConfirmed g gpTopic signed
      return [ GroupTopic g (peerId <$> bySig) (tiTopic info) | changed, grState gr == Connected ]
  _ -> return []

handleBroadcast :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m [GroupEvent]
handleBroadcast g pk body = getGroup g >>= \case
  Just gr | Just p <- Map.lookup pk (grPeers gr), Just (bc, rest) <- BS.uncons body -> if
    -- We can get this before the sender is confirmed, e.g. after a restart.
    | bc == bcKickPeer, Just target <- keyAt 0 rest -> handleKick g gr p target
    | not (peerConfirmed p) -> return []
    | bc == bcStatus, [status] <- BS.unpack rest, status <= maxPeerStatus -> do
        modifyPeer g pk $ \p' -> p' { peerStatus = status }
        return [GroupPeerStatus g (peerId p) status]
    | bc == bcNick, not (BS.null rest), BS.length rest <= maxNickSize -> do
        modifyPeer g pk $ \p' -> p' { peerNick = rest }
        return [GroupPeerName g (peerId p) rest]
    | bc == bcPlainMessage || bc == bcActionMessage, Just (msgId, msg) <- runGetRest getWord32be rest
    , not (BS.null msg), BS.length msg <= maxMessageSize ->
        let ty = if bc == bcPlainMessage then MessageNormal else MessageAction
        in return [GroupMessage g (peerId p) ty msg msgId | canSpeak gr p]
    | bc == bcPrivateMessage, Just ((kind, msgId), msg) <- runGetRest ((,) <$> getWord8 <*> getWord32be) rest
    , kind <= 1, not (BS.null msg), BS.length msg <= maxMessageSize, peerRole gr p /= Observer ->
        let ty = if kind == 0 then MessageNormal else MessageAction
        in return [ GroupPrivateMessage g (peerId p) ty msg msgId ]
    | bc == bcPeerExit -> deletePeer g pk ExitQuit (BS.take maxPartSize rest)
    | bc == bcSetMod, Just (add, sigPk) <- BS.uncons rest, BS.length sigPk >= Sign.signPublicKeyLength ->
        handleSetMod g gr p (add /= 0) (BS.take Sign.signPublicKeyLength sigPk)
    | bc == bcSetObserver, Just (add, change) <- BS.uncons rest
    , BS.length change >= keyLength + Sign.signPublicKeyLength ->
        handleSetObserver g gr p (add /= 0) change
    | otherwise -> return []
  _ -> return []

handleKick :: GroupMonad m => GroupNumber -> Group -> Peer -> PublicKey -> m [GroupEvent]
handleKick g gr setter target
  | peerRole gr setter > Moderator = return []
  -- We can have missed that we lost our role before the kick.
  | target == selfEncPk gr = if selfRole gr > peerRole gr setter then kickedBySetter Nothing (disconnect g) else return []
  | memberRole gr target /= User = return []
  | otherwise = do
      modifyGroup g $ forgetMember target
      case Map.lookup target (grPeers gr) of
        Just t | peerJoinReported t -> kickedBySetter (Just $ peerId t) (deletePeer g target ExitKicked "")
        _                           -> deletePeer g target ExitKicked ""
  where
    -- Report the setter first, because clients only know members that joined.
    kickedBySetter who leaving = do
      modifyPeer g (peerEncPk setter) $ \p -> p { peerJoinReported = True }
      exits <- leaving
      return $ [ GroupPeerJoin g (peerId setter) (peerEncPk setter) | not (peerJoinReported setter) ]
        ++ GroupModeration g (Just $ peerId setter) who ModKick : exits

-- | The shared state with the new mod list hash comes first.
handleSetMod :: GroupMonad m => GroupNumber -> Group -> Peer -> Bool -> ByteString -> m [GroupEvent]
handleSetMod g gr setter add sigPk
  | peerRole gr setter /= Founder = return []
  | add && length (grModList gr) >= fromIntegral maxModerators = return []
  | otherwise = case targetBySigPk gr sigPk of
      Just (target, role) | role == (if add then User else Moderator) -> do
        modifyGroup g $ \gr' -> gr' { grModList = (if add then (sigPk :) else id) (filter (/= sigPk) (grModList gr')) }
        return [GroupModeration g (Just $ peerId setter) target (if add then ModModerator else ModUser)]
      _ -> return []

-- | 'Nothing' for us.
targetBySigPk :: Group -> ByteString -> Maybe (Maybe PeerId, Role)
targetBySigPk gr sigPk
  | sigPk == extSigPk (grSelf gr) = Just (Nothing, selfRole gr)
  | otherwise = (\p -> (Just $ peerId p, peerRole gr p)) <$> find ((== Just sigPk) . peerSigPk) (Map.elems $ grPeers gr)

handleSetObserver :: GroupMonad m
                  => GroupNumber -> Group -> Peer -> Bool -> ByteString -> m [GroupEvent]
handleSetObserver g gr setter add change = case keyAt 0 change of
  Just target | peerRole gr setter <= Moderator, target /= peerEncPk setter -> do
    let known
          | target == selfEncPk gr = Just (Nothing, selfRole gr)
          | otherwise = (\p -> (Just $ peerId p, peerRole gr p)) <$> Map.lookup target (grPeers gr)
        sanctions = fst (grSanctions gr)
        allowed = sanctionSetters gr
        observed = any ((== target) . snTarget) sanctions
        rest = BS.drop (keyLength + Sign.signPublicKeyLength) change
        updated
          | add = do
              (sn, creds) <- runGetStrict ((,) <$> getSanction <*> getCreds) rest
              guard $ snTarget sn == target && not observed && length sanctions < fromIntegral maxSanctions
              return (sanctions ++ [sn], creds)
          | otherwise = do
              creds <- runGetStrict getCreds rest
              guard observed
              return (filter ((/= target) . snTarget) sanctions, creds)
    case updated of
      Just (sanctions', creds)
        | maybe True ((== (if add then User else Observer)) . snd) known
        , replacesCreds gr creds, validCreds allowed sanctions' creds -> do
            modifyGroup g $ \gr' -> gr' { grSanctions = (sanctions', Just creds) }
            return [ GroupModeration g (Just $ peerId setter) t (if add then ModObserver else ModUser)
                   | Just (t, _) <- [known] ]
      _ -> return []
  _ -> return []

handleKeyRotation :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m ()
handleKeyRotation g pk body = getPeer g pk >>= mapM_ (\p -> case (BS.unpack (BS.take 1 body), keyAt 1 body) of
  ([0], Just theirs) -> do
    now <- askTime
    when (now >= Time.addTime (peerLastRotation p) keyRotationMinGap
          && Time.due now keyRotationFailGap (peerLastRotationFail p)) $ do
      keys <- newKeyPair
      case sharedWith keys theirs of
        Nothing -> modifyPeer g pk $ \p' -> p' { peerLastRotationFail = Just now }
        Just shared -> do
          modifyPeer g pk $ \p' -> p'
            { peerSession = keys
            , peerOtherShared = Just (NewShared shared)
            , peerTheirSession = Just theirs
            , peerLastRotation = now
            }
          sendLossless g pk gpKeyRotation (BS.singleton 1 <> keyBytes (publicKey keys))
  _ -> takeRotationAnswer g pk body)

-- | Take the answer to our key rotation. We do this as soon as it arrives, even if
-- we miss a packet before it. Older versions of toxcore resend that packet with the
-- new key.
takeRotationAnswer :: GroupMonad m => GroupNumber -> PublicKey -> ByteString -> m ()
takeRotationAnswer g pk body = getPeer g pk >>= mapM_ (\p -> case (BS.unpack (BS.take 1 body), keyAt 1 body, peerRotating p) of
  ([1], Just theirs, Just keys) -> do
    now <- askTime
    modifyPeer g pk $ \p' -> case sharedWith keys theirs of
      Nothing     -> p' { peerRotating = Nothing }
      Just shared -> p'
        { peerSession = keys
        , peerShared = Just shared
        , peerOtherShared = OldShared <$> peerShared p'
        , peerTheirSession = Just theirs
        , peerRotating = Nothing
        , peerLastRotation = now
        }
  _ -> return ())


{-------------------------------------------------------------------------------
 -
 - :: Periodic work.
 -
 ------------------------------------------------------------------------------}

nextDue :: Groups -> Maybe Timestamp
nextDue = Schedule.next . groupJobs

sizes :: Groups -> [Size]
sizes gs = concat
  -- Count confirmed peers, synced peers and pending handshakes.
  [ [ Size (name "peers") (length peers) (Just $ maxTrackedPeers g)
    , Size (name "saved peers") (length $ grSavedPeers g) (Just maxSavedPeers)
    , Size (name "members") (length $ grMembers g) (Just maxMembers)
    , Size (name "introduced peers") (length $ grIntroduced g) (Just maxSavedPeers)
    , Size (name "invited friends") (length $ grInvites g) (Just maxSavedInvites)
    , Size (name "kicked peers") (length $ grKicked g) (Just maxSavedPeers)
    , Size (name "kicked peers that contacted us") (length $ grReturning g) (Just maxStrangers)
    , Size (name "packets held for the busiest peer") (maximum (0 : map held peers)) (Just $ 2 * bufferSize)
    ]
  | (n, g) <- Map.toList (groups gs)
  , let name what = "Group " <> pack (show n) <> " " <> what
        peers = Map.elems (grPeers g) ]
  where held p = Map.size (peerSendArray p) + Map.size (peerRecvArray p)

-- | Process due groups and peers. Announce address or relay changes and notify
-- the onion of empty groups.
runDue :: GroupMonad m => m [GroupEvent]
runDue = do
  now <- askTime
  Groups gs left jobs <- getGroups
  let (due, waiting) = Schedule.takeDue now jobs
  putGroups (Groups gs left waiting)
  events <- concat <$> forM due (\case
    GroupWork g -> [] <$ (groupWork g now >> getGroup g >>= mapM_ (setGroup g . Just))
    PeerWork g pk -> peerWork g pk now <* reschedulePeer g pk
    LeftWork g -> [] <$ leftWork g now)
  forM_ (Map.keys gs) $ \g -> announceSelf g now >> searchForPeers g
  return events

groupDue :: Timestamp -> Group -> Timestamp
groupDue now gr = minimum $ maybe now (`Time.addTime` relayCheckInterval) (grRelaysChecked gr) : catMaybes
  [ guard (searchable gr) >> (`Time.addTime` announceInterval) . snd <$> grAnnounced gr
  , guard (seeking gr && not (null (grSavedPeers gr)))
      >> Just (maybe now (`Time.addTime` loadPeersInterval) (grPeersLoaded gr))
  , guard (asksFriends gr)
      >> Just (maybe now (`Time.addTime` grProbeBackoff gr) (grLastProbe gr))
  , guard (grState gr /= Disconnected) >> (\(_, t, _) -> t) <$> grSyncRetry gr
  , lostDue now gr
  ]

groupWork :: GroupMonad m => GroupNumber -> Timestamp -> m ()
groupWork g now = do
  announceSelf g now
  loadSavedPeers g now
  retryLost g now
  reprobeFriends g now
  retrySync g now
  checkRelays g now

-- | Retry an unanswered syncPeers request. While 'Connecting', retry on the
-- exact 'syncRequestLimit' cadence so fast rejoins recover once
-- 'peerSyncLimit' passes. While 'Connected', add random jitter so peers do
-- not stay in lockstep against 'peerListLimit'.
retrySync :: GroupMonad m => GroupNumber -> Timestamp -> m ()
retrySync g now = getGroup g >>= mapM_ (\gr -> forM_ (grSyncRetry gr) $ \(pk, dueAt, retries) ->
  when (dueAt <= now) $ case Map.lookup pk (grPeers gr) of
    Just p | grState gr /= Disconnected, peerHandshaked p, not (peerKicked p) ->
      let connecting = grState gr == Connecting
          flags = if connecting then syncPeers + syncTopic + syncState else syncPeers
          nextRetries = if connecting then 0 else retries + 1
      in if not connecting && retries >= maxSyncRetries
        then modifyGroup g $ \gr' -> gr' { grSyncRetry = Nothing }
        else do
          sent <- sendSyncRequestWith g pk flags nextRetries
          unless sent $ case grLastSync gr of
            Just lastSync | not (Time.due now syncRequestLimit (Just lastSync)) -> do
              jitter <- if connecting then return 0 else randomInt syncRetryJitterMs
              let nextDueAt = Time.addTime lastSync (syncRequestLimit + Time.milliseconds (fromIntegral jitter))
              modifyGroup g $ \gr' -> gr' { grSyncRetry = Just (pk, nextDueAt, retries) }
            _ -> modifyGroup g $ \gr' -> gr' { grSyncRetry = Nothing }
    _ -> modifyGroup g $ \gr' -> gr' { grSyncRetry = Nothing })

-- | When the peer next needs us, and how much earlier that may be. Pings may be
-- sent up to one ping check early, so that they share wake-ups.
peerDue :: Timestamp -> Group -> Peer -> (Timestamp, Timestamp)
peerDue now gr p = (minimum (map (`Time.addTime` negate pingCheckInterval) pings ++ deadlines), minimum (pings ++ deadlines))
  where
    deadlines = peerGone p
      : [ maybe now (`Time.addTime` handshakeInterval) (peerLastHandshake p) | not (peerHandshaked p) || waitsForProof p ]
      ++ if peerHandshaked p then resends ++ shares ++ rotation ++ maybeToList (missedPing p) else []
    pings = [ pingDue p | grState gr == Connected, peerConfirmed p ]
    resends = maybeToList (nextResend p) ++ [ Time.addTime t (answerTime p) | not (Map.null (peerRecvArray p)), Just t <- [peerLastAckReq p] ]
    shares = [ maybe now (`Time.addTime` relayShareInterval) (peerRelaysShared p) | peerConfirmed p ]
    rotation = [ Time.addTime (peerLastRotation p) keyRotationInterval | peerSelfIsCloser p ]

-- | When we give up on a peer that is silent, doesn't introduce itself, or doesn't
-- confirm our messages.
peerGone :: Peer -> Timestamp
peerGone p = minimum $ Time.addTime (peerLastRecv p) (if peerConfirmed p || peerKicked p then confirmedTimeout else unconfirmedTimeout)
  : [ Time.addTime t confirmedTimeout | Just t <- [peerAwaitedSince p, sentAdded . snd <$> Map.lookupMin (peerSendArray p)] ]

-- | When a peer must have missed a ping. Nothing if we already checked its relays
-- since it was silent.
missedPing :: Peer -> Maybe Timestamp
missedPing p = Time.addTime (peerLastRecv p) (pingInterval + pingCheckInterval)
  <$ guard (peerConfirmed p && maybe True (< peerLastRecv p) (peerRelaysChecked p))

-- | Whether we missed two pings of a peer.
silentAt :: Timestamp -> Peer -> Bool
silentAt now = Time.due now (pingInterval + pingInterval) . Just . peerLastRecv

-- | Note that a peer is still here. After an outage, a member hasn't heard from us
-- either, so we ping it at once. Our last packets can have got lost, so we also send
-- everything again that it didn't acknowledge.
heardFrom :: Timestamp -> Peer -> Peer
heardFrom now p = p
  { peerLastRecv  = now
  , peerLastPing  = if peerConfirmed p && silentAt now p then Time.addTime now (negate pingInterval) else peerLastPing p
  , peerSendArray = if wasSilent then Map.map retry (peerSendArray p) else peerSendArray p
  , peerResendAt  = if wasSilent then now else peerResendAt p
  }
  where
    wasSilent = Time.due now directSilence (Just $ peerLastRecv p)
    retry s = s { sentLastTry = sentAdded s }

-- | We ping a silent peer more often. After an outage, the next regular ping can
-- be too late.
pingDue :: Peer -> Timestamp
pingDue p = Time.addTime (peerLastPing p) (if silentAt (peerLastPing p) p then handshakeInterval else pingInterval)

peerWork :: GroupMonad m => GroupNumber -> PublicKey -> Timestamp -> m [GroupEvent]
peerWork g pk now = getGroup g >>= \case
  Just gr | Just p <- Map.lookup pk (grPeers gr) -> if peerGone p <= now
    then deletePeer g pk ExitTimeout ""
    else doPeer g p now >> ping g gr p now
  _ -> return []

-- | Whether we still hold back our password. We repeat our proof then, because it can
-- get lost.
waitsForProof :: Peer -> Bool
waitsForProof p = peerHandshaked p && peerInviteWithheld p && not (peerConfirmed p)

checkRelays :: GroupMonad m => GroupNumber -> Timestamp -> m ()
checkRelays g now = getGroup g >>= mapM_ (\gr ->
  when (Time.due now relayCheckInterval (grRelaysChecked gr)) $ do
    when (grState gr /= Disconnected) $ do
      ours <- take maxSharedRelays <$> Tcp.connectedRelays
      groupTcp gr $ mapM_ Tcp.addRelay ours
    modifyGroup g $ \gr' -> gr' { grRelaysChecked = Just now })

-- | Tell a member our relays, even if we don't know any relay of that member.
-- toxcore waits until it knows one. Somebody has to start.
shareRelays :: GroupMonad m => GroupNumber -> Peer -> Timestamp -> m ()
shareRelays g p now = getGroup g >>= mapM_ (\gr ->
  when (peerConfirmed p && Time.due now relayShareInterval (peerRelaysShared p)) $ do
    ours <- take maxSharedRelays <$> groupTcp gr Tcp.connectedRelays
    mapM_ (learnRelay g (peerEncPk p)) ours
    unless (null ours) $ sendLossless g (peerEncPk p) gpTcpRelays (packRelays ours)
    -- If we have no relay yet, try again soon.
    let shared = if null ours then Time.addTime now (relayCheckInterval - relayShareInterval) else now
    modifyPeer g (peerEncPk p) $ \p' -> p' { peerRelaysShared = Just shared })

doPeer :: GroupMonad m => GroupNumber -> Peer -> Timestamp -> m ()
doPeer g p now
  | not (peerHandshaked p) = do
      addr <- case (peerAddr p, peerFriend p) of
        (Nothing, Just friend) -> friendAddress friend
        (a, _)                 -> return a
      modifyPeer g (peerEncPk p) $ \p' -> p' { peerAddr = addr }
      when (Time.due now handshakeInterval (peerLastHandshake p)) $
        let ty = if peerPendingReply p then handshakeResponse else handshakeRequest
        in sendHandshake g (peerEncPk p) ty (peerPendingType p)
  | otherwise = do
      resend g p now
      requestMissing g (peerEncPk p)
      -- We also have to notice that our network changed if we only read.
      when (maybe False (<= now) (missedPing p)) $ do
        getGroup g >>= mapM_ (\gr -> groupTcp gr (Tcp.verifyRelays (peerEncPk p) (Time.seconds 3)))
        modifyPeer g (peerEncPk p) $ \p' -> p' { peerRelaysChecked = Just now }
      shareRelays g p now
      when (waitsForProof p && Time.due now handshakeInterval (peerLastHandshake p)) $ do
        modifyPeer g (peerEncPk p) $ \p' -> p' { peerLastHandshake = Just now }
        sendProof g (peerEncPk p)
      -- Overwrite any unanswered request.
      when (peerSelfIsCloser p && Time.addTime (peerLastRotation p) keyRotationInterval <= now) $ do
        keys <- newKeyPair
        modifyPeer g (peerEncPk p) $ \p' -> p' { peerRotating = Just keys, peerLastRotation = now }
        sendLossless g (peerEncPk p) gpKeyRotation (BS.singleton 0 <> keyBytes (publicKey keys))

-- | Resend unacknowledged packets with exponential backoff starting at 3
-- seconds. Send them directly and through a relay, and check our relays. If our
-- network changed, the direct way and the relay connections are dead without an
-- error. We don't trust the direct way any more if the peer still doesn't
-- acknowledge a packet that we sent twice.
resend :: GroupMonad m => GroupNumber -> Peer -> Timestamp -> m ()
resend g p now = when (maybe False (<= now) (nextResend p)) $ getGroup g >>= mapM_ (\gr -> do
  let due = [ packet | (time, packet) <- unacknowledged p, time <= now ]
      isLate = any (Time.due now directSilence . Just . sentAdded . snd) due
      isDead = Time.due now (if isLate then directSilence else directTimeout) (peerLastDirect p)
      ways = if isDead then [p { peerLastDirect = Nothing }] else [p, p { peerAddr = Nothing }]
  unless (null due) $ groupTcp gr (Tcp.verifyRelays (peerEncPk p) (Time.seconds 3))
  when (isLate && isDead) . modifyPeer g (peerEncPk p) $ \p' -> p' { peerLastDirect = Nothing }
  forM_ due $ \(msgId, s) -> do
    mapM_ (\way -> retransmit gr way msgId s) ways
    modifyPeer g (peerEncPk p) $ \p' ->
      p' { peerSendArray = Map.adjust (\s' -> s' { sentLastTry = now }) msgId (peerSendArray p') }
  modifyPeer g (peerEncPk p) $ \p' -> p' { peerResendAt = foldr (min . resendDue) (Time.addTime now (Time.seconds 60)) (peerSendArray p') })

-- | When we next send something again. With many packets on the way, it takes too long to
-- look at all of them each time.
nextResend :: Peer -> Maybe Timestamp
nextResend p = min (peerResendAt p) . answerDue p . snd <$> Map.lookupMin (peerSendArray p)

-- | Get the unacknowledged packets of a peer with the time when we send them again. If
-- the oldest one takes too long, it got lost. toxcore only asks for one packet a second,
-- and only when a later one arrives.
unacknowledged :: Peer -> [(Timestamp, (Word64, Sent))]
unacknowledged p = case Map.toAscList (peerSendArray p) of
  [] -> []
  oldest@(first, s) : later ->
    let again = answerDue p s
        together = maybe first fst (listToMaybe (reverse (fragmentsAfter first p)))
    in (min (resendDue s) again, oldest) : [ (if n <= together then min (resendDue t) again else resendDue t, (n, t)) | (n, t) <- later ]

-- | Get the unacknowledged fragments right after a packet. If that gets lost, toxcore
-- drops them.
fragmentsAfter :: Word64 -> Peer -> [(Word64, Sent)]
fragmentsAfter n = take (maxRequests - 1) . takeWhile ((== gpFragment) . sentType . snd) . Map.toAscList . snd . Map.split n . peerSendArray

-- | When the peer should have acknowledged its oldest packet. We wait twice as long each
-- time that we send it again.
answerDue :: Peer -> Sent -> Timestamp
answerDue p s
  | sentLastTry s < first = first
  | otherwise = Time.addTime (sentLastTry s) (Time.diffTime (sentLastTry s) since)
  where
    since = maybe id max (peerLastAck p) (sentAdded s)
    first = Time.addTime since (answerTime p)

-- | How long we wait for an answer of a peer.
answerTime :: Peer -> TimeDiff
answerTime p = maybe (Time.seconds 1) (\trip -> answerDelay + trip + trip) (peerTrip p)

-- | Check if we have sent it more than once.
isRepeated :: Sent -> Bool
isRepeated s = sentLastTry s /= sentAdded s

-- | The first of 3, 5, 9, 17... seconds after it was added that's after we
-- last sent it.
resendDue :: Sent -> Timestamp
resendDue s
  | Time.diffTime (sentLastTry s) (sentAdded s) >= Time.seconds 60 =
      Time.addTime (sentLastTry s) (Time.seconds 60)
  | otherwise = after (until ((> sentLastTry s) . after) (* 2) 2)
  where after n = Time.addTime (sentAdded s) (Time.seconds (n + 1))

-- | Up to a ping check before it's due, so that pings share wake-ups. All members
-- have to show a new password within a minute. The founder tells everybody that he
-- sees, so the others can have been kicked. We ask for the info with each ping,
-- because toxcore sends the password with that. If the peer doesn't reach us
-- directly, we also tell it our address.
ping :: GroupMonad m => GroupNumber -> Group -> Peer -> Timestamp -> m [GroupEvent]
ping g gr p now
  | grState gr /= Connected || not (peerConfirmed p) || pingDue p > Time.addTime now pingCheckInterval = return []
  | not (isInformed gr p) && outdated = rejectPassword g pk >> deletePeer g pk ExitDisconnected ""
  | otherwise = [] <$ do
      unless (isInformed gr p) $ sendProof g pk >> sendLossless g pk gpPeerInfoRequest BS.empty
      address <- find tellsAddress <$> DHT.getsDht DhtState.dhtSelfAddress
      sendLossy g pk gpPing (packPing (pingInfo gr) address)
      modifyPeer g pk $ \p' -> p' { peerLastPing = now }
  where
    pk = peerEncPk p
    tellsAddress address = not (SocketAddress.isLan address) && Time.due now directTimeout (peerLastDirect p)
    tells = selfRole gr == Founder && not (grRestored gr)
    outdated = not tells && maybe False (\t -> t < peerLastRecv p && Time.due now confirmedTimeout (Just t)) (grPasswordAt gr)

-- | Save the group in toxcore's save format. The memory contains everything that
-- we can't save there.
saveGroup :: Group -> Maybe (PG.Group, PG.Memory)
saveGroup gr = (, memoryOf gr) <$> packGroup gr

memoryOf :: Group -> PG.Memory
memoryOf gr = PG.Memory
  { PG.memoryGroup     = grChatId gr
  , PG.memoryInvitedBy = grInvitedBy gr <* guard (not (isSynced gr))
  , PG.memoryInvited   = reverse (grInvites gr)
  , PG.memoryAccepted  = reverse (grAccepted gr)
  , PG.memoryKicked    = reverse . map fst $ grKicked gr
  , PG.memoryUninformed = filter (`Set.member` grUninformed gr) . map PG.savedPublicKey $ savedPeersOf gr
  , PG.memoryObservers = case grSanctions gr of
      (sanctions, Just creds) -> packSanctionsList sanctions creds
      _                       -> BS.empty
  , PG.memoryPassword  = if isSynced gr then fromMaybe BS.empty (grPassword gr) else BS.empty
  , PG.memorySignatures = if BS.null (settingsPassword gr) then [] else reverse (grSignatures gr)
  , PG.memoryMembers   = reverse $ filter (`notElem` map PG.savedPublicKey (savedPeersOf gr)) (grMembers gr)
  }

-- | Before we have the shared state, we save version 0 with the password that we
-- join with.
packGroup :: Group -> Maybe PG.Group
packGroup gr = do
  nobody <- Sodium.decode (BS.replicate keyLength 0)
  let joining = (firstSharedState nobody (BS.replicate Sign.signPublicKeyLength 0) (isPrivate gr))
        { ssVersion = 0, ssPassword = passwordOf gr }
      (s, signed) = fromMaybe (joining, BS.replicate Sign.signatureLength 0) (grSharedState gr)
  chatEnc <- chatEncPk (grChatId gr)
  let self = grSelf gr
      noTopic = (TopicInfo 0 BS.empty (BS.replicate Sign.signPublicKeyLength 0), BS.replicate Sign.signatureLength 0)
      (topic, topicSigned) = fromMaybe noTopic (grTopic gr)
  sig <- Sodium.decode (BS.take Sign.signatureLength signed)
  founder <- Sodium.decode (keyBytes (ssFounderEnc s) <> ssFounderSig s)
  hash <- Sodium.decode (ssModListHash s)
  setter <- Sodium.decode (tiSetter topic)
  topicSig <- Sodium.decode (BS.take Sign.signatureLength topicSigned)
  mods <- mapM Sodium.decode (grModList gr)
  chatPk <- Sodium.decode (keyBytes chatEnc <> grChatId gr)
  selfPk <- Sodium.decode (keyBytes (extEncPk self) <> extSigPk self)
  chatSk <- maybe (Just $ BS.replicate (keyLength + Sign.secretKeyLength) 0) (fmap extSecretKey . extKeysFromSign)
    (grChatKeys gr)
  return PG.Group
    { PG.groupStateValues = PG.StateValues
        { PG.manuallyDisconnected = grState gr == Disconnected
        , PG.groupNameLen         = len (ssGroupName s)
        , PG.privacyState         = ssPrivacy s
        , PG.maxPeers             = ssMaxPeers s
        , PG.passwordLength       = len (ssPassword s)
        , PG.version              = ssVersion s
        , PG.topicLock            = ssTopicLock s
        , PG.voiceState           = ssVoice s
        }
    , PG.groupStateBin   = PG.StateBin sig founder (ssGroupName s) (ssPassword s) hash
    , PG.groupTopicInfo  = PG.TopicInfo (tiVersion topic) (len $ tiTopic topic) (dataChecksum $ tiTopic topic)
                             (tiTopic topic) setter topicSig
    , PG.groupModList    = PG.ModList mods
    , PG.groupKeys       = PG.Keys chatPk chatSk selfPk (extSecretKey self)
    , PG.groupSelfInfo   =
        PG.SelfInfo (len $ grNick gr) (fromIntegral . fromEnum $ selfRole gr) (grStatus gr) (grNick gr)
    , PG.groupSavedPeers = PG.SavedPeers (savedPeersOf gr)
    }
  where
    len = fromIntegral . BS.length
    extSecretKey keys = keyBytes (extEncSk keys) <> Sign.signSecretKey (extSign keys)

-- | Load a saved group with valid keys. Join as private to support both private
-- and public groups. Discover peers from saved peers or the onion for public
-- groups. If we never connected, we join again in the same way. The moderators
-- and the topic can be older than the settings, because we get them in other
-- packets. We ask for them again later.
loadGroup :: PG.Group -> PG.Memory -> Maybe Group
loadGroup sg memory = do
  let keys = PG.groupKeys sg
      values = PG.groupStateValues sg
      bin = PG.groupStateBin sg
      saved = PG.groupTopicInfo sg
      chatId = BS.drop keyLength . Sodium.encode $ PG.chatPublicKey keys
      founder = Sodium.encode $ PG.founderPublicKey bin
  self <- signKeys (PG.selfSecretKey keys) >>= extKeysFromSign
  guard $ keyBytes (extEncPk self) <> extSigPk self == Sodium.encode (PG.selfPublicKey keys)
  founderEnc <- Sodium.decode (BS.take keyLength founder)
  let selfInfo = PG.groupSelfInfo sg
      founderSig = BS.drop keyLength founder
      state = SharedState
        { ssVersion     = PG.version values
        , ssFounderEnc  = founderEnc
        , ssFounderSig  = founderSig
        , ssMaxPeers    = PG.maxPeers values
        , ssGroupName   = PG.groupName bin
        , ssPrivacy     = PG.privacyState values
        , ssPassword    = PG.password bin
        , ssModListHash = Sodium.encode $ PG.modListHash bin
        , ssTopicLock   = PG.topicLock values
        , ssVoice       = PG.voiceState values
        }
      synced = ssVersion state > 0
  guard $ PG.selfStatus selfInfo <= maxPeerStatus
    && BS.length (PG.selfNick selfInfo) <= maxNickSize
    && ssMaxPeers state > 0
    && ssPrivacy state <= 1
    && ssVoice state <= maxVoice
    && BS.length (ssGroupName state) <= maxGroupNameSize
    && BS.length (ssPassword state) <= maxPasswordSize
    && (not synced || not (BS.null (ssGroupName state)) && validSigPk founderEnc founderSig)
  let chatSk = PG.chatSecretKey keys
  chatKeys <- if BS.all (== 0) chatSk
    then return Nothing
    else do
      ck <- signKeys chatSk
      guard $ Sign.signPublicKey ck == chatId
      return (Just ck)
  let mods = map Sodium.encode . PG.modList $ PG.groupModList sg
  guard $ length mods <= fromIntegral maxModerators
  let topic = TopicInfo (PG.topicVersion saved) (PG.topic saved) (Sodium.encode $ PG.topicPublicKey saved)
      topicSigned = Sodium.encode (PG.topicSignature saved) <> packTopicInfo topic
  loadedTopic <- if tiVersion topic == 0
    then return Nothing
    else do
      guard $ BS.length (tiTopic topic) <= maxTopicSize
        && PG.topicChecksum saved == dataChecksum (tiTopic topic)
        && isJust (openTopic topicSigned)
      return $ Just (topic, topicSigned)
  let signed = Sodium.encode (PG.signature bin) <> packSharedState state
      -- Saved state stores exact password bytes, but a founder may have signed
      -- trailing bytes after shortening the password. Accept this state
      -- matching toxcore and re-sign when we are the founder.
      unverified = (state, maybe signed (`signSharedState` state) chatKeys)
      shared = fromMaybe unverified (openSharedState chatId signed)
      joinType = if synced || ssPrivacy state == 1 then joinPrivate else joinPublic
  return (newGroup chatId self (PG.selfNick selfInfo) joinType (if synced then PG.memoryPassword memory else ssPassword state))
    { grChatKeys    = chatKeys
    , grState       = if PG.manuallyDisconnected values then Disconnected else Connecting
    , grStatus      = PG.selfStatus selfInfo
    , grSharedState = shared <$ guard synced
    , grTopic       = loadedTopic
    , grModList     = mods
    , grSanctions   = maybe ([], Nothing) (fmap Just) (openSanctionsList (founderSig : mods) (PG.memoryObservers memory))
    , grSavedPeers  = take maxSavedPeers $ PG.savedPeers (PG.groupSavedPeers sg)
    , grMembers     = if synced && ssPrivacy state /= 1 then [] else members
    , grInvites     = newest maxSavedInvites PG.memoryInvited
    , grAccepted    = accepted
    , grKicked      = (, Nothing) <$> kicked
    , grInvitedBy   = PG.memoryInvitedBy memory
    , grUninformed  = Set.fromList (PG.memoryUninformed memory)
    , grSignatures  = newest maxOldSignatures PG.memorySignatures
    }
  where
    -- Extended secret key ends in the signing secret key, which ends in its public key.
    signKeys = Sign.signKeyPair . BS.drop keyLength
    newest n keys = take n . reverse $ keys memory
    accepted = newest maxSavedInvites PG.memoryAccepted
    kicked = newest maxSavedPeers PG.memoryKicked
    -- A friend that accepted an invite isn't a member yet.
    reached = filter (`notElem` accepted) (map PG.savedPublicKey . PG.savedPeers $ PG.groupSavedPeers sg)
    members = take maxMembers $ reached ++ filter (`notElem` (kicked ++ reached)) (newest maxMembers PG.memoryMembers)

saveGroups :: Groups -> [(PG.Group, PG.Memory)]
saveGroups = mapMaybe saveGroup . Map.elems . groups

restore :: GroupMonad m => [(PG.Group, PG.Memory)] -> m ()
restore = mapM_ (uncurry restoreGroup)

restoreGroup :: GroupMonad m => PG.Group -> PG.Memory -> m (Maybe GroupNumber)
restoreGroup sg memory = case loadGroup sg memory of
  Nothing -> return Nothing
  Just gr0 -> do
    gs <- groups <$> getGroups
    forgetLeft (grChatId gr0)
    number <- freeGroupNumber
    if any ((== grChatId gr0) . grChatId) gs then return Nothing else
      forM number $ \g -> do
        nonceKey <- randomBytes 32
        now <- askTime
        let gr = gr0 { grNonceKey = nonceKey, grLastProbe = Just now, grProbeBackoff = loadPeersInterval, grAloneUntil = Just now }
        setGroup g (Just gr)
        unless (isPrivate gr || grState gr == Disconnected) $ startSearch g (grChatId gr)
        when (asksFriends gr) $ onlineFriends >>= probe gr
        return g
\end{code}
