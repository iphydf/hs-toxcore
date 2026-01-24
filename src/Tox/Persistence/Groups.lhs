\subsection{Groups (0x07)}

This section contains a list of saved NGC groups, as a MessagePack array with
one 7-element array per group.

\begin{code}
{-# LANGUAGE DeriveGeneric     #-}
{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
module Tox.Persistence.Groups where

import           Control.Applicative                (optional)
import           Control.Monad                      (mfilter)
import           Control.Monad.Validate             (refute)
import qualified Crypto.Saltine.Class               as Sodium (decode, encode)
import           Data.Binary                        (Binary (..))
import qualified Data.Binary.Get                    as Get
import qualified Data.Binary.Put                    as Put
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (foldl')
import qualified Data.Map                           as Map
import           Data.Maybe                         (isJust, listToMaybe,
                                                     maybeToList)
import           Data.MessagePack                   (MessagePack (..),
                                                     defaultConfig,
                                                     getArrayHeader, toObject)
import           Data.MessagePack.Arbitrary         ()
import           Data.MessagePack.Types             (Object (..), fromObject)
import           Data.Word                          (Word16, Word32, Word8)
import           GHC.Generics                       (Generic)
import qualified Test.QuickCheck.Arbitrary          as Arbitrary
import           Test.QuickCheck.Arbitrary          (Arbitrary (..),
                                                     genericShrink)
import qualified Test.QuickCheck.Gen                as Gen
import           Tox.Crypto.Core.Key                (PublicKey, Signature)
import qualified Tox.Crypto.Core.Sign               as Sign
import           Tox.Network.Core.HostAddress       (HostAddress (..))
import qualified Tox.Network.Core.NodeInfo          as NodeInfo
import           Tox.Network.Core.NodeInfo          (NodeInfo)
import qualified Tox.Network.Core.SocketAddress     as SocketAddress
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))
import qualified Tox.Persistence.Util               as Util

\end{code}

\begin{code}

newtype Groups = Groups [Group]
    deriving (Eq, Show, Read, Generic)

instance MessagePack Groups

instance Arbitrary Groups where
    arbitrary = Groups <$> Util.shortList
    shrink    = genericShrink

instance Binary Groups where
    get = Groups <$> getEntries

    put gs = put $ toObject defaultConfig gs

\end{code}

Extended keys are an encryption key followed by a signing key, 64 bytes for
public keys and 96 for secret keys. A chat secret key is all zeros for anyone
but the founder.

\begin{code}

data Group = Group
    { groupStateValues :: StateValues
    , groupStateBin    :: StateBin
    , groupTopicInfo   :: TopicInfo
    , groupModList     :: ModList
    , groupKeys        :: Keys
    , groupSelfInfo    :: SelfInfo
    , groupSavedPeers  :: SavedPeers
    } deriving (Eq, Show, Read, Generic)

instance MessagePack Group

instance Arbitrary Group where
    arbitrary = Group
        <$> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
    shrink = genericShrink

data StateValues = StateValues
    { manuallyDisconnected :: Bool
    , groupNameLen         :: Word16
    , privacyState         :: Word8
    , maxPeers             :: Word16
    , passwordLength       :: Word16
    , version              :: Word32
    , topicLock            :: Word32
    , voiceState           :: Word8
    } deriving (Eq, Show, Read, Generic)

instance MessagePack StateValues

instance Arbitrary StateValues where
    arbitrary = StateValues
        <$> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
    shrink = genericShrink

data StateBin = StateBin
    { signature        :: Signature
    , founderPublicKey :: Signature
    , groupName        :: BS.ByteString
    , password         :: BS.ByteString
    , modListHash      :: PublicKey
    } deriving (Eq, Show, Read, Generic)

instance MessagePack StateBin

instance Arbitrary StateBin where
    arbitrary = StateBin
        <$> arbitrary
        <*> arbitrary
        <*> (BS.pack <$> (Arbitrary.vector =<< arbitrary))
        <*> (BS.pack <$> (Arbitrary.vector =<< arbitrary))
        <*> arbitrary
    shrink = genericShrink

data TopicInfo = TopicInfo
    { topicVersion   :: Word32
    , topicLength    :: Word16
    , topicChecksum  :: Word16
    , topic          :: BS.ByteString
    , topicPublicKey :: PublicKey
    , topicSignature :: Signature
    } deriving (Eq, Show, Read, Generic)

instance MessagePack TopicInfo

instance Arbitrary TopicInfo where
    arbitrary = TopicInfo
        <$> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> (BS.pack <$> (Arbitrary.vector =<< arbitrary))
        <*> arbitrary
        <*> arbitrary
    shrink = genericShrink

\end{code}

The moderators' signing keys, as a count and their concatenation, which is nil
when there are none.

\begin{code}

newtype ModList = ModList
    { modList :: [PublicKey]
    } deriving (Eq, Show, Read, Generic)

instance MessagePack ModList where
    toObject cfg (ModList mods) =
        toObject cfg (length mods, binOrNil . BS.concat $ map Sodium.encode mods)

    fromObjectWith cfg obj = do
        (len, catMods) <- fromObjectWith cfg obj
        case splitMods len (fromBinOrNil catMods) of
            Just mods -> return $ ModList mods
            Nothing   -> refute "mod list decoding failed"
      where
        splitMods :: Word16 -> Maybe BS.ByteString -> Maybe [PublicKey]
        splitMods 0 _ = Just []
        splitMods len catMods = do
            (modKey, rest) <- BS.splitAt 32 <$> catMods
            (:) <$> Sodium.decode modKey <*> splitMods (len - 1) (Just rest)

instance Arbitrary ModList where
    arbitrary = ModList
        <$> arbitrary
    shrink = genericShrink

binOrNil :: BS.ByteString -> Object
binOrNil bs
    | BS.null bs = ObjectNil
    | otherwise  = ObjectBin bs

fromBinOrNil :: Object -> Maybe BS.ByteString
fromBinOrNil = \case
    ObjectNil    -> Just BS.empty
    ObjectBin bs -> Just bs
    _            -> Nothing

data Keys = Keys
    { chatPublicKey :: Signature
    , chatSecretKey :: BS.ByteString
    , selfPublicKey :: Signature
    , selfSecretKey :: BS.ByteString
    } deriving (Eq, Show, Read, Generic)

instance MessagePack Keys

instance Arbitrary Keys where
    arbitrary = Keys
        <$> arbitrary
        <*> (BS.pack <$> Arbitrary.vector 96)
        <*> arbitrary
        <*> (BS.pack <$> Arbitrary.vector 96)
    shrink = genericShrink

data SelfInfo = SelfInfo
    { selfNickLength :: Word16
    , selfRole       :: Word8
    , selfStatus     :: Word8
    , selfNick       :: BS.ByteString
    } deriving (Eq, Show, Read, Generic)

instance MessagePack SelfInfo

instance Arbitrary SelfInfo where
    arbitrary = do
        nick <- BS.pack <$> (Arbitrary.vector =<< arbitrary)
        SelfInfo (fromIntegral $ BS.length nick)
            <$> arbitrary
            <*> arbitrary
            <*> pure nick
    shrink = genericShrink

\end{code}

Saved peers are the peers to reconnect to after loading, as their packed size
and the packed peers, which are nil when there are none. Each peer is its
address, a TCP relay in packed node format, and its encryption key. Either the
address or the relay can be left out. If a peer has an address, but no relay, we
write a relay with IPv4 address 0.0.0.0, port 0 and a key of zeros. toxcore ignores
this relay.

\begin{code}

data SavedPeer = SavedPeer
    { savedAddress   :: Maybe SocketAddress
    , savedRelay     :: Maybe NodeInfo
    , savedPublicKey :: PublicKey
    } deriving (Eq, Show, Read, Generic)

newtype SavedPeers = SavedPeers
    { savedPeers :: [SavedPeer]
    } deriving (Eq, Show, Read, Generic)

instance MessagePack SavedPeers where
    toObject cfg (SavedPeers peers) =
        let packed = LBS.toStrict . Put.runPut $ mapM_ putSavedPeer peers in
        toObject cfg (BS.length packed, binOrNil packed)

    fromObjectWith cfg obj = do
        (len, packed) <- fromObjectWith cfg obj
        case fromBinOrNil packed of
            Just bs | BS.length bs == fromIntegral (len :: Word16) -> return . SavedPeers $ parseSavedPeers bs
            _ -> refute "saved peers decoding failed"

putSavedPeer :: SavedPeer -> Put.Put
putSavedPeer (SavedPeer Nothing Nothing _) = return ()
putSavedPeer (SavedPeer addr relay pk) = do
    mapM_ (SocketAddress.putSocketAddress UDP) addr
    maybe noRelay put relay
    put pk
  where
    noRelay = do
        SocketAddress.putSocketAddress TCP (SocketAddress (IPv4 0) 0)
        Put.putByteString $ BS.replicate 32 0

\end{code}

Nothing marks which parts a peer has, so a reader takes an address if there is
one, then a relay if there is one, then the key.  The format can't tell a key
that starts with an address family from a relay.  toxcore can write such keys
without a relay.  It then reads them as a relay itself, and all peers after them
are wrong.  We take the first reading that gets furthest.  If it doesn't reach the
end, we keep the peers that it found.

\begin{code}

parseSavedPeers :: BS.ByteString -> [SavedPeer]
parseSavedPeers bs = snd (from 0)
  where
    from i = readings Map.! i
    readings = Map.fromList [ (i, reading i) | i <- [0 .. BS.length bs] ]
    -- Read peers from a position. Also return where we stopped.
    reading i = foldl' (\best new -> if fst new > fst best then new else best) (i, [])
        [ ([ SavedPeer addr usable pk | isJust addr || isJust usable ] ++) <$> from next
        | (addr, afterAddr) <- optionalPart getAddress i
        , (relay, afterRelay) <- optionalPart getRelay afterAddr
        , isJust addr || isJust relay
        , let usable = mfilter hasPort relay
        , Just (pk, next) <- [run get afterRelay]
        ]
    getAddress = do
        (protocol, addr) <- SocketAddress.getSocketAddress
        if protocol == UDP then return addr else fail "not a UDP address"
    getRelay = do
        relay <- get
        if NodeInfo.protocol relay == TCP then return relay else fail "not a TCP relay"
    optionalPart g i = [ (Just x, next) | Just (x, next) <- [run g i] ] ++ [(Nothing, i)]
    run :: Get.Get a -> Int -> Maybe (a, Int)
    run g i = case Get.runGetOrFail g (LBS.fromStrict $ BS.drop i bs) of
        Right (_, used, x) -> Just (x, i + fromIntegral used)
        Left _             -> Nothing

hasPort :: NodeInfo -> Bool
hasPort ni = let SocketAddress _ port = NodeInfo.address ni in port /= 0

instance Arbitrary SavedPeers where
    arbitrary = SavedPeers <$> Gen.listOf (do
        let tcpRelay = (\ni -> ni { NodeInfo.protocol = TCP }) <$> arbitrary `Gen.suchThat` hasPort
        (addr, relay) <- Gen.oneof
            [ (,) . Just <$> arbitrary <*> Gen.oneof [pure Nothing, Just <$> tcpRelay]
            , (,) Nothing . Just <$> tcpRelay
            ]
        SavedPeer addr relay <$> arbitrary)
    shrink (SavedPeers peers) = SavedPeers <$> Arbitrary.shrinkList (const []) peers

\end{code}

\subsection{Group memory (0x64)}

This section contains everything that we can't save in the section above. toxcore
skips it. It is a MessagePack array with an entry for each group that remembers
something. An entry is an array of 9 binary values:

\begin{itemize}
  \item The group ID
  \item The Tox public key of the friend who invited us, or nothing once we are in
  the group
  \item The Tox public keys of the friends that haven't answered our invite yet,
  newest last
  \item The group public keys of the friends that accepted our invite, but haven't
  joined yet
  \item The group public keys of the peers that we kicked, newest last
  \item The group public keys of the peers that may not know the current password
  \item The packet with the sanctions list and its credentials, or nothing if we
  don't have them
  \item The password that our user entered, if it isn't the one in the shared state
  \item The signatures of older shared states with the same password, newest last
\end{itemize}

Keys and signatures follow each other without anything in between.

\begin{code}

newtype Memories = Memories [Memory]
    deriving (Eq, Show, Read, Generic)

data Memory = Memory
    { memoryGroup      :: BS.ByteString
    , memoryInvitedBy  :: Maybe PublicKey
    , memoryInvited    :: [PublicKey]
    , memoryAccepted   :: [PublicKey]
    , memoryKicked     :: [PublicKey]
    , memoryUninformed :: [PublicKey]
    , memoryObservers  :: BS.ByteString
    , memoryPassword   :: BS.ByteString
    , memorySignatures :: [BS.ByteString]
    , memoryMembers    :: [PublicKey] -- ^ These are in section 0x65.
    } deriving (Eq, Show, Read, Generic)

-- | A group that remembers nothing.
noMemory :: BS.ByteString -> Memory
noMemory gid = Memory gid Nothing [] [] [] [] BS.empty BS.empty [] []

groupId :: Group -> BS.ByteString
groupId = BS.drop 32 . Sodium.encode . chatPublicKey . groupKeys

instance MessagePack Memories

instance MessagePack Memory where
    toObject cfg (Memory gid invitedBy invited accepted kicked uninformed observers pw signatures _) =
        toObject cfg . map ObjectBin $
            gid : map (BS.concat . map Sodium.encode) [maybeToList invitedBy, invited, accepted, kicked, uninformed]
                ++ [observers, pw, BS.concat signatures]

    fromObjectWith cfg obj = fromObjectWith cfg obj >>= \case
        [ ObjectBin gid, ObjectBin invitedBy, ObjectBin invited, ObjectBin accepted, ObjectBin kicked, ObjectBin uninformed
          , ObjectBin observers, ObjectBin pw, ObjectBin signatures ]
            | Just [a, b, c, d, e] <- mapM keysFrom [invitedBy, invited, accepted, kicked, uninformed] ->
                return $ Memory gid (listToMaybe a) b c d e observers pw (parts Sign.signatureLength signatures) []
        _ -> refute "group memory decoding failed"

keysFrom :: BS.ByteString -> Maybe [PublicKey]
keysFrom = mapM Sodium.decode . parts 32

parts :: Int -> BS.ByteString -> [BS.ByteString]
parts n bs
    | BS.null bs = []
    | otherwise  = BS.take n bs : parts n (BS.drop n bs)

\end{code}

We can still use the groups without this section. If we can't read an entry, we
ignore the rest of the list.

\begin{code}

instance Binary Memories where
    get = Memories <$> getEntries

    put memories = put $ toObject defaultConfig memories

-- | Get the entries of an array until there is one that we can't read. Skip the rest.
getEntries :: MessagePack a => Get.Get [a]
getEntries = (maybe (return []) entries =<< optional getArrayHeader) <* Get.getRemainingLazyByteString
  where
    entries 0 = return []
    entries n = optional (get >>= fromObject) >>= maybe (return []) (\e -> (e :) <$> entries (n - 1))

instance Arbitrary Memories where
    arbitrary = Memories <$> Util.shortList
    shrink    = genericShrink

instance Arbitrary Memory where
    arbitrary = Memory
        <$> (BS.pack <$> Arbitrary.vector 32)
        <*> arbitrary
        <*> Util.shortList
        <*> Util.shortList
        <*> Util.shortList
        <*> Util.shortList
        <*> (BS.pack <$> arbitrary)
        <*> (BS.pack <$> arbitrary)
        <*> Gen.resize 3 (Gen.listOf (BS.pack <$> Arbitrary.vector Sign.signatureLength))
        <*> pure []

\end{code}

\subsection{Group members (0x65)}

The Groups section only has room for 100 peers.  A private group doesn't let in
peers that it doesn't know, so we save the keys of the other members here.
toxcore skips this section.  It is a MessagePack array with an entry for each
group that has more members.  An entry is an array of 2 binary values:

\begin{itemize}
  \item The group ID
  \item The group public keys of the members that aren't in the Groups section,
  newest last
\end{itemize}

The keys follow each other without anything in between.  If we can't read an
entry, we ignore the rest of the list.

\begin{code}

newtype AllMembers = AllMembers [Members]
    deriving (Eq, Show, Read, Generic)

data Members = Members
    { membersGroup :: BS.ByteString
    , membersKeys  :: [PublicKey]
    } deriving (Eq, Show, Read, Generic)

instance MessagePack AllMembers

instance MessagePack Members where
    toObject cfg (Members gid keys) = toObject cfg [ObjectBin gid, ObjectBin . BS.concat $ map Sodium.encode keys]

    fromObjectWith cfg obj = fromObjectWith cfg obj >>= \case
        [ObjectBin gid, ObjectBin keys] | Just decoded <- keysFrom keys -> return $ Members gid decoded
        _ -> refute "group members decoding failed"

instance Binary AllMembers where
    get = AllMembers <$> getEntries

    put members = put $ toObject defaultConfig members

instance Arbitrary AllMembers where
    arbitrary = AllMembers <$> Util.shortList
    shrink    = genericShrink

instance Arbitrary Members where
    arbitrary = Members <$> (BS.pack <$> Arbitrary.vector 32) <*> Util.shortList

\end{code}
