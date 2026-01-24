{-# LANGUAGE StrictData #-}
-- | Toxcore save format for portable client profiles.
module Tox.Application.Save
    ( Profile (..)
    , SavedFriend (..)
    , savedDhtNodes
    , savedTcpRelays
    , profileOf
    , savedConference
    , toSaveData
    , fromSaveData
    , saveDataOf
    , unknownSections
    , groupToSaveData
    , groupsFromSaveData
    ) where

import           Control.Monad               (guard)
import           Data.Binary.Get             (getWord32be, runGetOrFail)
import           Data.Binary.Put             (putWord32be, runPut)
import qualified Data.ByteString             as BS
import qualified Data.ByteString.Lazy        as LBS
import           Data.List                   (find)
import qualified Data.Map                    as Map
import           Data.Maybe                  (fromMaybe, isJust, mapMaybe)
import           Data.Word                   (Word32, Word64, Word8)

import qualified Crypto.Saltine.Class        as Sodium
import           Tox.Application.State       (GlobalState (..))
import qualified Tox.Chat.Conference         as Conference
import qualified Tox.Chat.GroupChat          as Group
import qualified Tox.Core.Time               as Time
import           Tox.Crypto.Core.Key         (PublicKey)
import qualified Tox.Crypto.Core.KeyPair     as KeyPair
import           Tox.Crypto.Core.KeyPair     (KeyPair (..))
import qualified Tox.DHT.DhtState            as DhtState
import qualified Tox.Messenger               as Messenger
import qualified Tox.Network.Core.NodeInfo   as NodeInfo
import           Tox.Network.Core.NodeInfo   (NodeInfo)
import qualified Tox.Network.TCP.Connections as Tcp
import qualified Tox.Onion.Operation         as Onion
import qualified Tox.Persistence             as P
import           Tox.Persistence.Bytes       (Bytes (..))
import qualified Tox.Persistence.Conferences as PC
import           Tox.Persistence.DHT         (DHT (..), DhtSection (..))
import qualified Tox.Persistence.Friend      as PF
import qualified Tox.Persistence.Groups      as PG
import           Tox.Persistence.Nodes       (Nodes (..))
import qualified Tox.Session.Connection      as Connection

data SavedFriend = SavedFriend
  { sfPublicKey     :: PublicKey
  , sfRequest       :: Maybe (BS.ByteString, BS.ByteString) -- ^ Nospam and message, until accepted.
  , sfName          :: BS.ByteString
  , sfStatusMessage :: BS.ByteString
  , sfStatus        :: Messenger.UserStatus
  , sfLastSeen      :: Word64
  } deriving (Show)

data Profile = Profile
  { profileKeys          :: KeyPair
  , profileNospam        :: Word32
  , profileName          :: BS.ByteString
  , profileStatusMessage :: BS.ByteString
  , profileStatus        :: Messenger.UserStatus
  , profileFriends       :: [SavedFriend]
  , profileDhtNodes      :: [NodeInfo]
  , profileTcpRelays     :: [NodeInfo]
  , profilePathNodes     :: [NodeInfo]
  , profileConferences   :: [PC.Conference]
  , profileGroups        :: [(PG.Group, PG.Memory)]
  } deriving (Show)

savedDhtNodes, savedTcpRelays, savedPathNodes :: Int
savedDhtNodes  = 32
savedTcpRelays = 8
savedPathNodes = 8

-- | Advance message numbers on load so peers accept new messages (like
-- toxcore).
messageNumberJump, lossyMessageNumberJump :: Integral a => a
messageNumberJump      = 2 ^ (16 :: Int)
lossyMessageNumberJump = 2 ^ (13 :: Int)

profileOf :: (Time.Timestamp -> Word64) -> GlobalState -> Profile
profileOf unixAt gs = Profile
  { profileKeys          = Connection.ourRealKeys (connManager gs)
  , profileNospam        = Messenger.selfNospam m
  , profileName          = Messenger.selfName m
  , profileStatusMessage = Messenger.selfMsg m
  , profileStatus        = Messenger.selfStatus m
  , profileFriends       = map savedFriend . Map.elems $ Messenger.messengerFriends m
  -- While we are offline, keep the ones that we know from the last time.
  , profileDhtNodes      = take savedDhtNodes $ closest ++ filter ((`notElem` map NodeInfo.publicKey closest) . NodeInfo.publicKey) (DhtState.dhtBootstrapNodes (dhtState gs))
  -- Exclude our own relay, because our DHT key changes on restart.
  , profileTcpRelays     = take savedTcpRelays
      . filter ((/= dhtPk) . NodeInfo.publicKey) . Tcp.confirmedRelays $ tcpState gs
  , profilePathNodes     = take savedPathNodes . Onion.pathPool $ onionState gs
  , profileGroups        = Group.saveGroups (groupChats gs)
  , profileConferences   = mapMaybe (savedConference unixAt) . Map.elems . Conference.conferences $ conferences gs
  }
  where
    m = messenger gs
    dhtPk = KeyPair.publicKey . DhtState.dhtKeyPair $ dhtState gs
    closest = DhtState.takeClosestNodesTo savedDhtNodes dhtPk (dhtState gs)
    savedFriend f = SavedFriend
      { sfPublicKey     = Messenger.friendRealPk f
      , sfRequest       = (\r -> (Messenger.orNospam r, Messenger.orMessage r)) <$> Messenger.friendRequest f
      , sfName          = Messenger.friendName f
      , sfStatusMessage = Messenger.friendMsg f
      , sfStatus        = Messenger.friendStatus f
      , sfLastSeen      = Messenger.friendLastSeen f
      }

-- | We can only save a conference once we know our number.
savedConference :: (Time.Timestamp -> Word64) -> Conference.Conference -> Maybe PC.Conference
savedConference unixAt c = do
  guard (Conference.cfConnected c)
  gid <- Sodium.decode (Conference.cfId c)
  return PC.Conference
    { PC.conferenceType     = Conference.cfType c
    , PC.conferenceId       = gid
    , PC.messageNumber      = Conference.cfMessageNumber c + messageNumberJump
    , PC.lossyMessageNumber = Conference.cfLossyNumber c + lossyMessageNumberJump
    , PC.selfPeerNumber     = Conference.cfSelf c
    , PC.title              = Conference.cfTitle c
    , PC.peers              =
        [ PC.Peer (Conference.peerRealPk p) (Conference.peerDhtPk p) n (lastActive p) (Conference.peerName p)
        | (n, p) <- Map.toList (Conference.cfPeers c) ++ Map.toList (Conference.cfFrozen c), n /= Conference.cfSelf c ]
    }
  where
    lastActive = unixAt . Conference.peerLastActive

-- | Toxcore save-file friend states: added (pending friend request) and
-- confirmed.
friendAdded, friendConfirmed :: Word8
friendAdded = 1
friendConfirmed = 3

-- | Save everything. This includes the sections that we don't know.
saveDataOf :: (Time.Timestamp -> Word64) -> GlobalState -> P.SaveData
saveDataOf unixAt gs = P.SaveData $ profileSections (profileOf unixAt gs) ++ otherSaved gs ++ [P.SectionEOF]

-- | Get the sections of newer versions or other programs. We write them back.
unknownSections :: P.SaveData -> [P.Section]
unknownSections (P.SaveData sections) = [ s | s@P.SectionUnknown {} <- sections ]

toSaveData :: Profile -> P.SaveData
toSaveData p = P.SaveData $ profileSections p ++ [P.SectionEOF]

profileSections :: Profile -> [P.Section]
profileSections p =
  [ P.SectionNospamKeys $ P.NospamKeys (profileNospam p) (KeyPair.publicKey keys) (KeyPair.secretKey keys)
  , P.SectionDHT $ DHT [DhtSectionNodes . Nodes $ profileDhtNodes p]
  , P.SectionFriends . P.Friends $ map savedFriend (profileFriends p)
  , P.SectionName . Bytes . LBS.fromStrict $ profileName p
  , P.SectionStatusMessage . Bytes . LBS.fromStrict $ profileStatusMessage p
  , P.SectionStatus . fromIntegral . fromEnum $ profileStatus p
  ] ++
  [ P.SectionGroups . PG.Groups . map fst $ profileGroups p | not . null $ profileGroups p ] ++
  [ P.SectionTcpRelays . Nodes $ profileTcpRelays p
  , P.SectionPathNodes . Nodes $ profilePathNodes p
  , P.SectionConferences . PC.Conferences $ profileConferences p
  ] ++
  memorySections (map snd $ profileGroups p)
  where
    keys = profileKeys p
    savedFriend f = PF.Friend
      { PF.status        = if isJust (sfRequest f) then friendAdded else friendConfirmed
      , PF.publicKey     = sfPublicKey f
      , PF.friendRequest = maybe BS.empty snd (sfRequest f)
      , PF.name          = sfName f
      , PF.statusMessage = sfStatusMessage f
      , PF.userStatus    = fromIntegral . fromEnum $ sfStatus f
      , PF.nospam        = maybe 0 (either (const 0) (\(_, _, w) -> w) . runGetOrFail getWord32be . LBS.fromStrict . fst) (sfRequest f)
      , PF.lastSeenTime  = sfLastSeen f
      }

memorySections :: [PG.Memory] -> [P.Section]
memorySections memories =
  [ P.SectionGroupMemory (PG.Memories kept) | not (null kept) ] ++
  [ P.SectionGroupMembers (PG.AllMembers members) | not (null members) ]
  where
    kept = [ m | m <- memories, m { PG.memoryMembers = [] } /= PG.noMemory (PG.memoryGroup m) ]
    members = [ PG.Members (PG.memoryGroup m) (PG.memoryMembers m) | m <- memories, not (null (PG.memoryMembers m)) ]

-- | Save a single group as a profile. There is nothing else in this profile, not
-- even keys.
groupToSaveData :: (PG.Group, PG.Memory) -> P.SaveData
groupToSaveData (group, memory) =
  P.SaveData $ P.SectionGroups (PG.Groups [group]) : memorySections [memory] ++ [P.SectionEOF]

-- | Get all groups with the memory of each.
groupsFromSaveData :: P.SaveData -> [(PG.Group, PG.Memory)]
groupsFromSaveData (P.SaveData sections) =
  [ (g, memory { PG.memoryMembers = maybe [] PG.membersKeys (find ((== gid) . PG.membersGroup) members) })
  | P.SectionGroups (PG.Groups gs) <- sections, g <- gs
  , let gid = PG.groupId g
        memory = fromMaybe (PG.noMemory gid) (find ((== gid) . PG.memoryGroup) memories) ]
  where
    memories = concat [ ms | P.SectionGroupMemory (PG.Memories ms) <- sections ]
    members = concat [ ms | P.SectionGroupMembers (PG.AllMembers ms) <- sections ]

-- | 'Nothing' if it has no keys.
fromSaveData :: P.SaveData -> Maybe Profile
fromSaveData saved@(P.SaveData sections) = do
  P.NospamKeys nospam pk sk <- foldr (\s r -> case s of P.SectionNospamKeys k -> Just k; _ -> r) Nothing sections
  -- As toxcore does, refuse keys that don't belong together.
  guard $ KeyPair.publicKey (KeyPair.fromSecretKey sk) == pk
  return Profile
    { profileKeys          = KeyPair sk pk
    , profileNospam        = nospam
    , profileName          = BS.take Messenger.maxNameLength $ BS.concat [ LBS.toStrict b | P.SectionName (Bytes b) <- sections ]
    , profileStatusMessage = BS.take Messenger.maxStatusMessageLength $ BS.concat [ LBS.toStrict b | P.SectionStatusMessage (Bytes b) <- sections ]
    , profileStatus        = last (Messenger.Online : [ toStatus s | P.SectionStatus s <- sections ])
    , profileFriends       = concat [ map loadFriend (filter ((/= 0) . PF.status) fs) | P.SectionFriends (P.Friends fs) <- sections ]
    , profileDhtNodes      = concat [ ns | P.SectionDHT (DHT ds) <- sections, DhtSectionNodes (Nodes ns) <- ds ]
    , profileTcpRelays     = concat [ ns | P.SectionTcpRelays (Nodes ns) <- sections ]
    , profilePathNodes     = concat [ ns | P.SectionPathNodes (Nodes ns) <- sections ]
    , profileConferences   = concat [ cs | P.SectionConferences (PC.Conferences cs) <- sections ]
    , profileGroups        = groupsFromSaveData saved
    }
  where
    toStatus s
      | fromIntegral s <= fromEnum (maxBound :: Messenger.UserStatus) = toEnum (fromIntegral s)
      | otherwise = Messenger.Online
    loadFriend f = SavedFriend
      { sfPublicKey     = PF.publicKey f
      , sfRequest       = if PF.status f >= friendConfirmed then Nothing
                          else Just (LBS.toStrict . runPut . putWord32be $ PF.nospam f, BS.take Messenger.maxFriendRequestLength (PF.friendRequest f))
      , sfName          = BS.take Messenger.maxNameLength (PF.name f)
      , sfStatusMessage = BS.take Messenger.maxStatusMessageLength (PF.statusMessage f)
      , sfStatus        = toStatus (PF.userStatus f)
      , sfLastSeen      = PF.lastSeenTime f
      }
