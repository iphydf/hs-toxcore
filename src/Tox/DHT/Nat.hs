{-# LANGUAGE FlexibleContexts  #-}
{-# LANGUAGE MultiWayIf        #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData        #-}
-- | Contact searched nodes through nearby DHT nodes and perform NAT hole
-- punching matching toxcore.
module Tox.DHT.Nat
    ( friendAddresses
    , routeToFriend
    , dhtRequest
    , handleNatPing
    , nextDue
    , runDue
    , packetIdNatPing
    ) where

import           Control.Applicative                ((<|>))
import           Control.Monad                      (forM_, unless, void, when)
import qualified Data.Binary                        as Binary
import           Data.Binary.Put                    (putWord64le, runPut)
import qualified Data.ByteString                    as BS
import qualified Data.ByteString.Lazy               as LBS
import           Data.List                          (sortOn)
import qualified Data.Map                           as Map
import           Data.Maybe                         (isJust, isNothing,
                                                     maybeToList)
import           Data.Ord                           (Down (..))
import           Data.Text                          (pack)
import           Data.Word                          (Word16, Word32, Word8)

import           Tox.Core.Log                       (logDebug)
import qualified Tox.Core.Schedule                  as Schedule
import qualified Tox.Core.Time                      as Time
import           Tox.Core.Time                      (TimeDiff, Timestamp)
import           Tox.Core.Timed                     (Timed (..))
import           Tox.Crypto.Core.Box                (PlainText (..))
import qualified Tox.Crypto.Core.Key                as Key
import           Tox.Crypto.Core.Key                (PublicKey)
import qualified Tox.Crypto.Core.MonadRandomBytes   as MonadRandomBytes
import           Tox.Crypto.Core.MonadRandomBytes   (randomNonce, randomWord64)
import qualified Tox.DHT.ClientList                 as ClientList
import qualified Tox.DHT.DhtPacket                  as DhtPacket
import           Tox.DHT.DhtRequestPacket           (DhtRequestPacket (..))
import qualified Tox.DHT.DhtState                   as DhtState
import           Tox.DHT.DhtState                   (DhtSearchEntry (..),
                                                     NatState (..))
import           Tox.DHT.Operation                  (DhtNodeMonad, getDht,
                                                     modifyDht, sendPingRequest)
import           Tox.Network.Core.HostAddress       (HostAddress)
import           Tox.Network.Core.Networked         (Networked (..))
import           Tox.Network.Core.NodeInfo          (NodeInfo (..))
import           Tox.Network.Core.Packet            (Packet (..),
                                                     RawPayload (..))
import qualified Tox.Network.Core.PacketKind        as PacketKind
import           Tox.Network.Core.PortNumber        (PortNumber (..))
import           Tox.Network.Core.SocketAddress     (SocketAddress (..))
import           Tox.Network.Core.TransportProtocol (TransportProtocol (..))

packetIdNatPing, natPingRequest, natPingResponse :: Word8
packetIdNatPing = 0xfe
natPingRequest  = 0
natPingResponse = 1

maxFriendClients, maxPunchingPorts, maxNormalPunchingTries :: Int
maxFriendClients       = 8
maxPunchingPorts       = 48
maxNormalPunchingTries = 5

-- | A report from a node of the address of a searched node stays good this
-- long.
badNodeTimeout :: TimeDiff
badNodeTimeout = Time.seconds 122

punchInterval :: TimeDiff
punchInterval = Time.seconds 3

-- | RFC 4787 NAT mappings last at least this long. Faster retries after
-- repeated punch failures add little value.
maxPunchWait :: TimeDiff
maxPunchWait = Time.seconds 120

-- | Between rounds: the interval for the first few, which is when cone NATs
-- let us through, then twice as long each round, up to 'maxPunchWait'.
punchWait :: NatState -> TimeDiff
punchWait nat
  | natTries nat < maxNormalPunchingTries = punchInterval
  | otherwise = min maxPunchWait (punchInterval * 2 ^ min 8 (natTries nat - maxNormalPunchingTries + 1))

-- | True if @d@ hasn't passed yet. A job due at exactly that time sees it as
-- passed.
within :: Timestamp -> TimeDiff -> Maybe Timestamp -> Bool
within now d = maybe False (\t -> now < Time.addTime t d)

-- | Nodes close to the searched node, and where they say it is. 'Nothing' if it
-- answered us itself lately, because then we can reach it ourselves.
reports :: Timestamp -> DhtSearchEntry -> Maybe [(NodeInfo, SocketAddress)]
reports now e
  | within now badNodeTimeout (searchSeen e) = Nothing
  | otherwise = Just (reported now e)

reported :: Timestamp -> DhtSearchEntry -> [(NodeInfo, SocketAddress)]
reported now e =
  [ (client, addr)
  | client <- ClientList.nodeInfos (searchClientList e)
  , Just (addr, t) <- [Map.lookup (publicKey client) (searchReturned e)]
  , within now badNodeTimeout (Just t)
  ]

friendAddresses :: Timestamp -> DhtSearchEntry -> Maybe [SocketAddress]
friendAddresses now e = map snd <$> reports now e

-- | Send a packet to a searched node through the nodes that say they know it. If
-- we can reach the node, send it directly. Returns the number of nodes we sent it
-- to.
routeToFriend :: DhtNodeMonad m => PublicKey -> Packet RawPayload -> m Int
routeToFriend pk packet = do
  now <- askTime
  dht <- getDht
  let to = case reports now <$> Map.lookup pk (DhtState.dhtSearchList dht) of
        Just (Just rs) | length rs >= maxFriendClients `div` 4 -> map fst rs
        Just Nothing -> maybeToList (DhtState.findNode pk dht)
        _            -> []
  mapM_ (`sendPacket` packet) to
  return $ length to

-- | Send a packet through 1 random node that knows the searched node.
routeOneToFriend :: DhtNodeMonad m => PublicKey -> Packet RawPayload -> m ()
routeOneToFriend pk packet = do
  now <- askTime
  entry <- Map.lookup pk . DhtState.dhtSearchList <$> getDht
  case maybe [] (map fst . reported now) entry of
    [] -> return ()
    rs -> do
      i <- MonadRandomBytes.randomInt (length rs)
      sendPacket (rs !! i) packet

-- | Forward an encrypted DHT request towards @to@.
dhtRequest :: DhtNodeMonad m => PublicKey -> BS.ByteString -> m (Maybe (Packet RawPayload))
dhtRequest to plain = do
  keyPair <- DhtState.dhtKeyPair <$> getDht
  nonce <- randomNonce
  fmap (Packet PacketKind.Crypto . RawPayload . LBS.toStrict . Binary.encode . DhtRequestPacket to)
    <$> DhtPacket.encryptKeyed keyPair to nonce (PlainText plain)

natPing :: Word8 -> BS.ByteString -> BS.ByteString
natPing ty pingId = BS.pack [packetIdNatPing, ty] <> pingId

encodePingId :: NatState -> BS.ByteString
encodePingId = LBS.toStrict . runPut . putWord64le . natPingId

modifyNat :: DhtNodeMonad m => PublicKey -> (NatState -> NatState) -> m ()
modifyNat pk f = modifyDht $ \s -> s
  { DhtState.dhtSearchList = Map.adjust (\e -> e { searchNat = f (searchNat e) }) pk (DhtState.dhtSearchList s) }

-- | Send a round of NAT pings through the nodes that know the searched node. We
-- count the rounds, so the next one waits longer while they keep failing.
sendNatPing :: DhtNodeMonad m => Timestamp -> PublicKey -> NatState -> m ()
sendNatPing now pk nat = do
  pingId <- if isNothing (natPingSent nat) || natPingId nat == 0
    then max 1 <$> randomWord64
    else return (natPingId nat)
  mReq <- dhtRequest pk (natPing natPingRequest (encodePingId nat { natPingId = pingId }))
  forM_ mReq $ void . routeToFriend pk
  -- Record the attempt regardless of outcome.
  modifyNat pk $ \n -> n { natPingId = pingId, natPingSent = Just now, natTries = natTries n + 1 }

-- | Reply to NAT ping requests and punch on responses.
handleNatPing :: DhtNodeMonad m => PublicKey -> BS.ByteString -> m ()
handleNatPing from bytes = do
  entry <- Map.lookup from . DhtState.dhtSearchList <$> getDht
  forM_ entry $ \e -> case BS.unpack (BS.take 1 bytes) of
    [ty] | BS.length bytes == 9 -> do
      let pingId = BS.drop 1 bytes
      now <- askTime
      if | ty == natPingRequest -> do
             dhtRequest from (natPing natPingResponse pingId) >>= mapM_ (routeOneToFriend from)
             modifyNat from $ \n -> n { natPingRecv = Just now }
             -- The node is trying, so we try too, because hole punching needs
             -- both sides.
             when (isJust (friendAddresses now e) && not (within now punchInterval (natPingSent (searchNat e)))) $
               sendNatPing now from (searchNat e)
             reschedule from
         | ty == natPingResponse
         , let nat = searchNat e
         , isJust (natPingSent nat)
         , natPingId nat /= 0
         , Key.constantTimeEq pingId (encodePingId nat) -> do
             newId <- max 1 <$> randomWord64
             logDebug $ "NAT ping answered by " <> pack (show from)
             modifyNat from $ \n -> n { natPingId = newId, natPunching = True }
             reschedule from
         | otherwise -> return ()
    _ -> return ()

-- | When hole punching to the searched node is next due. If we can reach it
-- ourselves, that is once we no longer can.
natDue :: Timestamp -> DhtSearchEntry -> Maybe Timestamp
natDue now e
  | within now badNodeTimeout (searchSeen e) = (`Time.addTime` badNodeTimeout) <$> searchSeen e
  | length addrs < maxFriendClients `div` 2 = Nothing
  -- The node just answered, so it punches now, too. Only the pings get rarer.
  | otherwise = Just . minimum $ next (natPingSent nat) : [ maybe now (`Time.addTime` punchInterval) (natPunched nat) | punching ]
  where
    addrs = map snd (reported now e)
    nat = atHost (commonHost addrs) (searchNat e)
    next = maybe now (`Time.addTime` punchWait nat)
    punching = natPunching nat && within now (2 * punchInterval) (natPingRecv nat) && isJust (commonHost addrs)

-- | Count from the start if the node moved to another host.
atHost :: Maybe HostAddress -> NatState -> NatState
atHost host nat
  | isJust host && isJust (natHost nat) && host /= natHost nat = (fresh nat) { natHost = host }
  | otherwise = nat { natHost = host <|> natHost nat }

fresh :: NatState -> NatState
fresh nat = nat { natTries = 0, natPortIndex = 0, natLowPortIndex = 0 }

-- | Reschedule after anything that changes the entry of the searched node.
reschedule :: DhtNodeMonad m => PublicKey -> m ()
reschedule pk = do
  now <- askTime
  modifyDht $ \s -> s { DhtState.dhtNatJobs = maybe (Schedule.cancel pk) (`Schedule.at` pk)
    (natDue now =<< Map.lookup pk (DhtState.dhtSearchList s)) (DhtState.dhtNatJobs s) }

nextDue :: DhtState.DhtState -> Maybe Timestamp
nextDue = Schedule.next . DhtState.dhtNatJobs

-- | Send NAT pings to indirectly discovered search targets and punch holes
-- towards responding nodes.
runDue :: DhtNodeMonad m => m ()
runDue = do
  now <- askTime
  (due, waiting) <- Schedule.takeDue now . DhtState.dhtNatJobs <$> getDht
  modifyDht $ \s -> s { DhtState.dhtNatJobs = waiting }
  forM_ due $ \pk -> do
    getDht >>= mapM_ (natWork now pk) . Map.lookup pk . DhtState.dhtSearchList
    reschedule pk

natWork :: DhtNodeMonad m => Timestamp -> PublicKey -> DhtSearchEntry -> m ()
natWork now pk e = case friendAddresses now e of
  Just addrs | length addrs >= maxFriendClients `div` 2 -> do
    -- Rounds count from when it last answered us itself.
    let answered = maybe False (\seen -> maybe True (< seen) (natPingSent (searchNat e))) (searchSeen e)
    modifyNat pk $ atHost (commonHost addrs) . if answered then fresh else id
    nat <- maybe (searchNat e) searchNat . Map.lookup pk . DhtState.dhtSearchList <$> getDht
    unless (within now (punchWait nat) (natPingSent nat)) $ sendNatPing now pk nat
    when (natPunching nat && not (within now punchInterval (natPunched nat))
          && within now (2 * punchInterval) (natPingRecv nat)) $
      forM_ (commonHost addrs) $ \host -> do
        let ports = [ p | SocketAddress h (PortNumber p) <- addrs, h == host ]
            (targets, nat') = punchTargets ports nat
        logDebug $ "Punching holes to " <> pack (show pk) <> " at " <> pack (show host)
          <> " ports " <> pack (show targets)
        mapM_ (\port -> sendPingRequest $ NodeInfo UDP (SocketAddress host (PortNumber port)) pk) targets
        modifyNat pk $ \n -> nat' { natPingId = natPingId n, natPingSent = natPingSent n, natTries = natTries n, natPunched = Just now, natPunching = False }
  _ -> return ()

-- | Return the majority-reported host if at least half of reports agree.
commonHost :: [SocketAddress] -> Maybe HostAddress
commonHost addrs = case sortOn (Down . snd) counts of
  (host, n) : _ | n >= maxFriendClients `div` 2 -> Just host
  _                                             -> Nothing
  where
    hosts = [ h | SocketAddress h _ <- addrs ]
    counts = Map.toList $ Map.fromListWith (+) [ (h, 1 :: Int) | h <- hosts ]

-- | Return the exact port if all reports agree. Otherwise guess nearby ports
-- and add a sweep from port 1024 after several rounds.
punchTargets :: [Word16] -> NatState -> ([Word16], NatState)
punchTargets [] nat = ([], nat)
punchTargets ports@(first : _) nat = (normal ++ low, nat'')
  where
    numPorts = fromIntegral (length ports) :: Word32
    (normal, nat')
      | all (== first) ports = ([first], nat)
      | otherwise =
          ( [ guess (fromIntegral i + natPortIndex nat) | i <- [0 .. maxPunchingPorts - 1] ]
          , nat { natPortIndex = natPortIndex nat + fromIntegral maxPunchingPorts } )
    guess it =
      let delta = (if odd it then negate else id) (it `div` (2 * numPorts))
      in (ports !! fromIntegral ((it `div` 2) `mod` numPorts)) + fromIntegral delta
    (low, nat'')
      | natTries nat' > maxNormalPunchingTries =
          ( [ 1024 + fromIntegral (fromIntegral i + natLowPortIndex nat') | i <- [0 .. maxPunchingPorts - 1] ]
          , nat' { natLowPortIndex = natLowPortIndex nat' + fromIntegral (maxPunchingPorts `div` 2) } )
      | otherwise = ([], nat')
