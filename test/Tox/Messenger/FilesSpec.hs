{-# LANGUAGE LambdaCase        #-}
{-# LANGUAGE OverloadedStrings #-}
module Tox.Messenger.FilesSpec (spec) where

import           Control.Monad           (forM_, void, when)
import           Data.ByteString         (ByteString)
import qualified Data.ByteString         as BS
import           Data.Either             (isRight)
import           Data.List               (foldl')
import           Data.Word               (Word64, Word8)
import           Test.Hspec
import           Test.QuickCheck

import           Tox.Application.Friends
import           Tox.Application.Node    (Event (..))
import           Tox.Application.State   (App)
import qualified Tox.Core.Time           as Time
import qualified Tox.Messenger           as Messenger
import           Tox.Messenger           (FileControl (..), FileError (..),
                                          FileRef (..))
import           Tox.Simulator

contents :: Int -> ByteString
contents size = BS.pack (take size (cycle [0 .. 250]))

-- | Send a file request from Alice to Bob.
offered :: Word64 -> Sim -> Sim
offered size = snd . offer size

offer :: Word64 -> Sim -> (Either FileError Word8, Sim)
offer size sim = runFor 0 <$> doing alice (Messenger.sendFile (realKey bob sim) 1 size fileId "name") sim

fileId :: ByteString
fileId = BS.pack [1 .. 32]

-- | Send requested chunks and accept incoming files. Seek first if the start
-- position isn't 0.
clients :: ByteString -> Word64 -> a -> Event -> App ()
clients file start _ = \case
  FileChunkRequest pk n position size | size > 0 ->
    void $ Messenger.sendFileChunk pk n position (BS.take size (BS.drop (fromIntegral position) file))
  FileReceive pk n _ _ _ _ -> do
    when (start > 0) . void $ Messenger.seekFile pk n start
    void $ Messenger.controlFile pk (Incoming n) FileResume
  _ -> pure ()

-- | Get the file chunks received by Bob.
arrived :: Sim -> Sim -> [(Word64, ByteString)]
arrived before sim = [ (position, bytes) | FileReceiveChunk _ _ position bytes <- said bob before sim ]

spec :: Spec
spec = describe "File transfers" $ do
  let online = friends (Link (Time.milliseconds 20) 0 0)

  it "bring all of the file from where the receiver wants it, whatever its size" . withMaxSuccess 30 $
    forAll (oneof [elements [0, 1, 1370, 1371, 1372, 2742], choose (0, 6000)]) $ \size ->
    forAll (oneof [pure 0, choose (0, max 0 (size - 1))]) $ \start ->
      let before = friends (Link (Time.milliseconds 20) (Time.milliseconds 5) 0.1)
          file = contents size
          sim = answering (clients file (fromIntegral start)) (Time.seconds 10) (offered (fromIntegral size) before)
          chunks = arrived before sim
          wanted = BS.drop start file
      in ( [ (kind, size', ident, name) | FileReceive _ 0 kind size' ident name <- said bob before sim ]
         , BS.concat (map snd chunks)
         , [ position | (position, bytes) <- chunks, not (BS.null bytes) ]
         , [ position | (position, bytes) <- chunks, BS.null bytes ]
         , [ position | FileChunkRequest _ _ position 0 <- said alice before sim ] )
         === ([(1, fromIntegral size, fileId, "name")], wanted, map fromIntegral [start, start + 1371 .. size - 1], [fromIntegral size], [fromIntegral size])

  it "wait while either friend pauses them" $
    forM_ [(alice, bob), (bob, alice)] $ \(pauser, other) -> do
      let size = 300000
          file = contents size
          client = clients file 0
          own n = if pauser == alice then Outgoing n else Incoming n
          theirs n = if pauser == alice then Incoming n else Outgoing n
          begun = answering client (Time.milliseconds 200) (offered (fromIntegral size) online)
          (paused, held) = doing pauser (Messenger.controlFile (realKey other begun) (own 0) FilePause) begun
          still = answering client (Time.seconds 2) held
          (wrong, _) = doing other (Messenger.controlFile (realKey pauser still) (theirs 0) FileResume) still
          later = answering client (Time.seconds 10) still
          (resumed, going) = doing pauser (Messenger.controlFile (realKey other later) (own 0) FileResume) later
          done = answering client (Time.seconds 10) going
      (paused, wrong, resumed) `shouldBe` (Right (), Left FileBadState, Right ())
      arrived online begun `shouldNotBe` []
      arrived still later `shouldBe` []
      [ c | FileControlChanged _ _ c <- said other begun done ] `shouldBe` [FilePause, FileResume]
      BS.concat (map snd (arrived online done)) == file `shouldBe` True

  -- Alice has no data for the first file yet, like for a stream.
  it "don't wait for another file that has no data" $ do
    let patient a = \case
          FileChunkRequest _ 0 _ _ -> pure ()
          event                    -> clients (contents 3000) 0 a event
        waiting = answering patient (Time.seconds 5) (offered 200000000 online)
        sim = answering patient (Time.seconds 5) (offered 3000 waiting)
    BS.concat [ bytes | FileReceiveChunk _ 1 _ bytes <- said bob waiting sim ] `shouldBe` contents 3000

  it "end for both when either cancels" $
    forM_ [(alice, bob), (bob, alice)] $ \(canceller, other) -> do
      let own n = if canceller == alice then Outgoing n else Incoming n
          theirs n = if canceller == alice then Incoming n else Outgoing n
          begun = runFor (Time.seconds 1) (offered 5000 online)
          (cancelled, sim) = runFor (Time.seconds 1) <$> doing canceller (Messenger.controlFile (realKey other begun) (own 0) FileCancel) begun
          late = fst (doing other (Messenger.controlFile (realKey canceller sim) (theirs 0) FileCancel) sim)
      (cancelled, late) `shouldBe` (Right (), Left FileNotFound)
      [ (r, c) | FileControlChanged _ r c <- said other begun sim ] `shouldBe` [(theirs 0, FileCancel)]

  it "end when the friend goes offline" $ do
    let begun = runFor (Time.seconds 1) (offered 5000 online)
        gone = runFor (Time.seconds 60) (setDown bob True begun)
        back = runFor (Time.seconds 60) (setDown bob False gone)
        (accept, _) = doing bob (Messenger.controlFile (realKey alice back) (Incoming 0) FileResume) back
    (accept, fst (offer 5 back)) `shouldBe` (Left FileNotFound, Right 1)

  it "free their number when they end, but don't reuse it right away" $ do
    let cancelled n sim = runFor 0 . snd $ doing alice (Messenger.controlFile (realKey bob sim) (Outgoing n) FileCancel) sim
        after count = foldl' (\sim n -> cancelled n (offered 1 sim)) online (take count [0 ..])
    map (fst . offer 1 . after) [0, 1, 255, 256] `shouldBe` map Right [0, 1, 255, 0]

  it "take only what fits them" $ do
    let begun = runFor (Time.seconds 1) (offered 3000 online)
        pk = realKey bob begun
        ask a act sim = fst (doing a act sim)
        chunk position size = Messenger.sendFileChunk pk 0 position (BS.replicate size 1)
        accepted = runFor (Time.seconds 1) . snd $ doing bob (Messenger.controlFile (realKey alice begun) (Incoming 0) FileResume) begun
        sent = runFor 0 . snd $ doing alice (chunk 0 1371) accepted
    ask alice (chunk 0 1371) begun `shouldBe` Left FileBadState
    ask alice (Messenger.controlFile pk (Outgoing 0) FileResume) begun `shouldBe` Left FileBadState
    ask alice (Messenger.controlFile pk (Outgoing 0) FilePause) begun `shouldBe` Left FileBadState
    ask bob (Messenger.seekFile (realKey alice begun) 0 3000) begun `shouldBe` Left FileBadState
    ask bob (Messenger.seekFile (realKey alice begun) 0 2999) begun `shouldBe` Right ()
    ask bob (Messenger.seekFile (realKey alice begun) 0 1) accepted `shouldBe` Left FileBadState
    ask alice (Messenger.controlFile pk (Outgoing 1) FileCancel) begun `shouldBe` Left FileNotFound
    map (\(p, n) -> ask alice (chunk p n) accepted) [(1, 1371), (0, 1372), (0, 100)] `shouldBe` replicate 3 (Left FileBadChunk)
    ask alice (chunk 0 1371) accepted `shouldBe` Right ()
    map (\(p, n) -> ask alice (chunk p n) sent) [(0, 1371), (1371, 1371)] `shouldBe` [Left FileBadChunk, Right ()]
    ask alice (Messenger.sendFile pk 0 1 fileId (BS.replicate 256 65)) online `shouldBe` Left FileNameTooLong
    ask alice (Messenger.sendFile pk 0 1 fileId (BS.replicate 255 65)) online `shouldSatisfy` isRight

  it "ignore a friend that breaks their rules" $ do
    let word n = BS.pack [0, 0, 0, 0, 0, 0, 0, n]
        request n size name = BS.pack [0x50, n, 0, 0, 0, 0] <> word size <> fileId <> name
        second = Time.seconds 1
        accepted = answering (clients "" 0) second (offered 3 online)
        offers raw = length [ () | FileReceive {} <- said bob online (runFor second (packets alice bob raw online)) ]
    -- Send too much data and then more after the end.
    map snd (arrived online (runFor second (packets alice bob ["\x52\0abcdef", "\x52\0gh"] accepted))) `shouldBe` ["abc", ""]
    offers [request 0 3 "", request 0 4 "", request 1 4 (BS.replicate 255 65), request 2 4 (BS.replicate 256 65), BS.take 45 (request 3 4 "")] `shouldBe` 2
    -- Seek past the end and pause before accepting.
    let begun = runFor (Time.seconds 1) (offered 3000 online)
        after raw = said alice begun (runFor second (packets bob alice raw begun))
        asked raw = [ position | FileChunkRequest _ 0 position _ <- after raw ]
        accept = "\x51\1\0\0"
    map (asked . (: [accept])) ["\x51\1\0\3" <> word 100, "\x51\1\0\3" <> BS.pack [0, 0, 0, 0, 0, 0, 11, 184], "\x51\1\0\3"]
      `shouldBe` [[100, 1471, 2842], [0, 1371, 2742], [0, 1371, 2742]]
    [ c | FileControlChanged _ _ c <- after ["\x51\1\0\1", accept, accept, "\x51\1\0\1", "\x51\1\0\1", "\x51\1\7\0"] ] `shouldBe` [FileResume, FilePause]

  it "have 256 numbers for each friend" $ do
    let many = foldl' (\sim _ -> offered 1 sim) online [1 .. 256 :: Int]
    fst (offer 1 many) `shouldBe` Left FileTooMany
    length [ () | FileReceive {} <- said bob online (runFor (Time.seconds 5) many) ] `shouldBe` 256
