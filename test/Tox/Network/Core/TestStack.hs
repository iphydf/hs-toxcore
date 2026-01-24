{-# LANGUAGE LambdaCase #-}
-- | Pure test monad stack for networked code providing keys, fixed clock,
-- seeded RNG, silent logging, state and captured packets.
module Tox.Network.Core.TestStack
    ( TestStack
    , runTestStack
    , runTestStackWith
    ) where

import           Control.Monad.Random       (RandT, evalRandT)
import           Control.Monad.State        (StateT, runStateT)
import           Data.Functor.Identity      (Identity (..))
import           Data.Word                  (Word8)
import           System.Random              (RandomGen (..), StdGen, mkStdGen)

import           Tox.Core.Log               (NoLog, runNoLog)
import           Tox.Core.Time              (Timestamp)
import           Tox.Crypto.Core.Keyed      (KeyedT, emptyKeyRing, evalKeyedT)
import           Tox.Network.Core.Networked (NetworkAction, NetworkLogged,
                                             runNetworkLogged)
import           Tox.Network.Core.TimedT    (TimedT, runTimedT)

data Randomness
  = Seeded StdGen
  | Always Word8

instance RandomGen Randomness where
  genWord32 = \case
    Seeded g    -> Seeded <$> genWord32 g
    Always byte -> (fromIntegral byte * 0x01010101, Always byte)
  genWord64 = \case
    Seeded g    -> Seeded <$> genWord64 g
    Always byte -> (fromIntegral byte * 0x0101010101010101, Always byte)
  split = \case
    Seeded g    -> let (a, b) = split g in (Seeded a, Seeded b)
    Always byte -> (Always byte, Always byte)

type TestStack s = KeyedT (TimedT (RandT Randomness (NoLog (StateT s (NetworkLogged Identity)))))

runTestStack :: Int -> Timestamp -> s -> TestStack s a -> (a, s, [NetworkAction])
runTestStack = runStack . Seeded . mkStdGen

-- | Like 'runTestStack', but all random bytes are this one.
runTestStackWith :: Word8 -> Timestamp -> s -> TestStack s a -> (a, s, [NetworkAction])
runTestStackWith = runStack . Always

runStack :: Randomness -> Timestamp -> s -> TestStack s a -> (a, s, [NetworkAction])
runStack randomness now s m =
  let ((a, s'), actions) = runIdentity . runNetworkLogged . (`runStateT` s) . runNoLog
        . (`evalRandT` randomness) . (`runTimedT` now) $ evalKeyedT m emptyKeyRing
  in (a, s', actions)
