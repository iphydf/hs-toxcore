{-# LANGUAGE StrictData #-}
-- | How big some state that others can grow is, next to how big it may get.
-- Each layer tells the sizes of its own state.
module Tox.Core.Size
  ( Size (..)
  , evaluated
  , overLimit
  ) where

import           Data.Text (Text)

-- | The limit is 'Nothing' when only we make it grow, like by adding friends.
data Size = Size
  { sizeName  :: Text
  , sizeCount :: Int
  , sizeLimit :: Maybe Int
  } deriving (Eq, Show)

-- | Evaluate each size and its limit. Otherwise a list that a client stores
-- would keep the state it was read from alive.
evaluated :: [Size] -> [Size]
evaluated sizes = foldr (\s rest -> maybe () (`seq` ()) (sizeLimit s) `seq` rest) () sizes `seq` sizes

overLimit :: Size -> Bool
overLimit s = maybe False (sizeCount s >) (sizeLimit s)
