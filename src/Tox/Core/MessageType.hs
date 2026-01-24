-- | Normal and action messages, for friends, conferences and groups.
module Tox.Core.MessageType (MessageType (..)) where

data MessageType = MessageNormal | MessageAction
  deriving (Eq, Show)
