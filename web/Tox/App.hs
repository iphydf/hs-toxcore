{-# OPTIONS_GHC -Wno-orphans #-}
{-# LANGUAGE DataKinds             #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE PolyKinds             #-}
{-# LANGUAGE TypeFamilies          #-}
{-# LANGUAGE TypeOperators         #-}
module Tox.App (app) where

import           Control.Exception                   (Exception, catch, throwIO)
import           Control.Monad                       (when, (>=>))
import           Control.Monad.IO.Class              (liftIO)
import qualified Data.Binary                         as Binary
import qualified Data.ByteString                     as BS
import           Data.ByteString.Lazy                (ByteString)
import           Data.IORef                          (atomicModifyIORef',
                                                      newIORef)
import           Data.Maybe                          (fromMaybe)
import qualified Data.MessagePack                    as MessagePack
import qualified Network.Wai                         as Wai
import           Servant
import           Servant.Server.Internal.ServerError (responseServerError)
import           Test.QuickCheck.Arbitrary (arbitrary)
import qualified Test.QuickCheck.Gen       as Gen
import           Text.Groom                (groom)
import           Text.Read                 (readEither)

import           Tox.Persistence           (SaveData)


instance MimeRender OctetStream SaveData where
    mimeRender p = mimeRender p . Binary.encode

instance MimeUnrender OctetStream SaveData where
    mimeUnrender _ bytes =
        case Binary.decodeOrFail bytes of
          Left (_, _, err) -> Left err
          Right (_, _, ok) -> Right ok

instance MimeRender PlainText SaveData where
    mimeRender p = mimeRender p . groom

instance MimeUnrender PlainText SaveData where
    mimeUnrender p = mimeUnrender p >=> readEither


-- API specification
type ToxcoreApi =
       -- Link to the source code repository, to comply with AGPL.
       "source" :> Get '[PlainText] String
       -- Get a random binary savedata.
  :<|> "random" :> QueryParam "size" Int :> Get '[OctetStream] SaveData
       -- Parse a binary string as savedata and output in human-readable form.
  :<|> "parse" :> ReqBody '[OctetStream] SaveData :> Post '[PlainText] SaveData
       -- Serialise a human readable savedata back to binary.
  :<|> "to-save" :> ReqBody '[PlainText] SaveData :> Post '[OctetStream] SaveData
       -- Serialise a human readable savedata to msgpack.
  :<|> "to-msgpack" :> ReqBody '[PlainText] SaveData :> Post '[OctetStream] ByteString

toxcoreApi :: Proxy ToxcoreApi
toxcoreApi = Proxy

-- Server-side handlers.
--
-- There's one handler per endpoint, which, just like in the type
-- that represents the API, are glued together using :<|>.
--
-- Each handler runs in the 'Handler' monad.
server :: Server ToxcoreApi
server =
         sourceH
    :<|> randomH
    :<|> parseH
    :<|> toSaveH
    :<|> toMsgpackH
  where
    sourceH = return "https://github.com/TokTok/hs-toxcore\n"

    randomH :: Maybe Int -> Handler SaveData
    randomH size = do
        let n = fromMaybe 30 size
        when (n < 0 || n > maxRandomSize) $ throwError err400
        liftIO $ Gen.generate $ Gen.resize n arbitrary
    parseH = return
    toSaveH = return
    toMsgpackH = return . MessagePack.pack

maxRandomSize, maxBodyBytes :: Int
maxRandomSize = 100
maxBodyBytes  = 1048576

data BodyTooLarge = BodyTooLarge
    deriving (Show)

instance Exception BodyTooLarge

limitBody :: Wai.Middleware
limitBody inner req sendResponse = case Wai.requestBodyLength req of
    Wai.KnownLength len | len > fromIntegral maxBodyBytes ->
        sendResponse (responseServerError err413)
    _ -> do
        seen <- newIORef (0 :: Int)
        let readChunk = do
                chunk <- Wai.getRequestBodyChunk req
                let n = BS.length chunk
                tooBig <- atomicModifyIORef' seen $ \s ->
                    if n > maxBodyBytes - s then (s, True) else (s + n, False)
                when tooBig $ throwIO BodyTooLarge
                return chunk
        inner (Wai.setRequestBodyChunks readChunk req) sendResponse
            `catch` \BodyTooLarge -> sendResponse (responseServerError err413)

-- Turn the server into a WAI app. 'serve' is provided by servant,
-- more precisely by the Servant.Server module.
app :: Application
app = limitBody $ serve toxcoreApi server
