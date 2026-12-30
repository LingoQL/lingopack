module Main where
open import Agda.Builtin.IO
open import Agda.Builtin.String
open import Agda.Builtin.Unit
postulate putStrLn : String -> IO ⊤
{-# FOREIGN GHC import qualified Data.Text.IO as TIO #-}
{-# COMPILE GHC putStrLn = TIO.putStrLn #-}
main : IO ⊤
main = putStrLn "hello from agda fixture"
