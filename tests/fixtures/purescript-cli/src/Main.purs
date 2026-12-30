module Main where

data Unit = Unit

foreign import log :: String -> Unit

main :: Unit
main = log "hello from purescript fixture"
