module Main exposing (main)
import Platform
main = Platform.worker { init = \() -> ( 0, Cmd.none ), update = \_ m -> ( m, Cmd.none ), subscriptions = \_ -> Sub.none }
