# Language compatibility — v0.0.1

Evidence host: macOS arm64, real `sandbox-exec` backend. Harness: `tests/run_e2e.py` using the release CLI; raw results: [`e2e-evidence.json`](e2e-evidence.json); verification overlay: [`../tests/verified.json`](../tests/verified.json).

## End-to-end result: 97/97 fixtures passed

Each fixture was built in a fresh temporary cache/state/signing-key sandbox, verified with `lingopack verify`, and a representative artifact was executed. All 97 fixtures passed build + verification + runtime smoke on macOS arm64.

| Fixture | Language/scenario | Record(s) marked integration-tested after pass |
|---------|-------------------|-----------------------------------------------|
| ada-cli | ada | `ada` |
| agda-cli | agda | `agda` |
| assembly-cli | assembly | `assembly` |
| autotools-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| bash-cli | bash | `bash` |
| bazel-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| buck2-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| bun-cli | bun | `bun` |
| c-cli | c | `c` |
| cairo-cli | cairo | `cairo` |
| clojure-cli | clojure | `clojure` |
| cmake-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| cobol-cli | cobol | `cobol` |
| common-lisp-cli | common-lisp | `common-lisp` |
| cpp-cli | cpp | `cpp` |
| crystal-cli | crystal | `crystal` |
| custom-build | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| dart-cli | dart | `dart` |
| delphi-cli | delphi | `delphi` |
| deno-cli | deno | `deno` |
| dlang-cli | dlang | `dlang` |
| dotnet-cli | csharp, dotnet | `csharp`, `dotnet` |
| elixir-cli | elixir | `elixir` |
| elm-cli | elm | `elm` |
| fish-cli | fish | `fish` |
| flutter-site | flutter | `flutter` |
| fortran-cli | fortran | `fortran` |
| fsharp-cli | fsharp | `fsharp` |
| gleam-cli | gleam | `gleam` |
| go-cli | go | `go` |
| godot-cli | gdscript | `gdscript` |
| groovy-cli | groovy | `groovy` |
| haskell-cli | haskell | `haskell` |
| haxe-cli | haxe | `haxe` |
| hugo-site | hugo | `hugo` |
| idris2-cli | idris | `idris` |
| java-cli | java | `java` |
| jekyll-site | jekyll | `jekyll` |
| julia-cli | julia | `julia` |
| just-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| kotlin-cli | kotlin | `kotlin` |
| lage-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| lean-cli | lean | `lean` |
| lerna-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| lua-cli | lua | `lua` |
| lunatic-cli | lunatic | `lunatic` |
| make-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| make-c | c | `c` |
| meson-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| move-cli | move | `move` |
| multi-service | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| nim-cli | nim | `nim` |
| ninja-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| node-cli | javascript, nodejs | `javascript`, `nodejs` |
| nx-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| objective-c-cli | objective-c | `objective-c` |
| ocaml-cli | ocaml | `ocaml` |
| opencl-cli | opencl | `opencl` |
| pants-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| pascal-cli | pascal | `pascal` |
| perl-cli | perl | `perl` |
| php-cli | php | `php` |
| please-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| powershell-cli | powershell | `powershell` |
| prolog-cli | prolog | `prolog` |
| purescript-cli | purescript | `purescript` |
| python-cli | python | `python` |
| r-cli | r | `r` |
| racket-cli | racket | `racket` |
| reasonml-cli | reasonml | `reasonml` |
| rescript-cli | rescript | `rescript` |
| ruby-cli | ruby | `ruby` |
| rush-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| rust-cli | rust | `rust` |
| scala-cli | scala | `scala` |
| scheme-cli | scheme | `scheme` |
| scons-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| shell-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| shell-cli | shell | `shell` |
| smalltalk-cli | smalltalk | `smalltalk` |
| solidity-cli | solidity | `solidity` |
| static-site | html, css | `html`, `css` |
| staticfile-site | staticfile | `staticfile` |
| swift-cli | swift | `swift` |
| systemverilog-cli | systemverilog | `systemverilog` |
| task-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| tcl-cli | tcl | `tcl` |
| turborepo-build-system | custom build / orchestration fixture | — (custom/build-system/multi-service fixture) |
| typescript-cli | typescript | `typescript` |
| vbnet-cli | vbnet | `vbnet` |
| verilog-cli | verilog | `verilog` |
| vhdl-cli | vhdl | `vhdl` |
| vyper-cli | vyper | `vyper` |
| wasm-cli | wasm, wasi | `wasm`, `wasi` |
| zig-cc-cli | zig-cc | `zig-cc` |
| zig-cli | zig | `zig` |
| zsh-cli | zsh | `zsh` |

Total catalog records marked `integration-tested`: **80 of 81**.

## What is not covered by a dedicated passing fixture

- **CUDA** — requires an NVIDIA GPU and `nvcc`; this host has no GPU. The OpenCL fixture only validates kernel syntax.
- **Build-system adapters Nix and Earthly** — not verified end-to-end. Nix cannot be installed without root on this host (/nix missing, read-only root, sudo requires a password, official installer rejects --no-daemon on macOS); Earthly is rejected at plan time by design because it requires a container-runtime socket. `tests/adapter_blockers.py` records both fail-closed blockers. Buck2, Pants and Rush now have passing E2E fixtures (18 build-system adapters total).

## Additional toolchains installed for this evidence run

GNAT 16.1.0 (Alire toolchain), GHDL 6.1.0 (LLVM JIT), Vyper 0.4.3, Lean 4.37.1 (`lake 5.0.0`), Sui Move CLI 1.86.1, Lunatic 0.13.2, PureScript `purs` 0.15.17, Zig 0.17.1, CMake 4.5.2, Meson 1.13.1, Ninja 1.13.2, Bazel 9.4.0, SCons 4.11.1, Task 3.55.0, Just 1.60.0, Please 17.37.1, plus Turborepo/Nx/Lerna/Lage fetched via `npx`, Buck2 2026-12-29, Pants 2.33.0 and Rush 5.183.0.

## Live toolchain downloads (macOS arm64)

| Requested | Result | Archive SHA-256 |
|-----------|--------|-----------------|
| `node@22` | Installed Node.js 22.24.0 | `3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b` |
| `go@latest` | Installed Go 1.27.5 | `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0` |
| `go@1.22` | Clean failure: no matching release in current go.dev index | — |

A Node build using the verified store instead of system Node succeeded with the same artifact digest. Go fixture built with the verified store.
