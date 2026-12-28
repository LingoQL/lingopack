# Language and scenario compatibility report — v0.1.0

Evidence host: macOS 26 arm64. Harness: `tests/run_e2e.py` with the release CLI.
Every run used a fresh temporary cache, state directory, and signing key; each
fixture was built in the real Seatbelt sandbox, verified independently with
`lingopack verify`, and representative artifacts were executed. Raw data:
[`e2e-evidence.json`](e2e-evidence.json). Evidence overlay:
[`../tests/verified.json`](../tests/verified.json).

## Executed result: 15/15 passed build + verify + runtime smoke

| Fixture | Detected | Result | Primary / smoke evidence |
|---------|----------|--------|--------------------------|
| c-cli | C | Pass | compiled app executed: "hello from c fixture" |
| cpp-cli | C++ | Pass | compiled app executed: "hello from cpp fixture" |
| custom-build | config-driven custom | Pass | artifact message read; reproducible check separately identical |
| go-cli | Go (verified store 1.27.5) | Pass | compiled binary executed: "hello from go fixture" |
| java-cli | Java (JDK 17) | Pass | `java -jar` artifact executed: "hello from java fixture" |
| make-c | C + Makefile | Pass | compiled app executed: "hello from make fixture" |
| multi-service | Python + static nested roots | Pass | Python API artifact executed; static web index present |
| node-cli | JavaScript/Node.js | Pass | artifact run with node: "hello from node fixture" |
| perl-cli | Perl | Pass | artifact run with perl: "hello from perl fixture" |
| python-cli | Python | Pass | artifact executed: "hello from python fixture" |
| ruby-cli | Ruby | Pass | artifact run with ruby: "hello from ruby fixture" |
| rust-cli | Rust | Pass | release binary executed: "hello from rust fixture" |
| shell-cli | Shell | Pass | artifact run with sh: "hello from shell fixture" |
| static-site | static HTML/CSS | Pass | artifact index.html contains expected content |
| swift-cli | Swift | Pass | compiled app executed: "hello from swift fixture" |

## Catalog state

- 81 total language records in the built-in catalog.
- 62 records have extension/manifest detection + a registered provider.
- All 81 records are marked generic-toolchain capable (build/runtime command
  can be supplied via config), not all have native providers.
- Only the following language records were updated to `integration-tested` /
  `passed` from executed evidence: `html`, `css`, `python`, `rust`, `go`,
  `c`, `cpp`, `javascript`, `nodejs`, `java`, `ruby`, `swift`, `perl`,
  `shell` (14 records, mapped from the 12 language fixtures above).
- All other records remain `not run` (`test_result: notrun` in catalog output).
  Detection or a provider implementation is **not** evidence of tested support.

## Not tested in 0.1.0

TypeScript builds (including tsc/third-party dependencies), Bun, Deno, PHP,
Kotlin, Scala, Groovy, .NET (C#/F#/VB), Elixir, Gleam, Haskell, Zig, Dart,
Flutter, Crystal, Objective-C, Assembly, COBOL, Fortran, Pascal/Delphi, Scheme,
Racket, Lua, Tcl, PowerShell, Nim, D, Julia, R, OCaml, Clojure, Ada, Prolog,
Smalltalk, Solidity, CUDA, Verilog/SystemVerilog, Hugo, Jekyll, Staticfile,
pip/uv/poetry/pipenv, npm/pnpm/yarn dependency installation, Maven/Gradle/Ant/
SBT, CMake/Meson/Ninja/Bazel/Buck2/Pants/Please/SCons/Nix/Task/Just/Turbo/Nx/
Lerna/Rush/Lage, Earthly (explicitly Unsupported), cross-compilation, remote
cache, container/VM/bare-metal execution backends. Unknown generic languages
require custom `[build]` + runtime configuration and were not executed.

## Live toolchain acquisition

- `lingopack toolchain install node@22` installed Node.js 22.24.0 with archive
  SHA-256 `3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b`.
- `lingopack toolchain install go@latest` installed Go 1.27.5 with archive
  SHA-256 `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0`.
- `lingopack toolchain install go@1.22` failed cleanly: current go.dev index
  has no 1.22 release for darwin/arm64; the installer refused to substitute.
- A Node fixture build with PATH stripped of system node and forced to use the
  verified store succeeded with the same artifact digest; Go fixture built via
  verified store.

## Runtime environment for fixtures

Node v26 (system) and verified-store Node 22.24.0, Python 3.9.6, Rust
1.98.1, Go 1.27.5 (store), Apple clang, Eclipse Temurin JDK 17.0.21, system
Ruby, Swift, Perl, and system shell tools. Exact versions of these host
toolchains are part of the environment; fixture determinism across hosts is not
claimed until CI runs on those hosts.
