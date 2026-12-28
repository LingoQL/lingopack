# Language compatibility — v0.1.1

Evidence host: macOS arm64, real `sandbox-exec` backend. Harness:
`tests/run_e2e.py` using the release CLI; raw results:
[`e2e-evidence.json`](e2e-evidence.json); verification overlay:
[`../tests/verified.json`](../tests/verified.json).

## End-to-end result: 18/18 fixtures passed

Each fixture was built in a fresh temporary cache/state/signing-key sandbox,
verified with `lingopack verify`, and a representative artifact was executed.

| Fixture | Language/scenario | Record(s) marked integration-tested after pass |
|---------|-------------------|-----------------------------------------------|
| c-cli | C | `c` |
| cpp-cli | C++ | `cpp` |
| custom-build | custom `lingopack.toml` | (custom build engine, no catalog record) |
| go-cli | Go (verified store 1.27.5) | `go` |
| java-cli | Java (JDK 17) | `java` |
| make-c | C + Makefile | `c` |
| multi-service | Python + static nested roots | (multi-service engine) |
| node-cli | JavaScript/Node.js | `javascript`, `nodejs` |
| perl-cli | Perl | `perl` |
| python-cli | Python | `python` |
| ruby-cli | Ruby | `ruby` |
| rust-cli | Rust | `rust` |
| shell-cli | POSIX shell | `shell` |
| static-site | static HTML/CSS | `html`, `css` |
| swift-cli | Swift | `swift` |
| bash-cli | Bash | `bash` |
| zsh-cli | Zsh | `zsh` |
| tcl-cli | Tcl | `tcl` |

Total catalog records marked `integration-tested`: **17 of 81**.

## What is still not run

The catalog contains 81 records (62 with detection/native providers, 81 with
generic custom-build capability). The remaining 64 records were **not** run
end-to-end because their compilers are not installed on this evidence host.
This release does not claim support for them beyond detection/planning code:

TypeScript (including `tsc` and third-party dependencies), Bun, Deno, PHP,
Kotlin, Scala, Groovy, .NET (C#, F#, VB), Objective-C, Assembly, COBOL,
Fortran, Pascal/Delphi, Scheme, Racket, Lua, PowerShell, Nim, D, Julia, R,
OCaml, Clojure, Ada, Prolog, Smalltalk, Solidity, CUDA, Verilog/SystemVerilog,
Hugo, Jekyll, Staticfile, pip/uv/poetry/pipenv dependency installs,
npm/pnpm/yarn dependency installs, Maven/Gradle/Ant/SBT, CMake/Meson/Ninja/
Bazel/Buck2/Pants/Please/SCons/Nix/Task/Just/Turbo/Nx/Lerna/Rush/Lage, Earthly
(explicitly Unsupported), cross-compilation, and remote cache.

TypeScript fixtures require `tsc` or network package installation; hardened
mode denies network by default, and package-manager network fixtures were not
executed.

## Live toolchain downloads (macOS arm64)

| Requested | Result | Archive SHA-256 |
|-----------|--------|-----------------|
| `node@22` | Installed Node.js 22.24.0 | `3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b` |
| `go@latest` | Installed Go 1.27.5 | `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0` |
| `go@1.22` | Clean failure: no matching release in current go.dev index | — |

A Node build using the verified store instead of system Node succeeded with
the same artifact digest. Go fixture built with the verified store.
