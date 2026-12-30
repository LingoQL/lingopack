# E2E toolchain images (arm64 Linux)

These Dockerfiles reproduce the local toolchain images used by `tests/docker_full_catalog.py`
for the full 97-fixture catalog. They target **linux/arm64** on Debian bookworm bases so compiled
artifacts are ABI-consistent across stages. The official images referenced by
`tests/docker_fixture_manifest.json` (Node, Python, Go, Rust, JVM, .NET, Swift, Elixir, Haskell,
Bun, Deno, Dart, Crystal, PHP, Ruby, Perl, nginx, ubuntu, gcc) are pulled directly from their
registries.

## Build

```bash
cd tests/e2e-images
./build.sh
```

Requires Docker with arm64 emulation/native arm64 and network access (several GB of toolchains;
the Lean and JVM images download official release archives). The script builds, in order:

| Image | Dockerfile | Contents |
| --- | --- | --- |
| `lingopack/e2e-toolbox:latest` | `Dockerfile.toolbox` | C/C++/Fortran/Ada/COBOL/Prolog/Racket/R/Clojure/SBCL/OCaml/Dune/Nim/LDC/Lua/Guile/Tcl/Haxe/Objective-C/Clang, Python, Ruby/Jekyll, Hugo, PHP/Composer, Node/npm, Icarus Verilog, GHDL, Bazel/Bazelisk, Just, Task, Zig, Julia, Godot, Gleam, Scarb, PowerShell, Vyper, solc, CMake/Ninja/Meson/SCons |
| `lingopack/e2e-node:latest` | `Dockerfile.node` | Node 24 + Elm, PureScript, ReScript, Haxe/Neko |
| `lingopack/e2e-node-orchestrators:latest` | `Dockerfile.node-orchestrators` | lage, lerna, nx, turbo, Rush, native glob-hasher |
| `lingopack/e2e-jvm:latest` | `Dockerfile.jvm` | Temurin 27, Kotlin 2.5.0, Scala 3.10.1 (scala + scalac), writable Scala CLI cache env |
| `lingopack/e2e-rust:latest` | `Dockerfile.rust` | Rust + wasm32-wasip1 + Wasmtime 52.0.1 |
| `lingopack/e2e-extras:latest` | `Dockerfile.extras` | fish, zsh, Pants 2.33.0, Please 17.37.1 |
| `lingopack/e2e-clojure:latest` | `Dockerfile.clojure` | Official Clojure CLI 1.12.8.1691 over toolbox, with relative Java `user.home` so Maven dependencies land in the artifact |
| `lingopack/e2e-buck2:latest` | `Dockerfile.buck2` | Buck2 arm64 Linux binary (bundled prelude) |
| `lingopack/e2e-lean:latest` | `Dockerfile.lean` | Official Lean 4.37.1 aarch64 Linux distribution (lean + lake) |

## Fixtures not attempted in Docker (manifest skips, never counted as passes)

- `agda-cli` (`custom`): Debian bookworm arm64 has no installable Agda/GHC packages; native
  macOS coverage passes with host Agda.
- `flutter-site` (`custom`): needs a multi-GB Flutter SDK image; not provisioned here.
- `idris2-cli` (`custom`): Debian bookworm arm64 has no Idris2 package; upstream provides source
  only (no Linux arm64 binary release); native macOS coverage passes.
- `lunatic-cli` (`custom`): upstream Lunatic release has no Linux arm64 binary; native macOS
  coverage passes.
- `move-cli` (`custom`): requires the multi-GB Sui CLI release; not provisioned here.
- `smalltalk-cli` (`custom`): Debian bookworm arm64 dropped GNU Smalltalk; source build not
  provisioned here.
- `assembly-cli` (`unsupported`): fixture is macOS arm64 Mach-O assembly using Darwin syscalls;
  native macOS coverage passes.

The runner reports these as SKIP with their reason; all attempted fixtures must have
`build_ok && verify_ok && smoke_ok` to count as PASS.
