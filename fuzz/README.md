# Archive extraction fuzz driver

This directory is a standalone, proptest-driven fuzz harness for the tar/gzip
extraction boundary in `lingopack-security::archive`. It is not a member of the
root Cargo workspace, so enabling it does not change release builds or the
root `Cargo.lock`. `cargo-fuzz`/nightly libFuzzer were not available in the
development environment, so the harness uses `proptest`'s runner directly with
a configurable case count and seed.

## What it exercises

- arbitrary bytes parsed as a raw tar stream and as a gzip-compressed tar;
- grammar-generated adversarial tar archives (traversal, absolute paths,
  `.git` spelling variants, case and Unicode-normalization collisions,
  symlink chains, hard links, devices/FIFOs, conflicting entry kinds and
  unusual permission bits), built from raw GNU headers so names are not
  normalized by the tar builder;
- byte-level mutation and truncation of otherwise valid tar archives;
- archive round-trips of random file trees.

Each case extracts into a fresh temporary destination that sits next to a
canary file. The driver asserts that:

- nothing outside the destination is created or modified;
- a rejected archive leaves the destination exactly as it was (transactional
  rollback);
- every symlink left behind resolves inside the destination;
- valid archives round-trip their file contents and executable bits.

## Run

```sh
# from the repository root
cargo run --release --manifest-path fuzz/Cargo.toml -- --cases 4096
cargo run --release --manifest-path fuzz/Cargo.toml -- --cases 20000 --seed 42
# or
./fuzz/run.sh --cases 4096
```

Options: `--cases N` (default 1024), `--seed N` (default: random), `--help`.
A failing case is printed with its seed and shrunk input. The driver is a
bounded fuzz-style smoke test, not a substitute for the property tests in
`crates/lingopack-security/src/archive.rs` and the cache manifest/restore
tests in `crates/lingopack-cache/src/lib.rs`.

## Notes

- Paths, entry counts and decompressed stream size are always capped by
  `ExtractionLimits`; the driver never relies on unbounded input.
- The harness uses only dependencies that are already present in the root
  workspace (`proptest`, `tempfile`, `tar`, `flate2`).
- For a cargo-fuzz target, wrap `extract_tar` / `extract_tar_gz` in a
  `libfuzzer_sys::fuzz_target!` using the same invariants as `src/main.rs`.
