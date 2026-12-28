# Reproducibility report — v0.1.0

Evidence host: macOS 26 arm64, release CLI (debug CLI also used in smoke
checks).

## CLI reproducibility procedure and result

Fixture: `tests/fixtures/custom-build` (custom shell build command copying a
message and generating a script).

1. Built with `lingopack build tests/fixtures/custom-build --output <out1>
   --json --progress none --reproducible` using isolated temporary cache,
   state, and signing key.
2. Verified artifact: checksums, signature, provenance all true.
3. Ran `lingopack verify-reproducibility <build-id> --json`.
4. Harness loaded the build record, checked the source snapshot digest was
   unchanged, planned a rebuild with cache reuse disabled, executed it with a
   fresh temporary cache, and compared artifact payload trees.

Observed:

```json
{
  "identical": true,
  "cache_used_for_rebuild": false,
  "digest_a": "sha256:7b9fe4af2255c32fc3c3207ec680c75a972061ecd1803b0138da62d856b0fc41",
  "digest_b": "sha256:7b9fe4af2255c32fc3c3207ec680c75a972061ecd1803b0138da62d856b0fc41",
  "differing_files": [],
  "source_digest_verified": true,
  "reproducible_build_plan": true
}
```

The rebuilt payload digest equals the E2E harness digest for the same fixture
(`custom-build` in `reports/e2e-evidence.json`), and the build record stores
the original request for audit.

## Additional payload digest observations

From `reports/e2e-evidence.json` and the earlier CLI run on the same machine:

- `custom-build` reproduced the same payload digest across separate builds.
- `static-site`, `node-cli`, `perl-cli`, `shell-cli`, `ruby-cli`,
  `rust-cli`, `go-cli`, `c-cli`, `cpp-cli`, `java-cli`, `swift-cli`
  produced the recorded artifact digests in independent harness/build runs;
  repeated identical digests were observed for static/node/perl/shell/custom/
  ruby/rust fixtures where logs were compared. Some compiler outputs (Python
  artifact zip/pycache timestamps, Swift/Java metadata, Go build IDs) are not
  asserted to be byte-reproducible across hosts or times in this report;
  only the explicit CLI checkpoint above is claimed as verified reproducibility.
  `c-cli`, `cpp-cli`, `java-cli`, `swift-cli`, `make-c` and
  `multi-service` were built once in the E2E harness and are not claimed
  reproducible without a dedicated fresh-cache comparison.
- The `verify-reproducibility` command returns exit code 1 if the source tree
  changed or payloads differ; a differing rebuild is not treated as success.

## Guarantees and limits

- Comparison excludes signatures, timestamps, and metadata; it compares artifact
  payload trees only.
- Source modification during a `--reproducible` build fails the build by design.
- Reproducibility of compiled/package-managed outputs depends on the underlying
  toolchain and dependency installers; LingoPack does not claim bit-for-bit
  reproducibility for every ecosystem. Package-manager network fixtures were
  not executed.
- Signing is Ed25519 over checksums/provenance; signatures are expected to
  differ between builds and are intentionally outside payload comparison.
