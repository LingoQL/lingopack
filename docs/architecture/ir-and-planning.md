# BuildPlan IR and planning

The BuildPlan is a versioned, language-independent IR. Native CLI output is
canonical pretty JSON; `lingopack plan <path>` prints it without executing
anything.

## Shape

- `schema_version`, `target` (platform/architecture)
- `application` (name, version, kind, framework, package manager, build system, root)
- `source` (tree digest, optional revision, counts)
- `detections`, `toolchains`, `providers`
- `stages`: id, description, kind, dependencies, working directory, commands,
  environment, inputs, outputs, cache policy, network requirement, timeout
- `artifact`, `runtime`, `environment`, `resources`, `cache`, `security`,
  `provenance`, `reproducibility`, `generator`

## Canonicalization and validation

- Stage and dependency order are normalized; JSON is canonical, so identical
  inputs produce identical plan digests.
- Validation checks acyclic dependencies, existing inputs and valid output
  paths, working directories, artifact includes, runtime commands, and
  security invariants (non-root, no-new-privileges, cache isolation, secret
  exclusion, network constraints).
- A provider or config can never mark a hardened plan as bare-metal or request
  network while policy denies it; planning fails closed.
- Target platform/architecture other than the host returns an explicit
  Unsupported error in this release.

## DAG scheduling

`lingopack_ir::execution_layers` groups stages into topological layers.
The executor only runs stages in parallel when their working directories are
disjoint and outputs/cache paths do not overlap; otherwise it runs them
sequentially. Repository install stages and dependent builds remain ordered.
Per-layer CPU and memory budgets are divided across concurrent stages.
