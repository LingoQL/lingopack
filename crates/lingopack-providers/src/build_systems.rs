use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::{LingoPackError, Result};

use crate::util::*;
use crate::Provider;

const ADAPTERS: &[(&str, &str, &[&str])] = &[
    ("cmake", "CMake", &["CMakeLists.txt"]),
    ("meson", "Meson", &["meson.build"]),
    ("autotools", "Autotools", &["configure.ac"]),
    ("ninja", "Ninja", &["build.ninja"]),
    ("make", "Make", &["Makefile", "makefile", "GNUmakefile"]),
    (
        "bazel",
        "Bazel",
        &[
            "WORKSPACE",
            "WORKSPACE.bazel",
            "MODULE.bazel",
            "BUILD.bazel",
            "BUILD",
        ],
    ),
    ("buck2", "Buck2", &[".buckconfig", "BUCK"]),
    ("pants", "Pants", &["pants.toml"]),
    ("please", "Please", &["plz.toml", ".plzconfig"]),
    ("scons", "SCons", &["SConstruct", "SConscript"]),
    ("nix", "Nix", &["flake.nix", "default.nix"]),
    ("earthly", "Earthly", &["Earthfile"]),
    ("task", "Task", &["Taskfile.yml", "Taskfile.yaml"]),
    ("just", "Just", &["justfile", "Justfile", ".justfile"]),
    ("turborepo", "Turborepo", &["turbo.json"]),
    ("nx", "Nx", &["nx.json"]),
    ("lerna", "Lerna", &["lerna.json"]),
    ("rush", "Rush", &["rush.json"]),
    ("lage", "Lage", &["lage.config.js"]),
    ("shell-build", "Custom shell build", &["build.sh"]),
];

/// True when the Rush repo declares the lock-free `lingobuild` bulk command that
/// the Rush fixture uses (see the `rush` arm in `plan`). Rush always takes a
/// repository lock whose owner probe runs the setuid `/bin/ps`, which Seatbelt
/// refuses to execute. `safeForSimultaneousRushProcesses` is Rush's documented
/// opt-out for custom commands (the built-in `build`/`rebuild` reject it), so
/// only use `rush lingobuild` when the repo actually defines that command.
fn rush_has_lock_free_build_command(ctx: &RepoContext, root: &str) -> bool {
    let Some(config) = ctx.read_json(root, "common/config/rush/command-line.json") else {
        return false;
    };
    config
        .get("commands")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|commands| {
            commands.iter().any(|command| {
                command.get("name").and_then(serde_json::Value::as_str) == Some("lingobuild")
                    && command
                        .get("commandKind")
                        .and_then(serde_json::Value::as_str)
                        == Some("bulk")
                    && command
                        .get("safeForSimultaneousRushProcesses")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            })
        })
}

pub struct BuildSystemProvider;

/// Orchestrator markers that should take precedence over the default language
/// provider: a root `turbo.json`, `nx.json`, `lerna.json`, `rush.json`,
/// `lage.config.js`, or an explicit `build.sh` expresses how the repository is
/// built even when a package.json or shell script is also present.
const PRIORITY_ADAPTERS: &[&str] = &["turborepo", "nx", "lerna", "rush", "lage", "shell-build"];

/// An Nx workspace whose root package.json is itself a runnable Node
/// application (it declares both a build and a start script) belongs to the
/// Node provider. That plan installs dependencies, runs the package-manager
/// build script and records a runtime, while the Nx build-system adapter is an
/// orchestration-only fallback with no install stage and no Node toolchain
/// image. Nx workspaces without a root application (for example the
/// nx-build-system fixture) keep the Nx adapter.
fn nx_root_is_node_app(ctx: &RepoContext, root: &str) -> bool {
    let Some(package) = ctx.package_json(root) else {
        return false;
    };
    let scripts = pkg_scripts(&package);
    ["build", "start"].iter().all(|name| {
        scripts
            .get(*name)
            .is_some_and(|value| !value.trim().is_empty())
    })
}

/// A Turborepo checkout whose root package.json declares a workspace (for
/// example a pnpm workspace) and a root `build` script is runnable as a single
/// Node workspace: the Node provider installs the whole workspace from the
/// root lockfile, runs the root build script (typically `turbo run build`) and
/// records the application runtime. The Turborepo adapter itself only runs
/// `npx turbo run build` and has no dependency-install stage, so selecting it
/// for a package-manager workspace leaves every workspace package unbuilt.
/// Checkouts without a root workspace definition (such as the standalone
/// turborepo-build-system fixture) keep the Turborepo adapter.
fn turbo_root_is_node_workspace(ctx: &RepoContext, root: &str) -> bool {
    let Some(package) = ctx.package_json(root) else {
        return false;
    };
    let scripts = pkg_scripts(&package);
    let has_build = scripts
        .get("build")
        .is_some_and(|value| !value.trim().is_empty());
    let has_workspace = ctx.has(root, "pnpm-workspace.yaml")
        || package.get("workspaces").is_some_and(|value| {
            value.as_array().is_some_and(|a| !a.is_empty())
                || value.as_object().is_some_and(|o| !o.is_empty())
        });
    has_build && has_workspace
}

/// Orchestrator markers that are only an orchestration fallback when the root
/// package.json can be planned directly by the Node provider.
fn orchestrator_is_node_owned(ctx: &RepoContext, root: &str, adapter: &str) -> bool {
    match adapter {
        "nx" => nx_root_is_node_app(ctx, root),
        "turborepo" => turbo_root_is_node_workspace(ctx, root),
        _ => false,
    }
}

pub fn detect_priority(ctx: &RepoContext, root: &str) -> Vec<Detection> {
    let mut found: Vec<Detection> = BuildSystemProvider
        .detect(ctx, root)
        .into_iter()
        .filter(|detection| {
            detection.metadata.get("adapter").is_some_and(|adapter| {
                PRIORITY_ADAPTERS.contains(&adapter.as_str())
                    && !orchestrator_is_node_owned(ctx, root, adapter)
            })
        })
        .collect();
    // `detect` stops at the first matching adapter. If that first match is not
    // a priority adapter, probe the priority adapters explicitly so a project
    // with (for example) both CMakeLists.txt and build.sh still selects the
    // explicit build.sh entry point.
    if found.is_empty() {
        for (adapter, display, markers) in ADAPTERS {
            if !PRIORITY_ADAPTERS.contains(adapter) {
                continue;
            }
            if orchestrator_is_node_owned(ctx, root, adapter) {
                continue;
            }
            let present: Vec<&str> = markers
                .iter()
                .copied()
                .filter(|marker| ctx.has(root, marker))
                .collect();
            if present.is_empty() {
                continue;
            }
            let mut evidence: Vec<String> =
                present.iter().map(|m| format!("build file: {m}")).collect();
            evidence.push(format!("adapter: {display}"));
            let mut detection = new_detection(
                "build-system",
                display,
                "build-system",
                root,
                0.86,
                &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            detection.build_system = Some((*adapter).into());
            detection.kind = RuntimeKind::Cli;
            detection.toolchains = vec![(*adapter).into()];
            detection
                .metadata
                .insert("adapter".into(), (*adapter).into());
            found.push(detection);
            break;
        }
    }
    found
}

fn attach_inputs(mut stage: StageDraft, ctx: &RepoContext, root: &str) -> StageDraft {
    stage.working_directory = root.into();
    stage.inputs = vec![ctx.global(root, ".")];
    stage
}

/// Node-based orchestrator stages invoke npx/node package managers. When a
/// lockfile pins the workspace dependency graph, declare the conventional
/// npm/pnpm/yarn download caches so the shared package store can seed them.
fn with_node_download_cache(mut stage: StageDraft, ctx: &RepoContext, root: &str) -> StageDraft {
    let npm_lock = ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json");
    let pnpm_lock =
        ctx.has(root, "pnpm-lock.yaml") || ctx.has(root, "common/config/rush/pnpm-lock.yaml");
    let yarn_lock = ctx.has(root, "yarn.lock") || ctx.has(root, "common/config/rush/yarn.lock");
    let mut stores: Vec<&str> = Vec::new();
    if npm_lock {
        stage.environment.insert(
            "npm_config_cache".into(),
            "${WORKSPACE}/.lingopack/home/.npm".into(),
        );
        stores.push(".lingopack/home/.npm");
    }
    if pnpm_lock {
        let pnpm_store = "${WORKSPACE}/.lingopack/home/.cache/pnpm/store";
        stage
            .environment
            .insert("npm_config_store_dir".into(), pnpm_store.into());
        stage
            .environment
            .insert("pnpm_config_store_dir".into(), pnpm_store.into());
        stores.push(".lingopack/home/.cache/pnpm/store");
    }
    if yarn_lock {
        stage.environment.insert(
            "YARN_CACHE_FOLDER".into(),
            "${WORKSPACE}/.lingopack/home/.cache/yarn".into(),
        );
        stores.push(".lingopack/home/.cache/yarn");
    }
    if !stores.is_empty() {
        stage = stage.package_store_paths("node", &stores);
    }
    stage
}

impl Provider for BuildSystemProvider {
    fn id(&self) -> &'static str {
        "build-system"
    }
    fn languages(&self) -> Vec<&'static str> {
        ADAPTERS.iter().map(|(_, name, _)| *name).collect()
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        for (adapter, display, markers) in ADAPTERS {
            let found: Vec<&str> = markers
                .iter()
                .copied()
                .filter(|marker| ctx.has(root, marker))
                .collect();
            if found.is_empty() {
                continue;
            }
            if *adapter == "autotools"
                && !(ctx.has(root, "configure") && ctx.has(root, "Makefile.in"))
                && !ctx.has(root, "configure.ac")
            {
                continue;
            }
            if *adapter == "ninja" && ctx.has(root, "CMakeLists.txt") {
                continue;
            }
            if *adapter == "make" && ctx.has(root, "CMakeLists.txt") {
                continue;
            }
            if *adapter == "bazel"
                && !(ctx.has(root, "MODULE.bazel")
                    || ctx.has(root, "WORKSPACE")
                    || ctx.has(root, "WORKSPACE.bazel"))
            {
                // A bare BUILD file is also used by Please and other build
                // systems; only treat it as Bazel when a workspace marker is
                // present.
                continue;
            }
            let mut evidence: Vec<String> =
                found.iter().map(|m| format!("build file: {m}")).collect();
            evidence.push(format!("adapter: {display}"));
            let mut detection = new_detection(
                "build-system",
                display,
                "build-system",
                root,
                0.86,
                &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            detection.build_system = Some((*adapter).into());
            detection.kind = RuntimeKind::Cli;
            detection.toolchains = vec![(*adapter).into()];
            detection
                .metadata
                .insert("adapter".into(), (*adapter).into());
            return vec![detection];
        }
        Vec::new()
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let adapter = detection
            .metadata
            .get("adapter")
            .map(String::as_str)
            .unwrap_or("make");
        let mut plan = base_plan(detection);
        plan.runtime_kind = RuntimeKind::Cli;
        let mut cache_paths: Vec<String> = Vec::new();
        let stages: Vec<StageDraft> = match adapter {
            "cmake" => {
                let dir = ctx.global(root, ".lingopack/cmake-build");
                plan.toolchains = vec![toolchain("cmake", &["cmake"], None), toolchain("make", &["make"], None)];
                cache_paths.push(dir.clone());
                vec![
                    attach_inputs(StageDraft::new("configure", StageKind::Prepare, vec![CommandDraft::argv(["cmake", "-S", ".", "-B", ".lingopack/cmake-build", "-DCMAKE_BUILD_TYPE=Release"])]).with_desc("Configure CMake").outputs(&[dir.as_str()]).cache_paths(&[dir.as_str()]), ctx, root),
                    attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["cmake", "--build", ".lingopack/cmake-build", "--parallel"])]).with_desc("Build with CMake").after("configure").outputs(&[dir.as_str()]).cache_paths(&[dir.as_str()]), ctx, root),
                ]
            }
            "meson" => {
                let dir = ctx.global(root, ".lingopack/meson-build");
                plan.toolchains = vec![toolchain("meson", &["meson", "ninja"], None)];
                cache_paths.push(dir.clone());
                vec![
                    attach_inputs(StageDraft::new("configure", StageKind::Prepare, vec![CommandDraft::argv(["meson", "setup", ".lingopack/meson-build", "--buildtype=release"])]).with_desc("Configure Meson").outputs(&[dir.as_str()]).cache_paths(&[dir.as_str()]), ctx, root),
                    attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["meson", "compile", "-C", ".lingopack/meson-build"])]).with_desc("Compile with Meson").after("configure").outputs(&[dir.as_str()]).cache_paths(&[dir.as_str()]), ctx, root),
                ]
            }
            "ninja" => {
                plan.toolchains = vec![toolchain("ninja", &["ninja"], None)];
                let ninja_log = ctx.global(root, ".ninja_log");
                let ninja_deps = ctx.global(root, ".ninja_deps");
                vec![attach_inputs(
                    StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["ninja"])])
                        .with_desc("Build with Ninja")
                        .incremental_cache_paths(&[ninja_log.as_str(), ninja_deps.as_str()]),
                    ctx,
                    root,
                )]
            }
            "autotools" => {
                plan.toolchains = vec![toolchain("autotools", &["make", "autoreconf"], None)];
                let prefix = ctx.global(root, ".lingopack/prefix");
                let jobs = PARALLEL_JOBS_SHELL;
                let script = if ctx.has(root, "configure") {
                    format!("set -eu; ./configure --prefix=\"$PWD/.lingopack/prefix\"; make -j{jobs}; make -j{jobs} install")
                } else {
                    format!("set -eu; autoreconf -fi; ./configure --prefix=\"$PWD/.lingopack/prefix\"; make -j{jobs}; make -j{jobs} install")
                };
                cache_paths.push(prefix.clone());
                vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::shell(script.as_str())]).with_desc("Configure, build, and install with Autotools").outputs(&[prefix.as_str()]).cache_paths(&[prefix.as_str()]).incremental_cache_paths(&[prefix.as_str()]), ctx, root)]
            }
            "make" => { let jobs = PARALLEL_JOBS_SHELL; plan.toolchains = vec![toolchain("make", &["make"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::shell(format!("exec make -j{jobs}"))]).with_desc("Build with Make"), ctx, root)] }
            "bazel" => {
                plan.toolchains = vec![toolchain("bazel", &["bazel"], None)];
                // Bazel's output_user_root contains absolute symlinks in its
                // execroot sandbox. Caching that tree would violate the cache
                // symlink safety invariant, so run Bazel uncached and let its
                // own content-addressed action cache accelerate rebuilds.
                let build = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["bazel", "--batch", "--output_user_root=.lingopack/bazel", "build", "--repo_contents_cache=", "//..."])])
                    .with_desc("Build all Bazel targets")
                    .with_network(StageNetwork::Registries)
                    // Bazel requires a non-empty user name even in containers
                    // where the operator did not pass USER through.
                    .env("USER", "lingopack")
                    .env("LOGNAME", "lingopack")
                    .no_cache();
                vec![attach_inputs(build, ctx, root)]
            }
            "buck2" => {
                plan.toolchains = vec![toolchain("buck2", &["buck2"], None)];
                let out = ctx.global(root, "buck-out");
                let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["buck2", "build", "//..."])])
                    .with_desc("Build all Buck2 targets")
                    .with_network(StageNetwork::Registries)
                    .outputs(&[out.as_str()])
                    .cache_paths(&[out.as_str()])
                    .incremental_cache_paths(&[out.as_str()]);
                vec![attach_inputs(stage, ctx, root)]
            }
            "pants" => {
                plan.toolchains = vec![toolchain("pants", &["pants"], None)];
                let out = ctx.global(root, "dist");
                let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["pants", "package", "::"])])
                    .with_desc("Package Pants targets")
                    .with_network(StageNetwork::Registries)
                    .outputs(&[out.as_str()])
                    .cache_paths(&[out.as_str()])
                    .incremental_cache_paths(&[out.as_str()]);
                vec![attach_inputs(stage, ctx, root)]
            }
            "please" => { plan.toolchains = vec![toolchain("please", &["plz"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["plz", "build", "//..."])]).with_desc("Build Please targets").with_network(StageNetwork::Registries).incremental_cache_paths(&[ctx.global(root, "plz-out").as_str()]), ctx, root)] }
            "scons" => { let jobs = PARALLEL_JOBS_SHELL; plan.toolchains = vec![toolchain("scons", &["scons"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::shell(format!("exec scons -j{jobs}"))]).with_desc("Build with SCons").incremental_cache_paths(&[ctx.global(root, ".sconsign.dblite").as_str()]), ctx, root)] }
            "nix" => {
                plan.toolchains = vec![toolchain("nix", &["nix"], None)];
                vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["nix", "build", "-o", ".lingopack/out", "."])]).with_desc("Build with Nix").with_network(StageNetwork::Registries), ctx, root)]
            }
            "earthly" => return Err(LingoPackError::Unsupported("Earthly requires access to a container runtime socket, which LingoPack deliberately does not expose to untrusted builds; migrate the targets to a native provider or a direct build command".into())),
            "task" => { plan.toolchains = vec![toolchain("task", &["task"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["task"])]).with_desc("Run the default Task target").with_network(StageNetwork::Registries), ctx, root)] }
            "just" => { plan.toolchains = vec![toolchain("just", &["just"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["just"])]).with_desc("Run the default just recipe"), ctx, root)] }
            "turborepo" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "turbo", "run", "build"])]).with_desc("Build with Turborepo").with_network(StageNetwork::Registries).incremental_cache_paths(&[ctx.global(root, ".turbo").as_str(), ctx.global(root, "node_modules/.cache").as_str()]); vec![with_node_download_cache(attach_inputs(stage, ctx, root), ctx, root)] }
            "nx" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "nx", "run-many", "-t", "build"])]).with_desc("Build with Nx").with_network(StageNetwork::Registries).incremental_cache_paths(&[ctx.global(root, ".nx/cache").as_str(), ctx.global(root, "node_modules/.cache").as_str()]); vec![with_node_download_cache(attach_inputs(stage, ctx, root), ctx, root)] }
            "lerna" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "lerna", "run", "build"])]).with_desc("Build with Lerna").with_network(StageNetwork::Registries).incremental_cache_paths(&[ctx.global(root, ".nx/cache").as_str(), ctx.global(root, "node_modules/.cache").as_str()]); vec![with_node_download_cache(attach_inputs(stage, ctx, root), ctx, root)] }
            "rush" => {
                // `rush build` (and every BaseRushAction) takes a repository lock whose
                // owner check runs `ps -p <pid> -o lstart`. macOS `/bin/ps` is setuid root
                // and Seatbelt refuses to execute setuid binaries, so the probe fails with
                // `Unexpected output from "ps" command`. Rush exposes a documented opt-out
                // (`safeForSimultaneousRushProcesses`) for custom commands only, so a repo
                // that defines a lock-free `lingobuild` bulk command is built with that;
                // every other Rush repo keeps the normal `rush build` command.
                plan.toolchains = vec![toolchain("rush", &["rush"], None)];
                let lock_free = rush_has_lock_free_build_command(ctx, root);
                let argv = ["rush", if lock_free { "lingobuild" } else { "build" }];
                let description = if lock_free {
                    "Build with Rush (lock-free sandboxed bulk command)"
                } else {
                    "Build with Rush"
                };
                let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(argv)])
                    .with_desc(description)
                    .with_network(StageNetwork::Registries)
                    .incremental_cache_paths(&[
                        ctx.global(root, "common/temp/pnpm-store").as_str(),
                        ctx.global(root, "common/temp/node_modules/.cache").as_str(),
                    ]);
                vec![with_node_download_cache(attach_inputs(stage, ctx, root), ctx, root)]
            }
            "lage" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; let stage = StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "lage", "build"])]).with_desc("Build with Lage").with_network(StageNetwork::Registries).incremental_cache_paths(&[ctx.global(root, ".lage").as_str(), ctx.global(root, "node_modules/.cache").as_str()]); vec![with_node_download_cache(attach_inputs(stage, ctx, root), ctx, root)] }
            "shell-build" => { vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["sh", "build.sh"])]).with_desc("Run custom build.sh"), ctx, root)] }
            other => return Err(LingoPackError::Unsupported(format!("unknown build-system adapter '{other}'"))),
        };
        plan.stages = stages;
        plan.cache_paths = cache_paths;
        plan.artifact = ArtifactDraft {
            include: Vec::new(),
            exclude: Vec::new(),
            auto_discover: true,
        };
        if adapter == "autotools" {
            // Autotools emits executable helpers (configure, config.status,
            // install-sh, missing) at the project root. They are build
            // byproducts, not deliverables: post-build auto-discovery would
            // add them to a cold artifact while a warm cache hit (which only
            // restores the declared cache paths) would not, producing a
            // different digest. When an explicit artifacts directory/include
            // is configured it is authoritative; a workspace with no
            // explicit artifacts still gets auto-discovery re-enabled by the
            // planner.
            plan.artifact.auto_discover = false;
        }
        plan.runtime = runtime_draft(RuntimeKind::Cli, &["./${ARTIFACT}"], &global_root);
        plan.runtime_kind = RuntimeKind::Cli;
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rush_build_command_is_kept_unless_lock_free_bulk_command_is_declared() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = RepoContext {
            root: dir.path(),
            files: &[],
        };
        assert!(!rush_has_lock_free_build_command(&ctx, "."));

        let rush_config = dir.path().join("common/config/rush");
        std::fs::create_dir_all(&rush_config).unwrap();
        std::fs::write(
            rush_config.join("command-line.json"),
            r#"{ "commands": [ { "commandKind": "bulk", "name": "lingobuild", "safeForSimultaneousRushProcesses": false } ] }"#,
        )
        .unwrap();
        assert!(!rush_has_lock_free_build_command(&ctx, "."));

        std::fs::write(
            rush_config.join("command-line.json"),
            r#"{ "commands": [ { "commandKind": "bulk", "name": "lingobuild", "safeForSimultaneousRushProcesses": true } ] }"#,
        )
        .unwrap();
        assert!(rush_has_lock_free_build_command(&ctx, "."));
    }

    #[test]
    fn bazel_plan_avoids_caching_absolute_symlink_execroot() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("WORKSPACE"), "").unwrap();
        std::fs::write(dir.path().join("BUILD.bazel"), "").unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = BuildSystemProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("bazel detection");
        assert_eq!(
            detection.metadata.get("adapter").map(String::as_str),
            Some("bazel")
        );
        let plan = BuildSystemProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(!build.cache.enabled);
        assert!(build.cache.paths.is_empty());
        assert!(build.cache.incremental_paths.is_empty());
        assert!(!plan.cache_paths.iter().any(|p| p == ".lingopack/bazel"));
    }

    #[test]
    fn nx_root_node_app_is_owned_by_node_provider() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nx.json"), "{}\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"api","scripts":{"build":"nx build","start":"nx serve"},"dependencies":{"express":"4.18.2"},"devDependencies":{"nx":"17.2.6"}}"#,
        )
        .unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        assert!(detect_priority(&ctx, ".").is_empty());
        let detections = crate::detect_at_root(&ctx, ".");
        assert_eq!(detections.len(), 1, "{detections:?}");
        assert_eq!(detections[0].provider_id, "node");
        assert_eq!(detections[0].kind, RuntimeKind::Server);
        let plan = crate::javascript::NodeProvider
            .plan(&ctx, &detections[0])
            .unwrap();
        let ids: Vec<&str> = plan.stages.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"install"), "{ids:?}");
        assert!(ids.contains(&"build"), "{ids:?}");
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(
            build.commands[0]
                .argv
                .windows(2)
                .any(|w| w[0] == "npm" && w[1] == "run"),
            "{:?}",
            build.commands[0].argv
        );
        assert!(!build.commands[0].argv.iter().any(|a| a == "nx"));
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
    }

    #[test]
    fn nx_orchestration_fixture_without_start_script_keeps_nx_adapter() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nx.json"), "{}\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"nx-fixture","scripts":{"build":"mkdir -p out && cp app.sh out/run"}}"#,
        )
        .unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let priority = detect_priority(&ctx, ".");
        assert_eq!(priority.len(), 1);
        assert_eq!(
            priority[0].metadata.get("adapter").map(String::as_str),
            Some("nx")
        );
        assert_eq!(priority[0].provider_id, "build-system");
        let detections = crate::detect_at_root(&ctx, ".");
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].provider_id, "build-system");
        assert_eq!(detections[0].language, "Nx");
    }

    #[test]
    fn turbo_pnpm_workspace_is_owned_by_node_provider() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("turbo.json"), "{}\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"t3-turbo","private":true,"packageManager":"pnpm@10.19.0","scripts":{"build":"turbo run build"},"devDependencies":{"turbo":"^2.5.8"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - apps/*\n  - packages/*\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n",
        )
        .unwrap();
        let web = dir.path().join("apps/web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("turbo.json"), "{}\n").unwrap();
        std::fs::write(
            web.join("package.json"),
            r#"{"name":"web","scripts":{"build":"next build","start":"next start"}}"#,
        )
        .unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        assert!(detect_priority(&ctx, ".").is_empty());
        let detections = crate::detect_all(&ctx);
        assert_eq!(detections.len(), 1, "{detections:?}");
        assert_eq!(detections[0].provider_id, "node");
        assert_eq!(
            detections[0]
                .metadata
                .get("workspace_wide")
                .map(String::as_str),
            Some("true")
        );
        let plan = crate::javascript::NodeProvider
            .plan(&ctx, &detections[0])
            .unwrap();
        let ids: Vec<&str> = plan.stages.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"install"), "{ids:?}");
        assert!(ids.contains(&"build"), "{ids:?}");
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(
            install.commands[0]
                .argv
                .windows(2)
                .any(|w| w[0] == "install" && w[1] == "--frozen-lockfile"),
            "{:?}",
            install.commands[0].argv
        );
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(
            build.commands[0]
                .argv
                .windows(2)
                .any(|w| w[0] == "run" && w[1] == "build"),
            "{:?}",
            build.commands[0].argv
        );
    }

    #[test]
    fn turbo_fixture_without_workspace_keeps_turbo_adapter() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("turbo.json"), "{}\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"turborepo-fixture","private":true,"packageManager":"npm@10.9.2","scripts":{"build":"mkdir -p out && cp app.sh out/run"}}"#,
        )
        .unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let priority = detect_priority(&ctx, ".");
        assert_eq!(priority.len(), 1);
        assert_eq!(
            priority[0].metadata.get("adapter").map(String::as_str),
            Some("turborepo")
        );
    }

    #[test]
    fn autotools_plan_does_not_auto_discover_generated_root_scripts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("configure.ac"), "AC_INIT([hello], [1.0])\n").unwrap();
        std::fs::write(
            dir.path().join("Makefile.am"),
            "all-local:\n\tmkdir -p out && cp app.sh out/run\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("app.sh"), "#!/bin/sh\necho hello\n").unwrap();
        let files = crate::util::collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = BuildSystemProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("autotools detection");
        assert_eq!(
            detection.metadata.get("adapter").map(String::as_str),
            Some("autotools")
        );
        let plan = BuildSystemProvider.plan(&ctx, &detection).unwrap();
        assert!(!plan.artifact.auto_discover);
    }
}
