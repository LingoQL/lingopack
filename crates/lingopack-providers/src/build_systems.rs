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

pub struct BuildSystemProvider;

/// Orchestrator markers that should take precedence over the default language
/// provider: a root `turbo.json`, `nx.json`, `lerna.json`, `rush.json`,
/// `lage.config.js`, or an explicit `build.sh` expresses how the repository is
/// built even when a package.json or shell script is also present.
const PRIORITY_ADAPTERS: &[&str] = &["turborepo", "nx", "lerna", "rush", "lage", "shell-build"];

pub fn detect_priority(ctx: &RepoContext, root: &str) -> Vec<Detection> {
    let mut found: Vec<Detection> = BuildSystemProvider
        .detect(ctx, root)
        .into_iter()
        .filter(|detection| {
            detection
                .metadata
                .get("adapter")
                .is_some_and(|adapter| PRIORITY_ADAPTERS.contains(&adapter.as_str()))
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
            "ninja" => { plan.toolchains = vec![toolchain("ninja", &["ninja"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["ninja"])]).with_desc("Build with Ninja"), ctx, root)] }
            "autotools" => {
                plan.toolchains = vec![toolchain("autotools", &["make", "autoreconf"], None)];
                let script = if ctx.has(root, "configure") {
                    "set -eu; ./configure --prefix=\"$PWD/.lingopack/prefix\"; make; make install"
                } else {
                    "set -eu; autoreconf -fi; ./configure --prefix=\"$PWD/.lingopack/prefix\"; make; make install"
                };
                vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::shell(script)]).with_desc("Configure, build, and install with Autotools"), ctx, root)]
            }
            "make" => { plan.toolchains = vec![toolchain("make", &["make"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["make"])]).with_desc("Build with Make"), ctx, root)] }
            "bazel" => {
                plan.toolchains = vec![toolchain("bazel", &["bazel"], None)];
                let dir = ctx.global(root, ".lingopack/bazel"); cache_paths.push(dir);
                vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["bazel", "--batch", "--output_user_root=.lingopack/bazel", "build", "--repo_contents_cache=", "//..."])]).with_desc("Build all Bazel targets").with_network(StageNetwork::Registries), ctx, root)]
            }
            "buck2" => { plan.toolchains = vec![toolchain("buck2", &["buck2"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["buck2", "build", "//..."])]).with_desc("Build all Buck2 targets").with_network(StageNetwork::Registries), ctx, root)] }
            "pants" => { plan.toolchains = vec![toolchain("pants", &["pants"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["pants", "package", "::"])]).with_desc("Package Pants targets").with_network(StageNetwork::Registries), ctx, root)] }
            "please" => { plan.toolchains = vec![toolchain("please", &["plz"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["plz", "build", "//..."])]).with_desc("Build Please targets").with_network(StageNetwork::Registries), ctx, root)] }
            "scons" => { plan.toolchains = vec![toolchain("scons", &["scons"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["scons"])]).with_desc("Build with SCons"), ctx, root)] }
            "nix" => {
                plan.toolchains = vec![toolchain("nix", &["nix"], None)];
                vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["nix", "build", "-o", ".lingopack/out", "."])]).with_desc("Build with Nix").with_network(StageNetwork::Registries), ctx, root)]
            }
            "earthly" => return Err(LingoPackError::Unsupported("Earthly requires access to a container runtime socket, which LingoPack deliberately does not expose to untrusted builds; migrate the targets to a native provider or a direct build command".into())),
            "task" => { plan.toolchains = vec![toolchain("task", &["task"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["task"])]).with_desc("Run the default Task target").with_network(StageNetwork::Registries), ctx, root)] }
            "just" => { plan.toolchains = vec![toolchain("just", &["just"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["just"])]).with_desc("Run the default just recipe"), ctx, root)] }
            "turborepo" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "turbo", "run", "build"])]).with_desc("Build with Turborepo").with_network(StageNetwork::Registries), ctx, root)] }
            "nx" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "nx", "run-many", "-t", "build"])]).with_desc("Build with Nx").with_network(StageNetwork::Registries), ctx, root)] }
            "lerna" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "lerna", "run", "build"])]).with_desc("Build with Lerna").with_network(StageNetwork::Registries), ctx, root)] }
            "rush" => { plan.toolchains = vec![toolchain("rush", &["rush"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["rush", "build"])]).with_desc("Build with Rush").with_network(StageNetwork::Registries), ctx, root)] }
            "lage" => { plan.toolchains = vec![toolchain("node", &["npx"], None)]; vec![attach_inputs(StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(["npx", "--yes", "lage", "build"])]).with_desc("Build with Lage").with_network(StageNetwork::Registries), ctx, root)] }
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
        plan.runtime = runtime_draft(RuntimeKind::Cli, &["./${ARTIFACT}"], &global_root);
        plan.runtime_kind = RuntimeKind::Cli;
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}
