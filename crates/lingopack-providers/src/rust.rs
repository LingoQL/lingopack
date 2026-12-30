use std::collections::{BTreeMap, BTreeSet};

use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeComponentDraft, RuntimeKind,
    StageDraft, StageKind, StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

#[derive(Clone, Debug, Default)]
struct CargoCrate {
    name: Option<String>,
    bins: Vec<String>,
    explicit_main_bin: bool,
    autobins: bool,
    has_lib: bool,
    has_dependencies: bool,
    has_workspace: bool,
    workspace_members: Vec<String>,
}

fn parse_cargo(text: &str) -> CargoCrate {
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return CargoCrate::default();
    };
    let mut parsed = CargoCrate {
        autobins: true,
        ..CargoCrate::default()
    };
    if let Some(package) = value.get("package") {
        parsed.name = package
            .get("name")
            .and_then(|n| n.as_str())
            .map(str::to_string);
        parsed.autobins = package
            .get("autobins")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
    }
    if let Some(bins) = value.get("bin").and_then(|b| b.as_array()) {
        for bin in bins {
            if let Some(name) = bin.get("name").and_then(|n| n.as_str()) {
                parsed.bins.push(name.to_string());
            }
            if let Some(path) = bin.get("path").and_then(|p| p.as_str()) {
                let normalized = path.trim_start_matches("./");
                if normalized == "src/main.rs" || normalized == "main.rs" {
                    parsed.explicit_main_bin = true;
                }
            }
        }
    }
    parsed.has_lib = value.get("lib").is_some();
    if let Some(deps) = value.get("dependencies").and_then(|d| d.as_table()) {
        if !deps.is_empty() {
            parsed.has_dependencies = true;
        }
    }
    if let Some(workspace) = value.get("workspace") {
        parsed.has_workspace = true;
        if let Some(members) = workspace.get("members").and_then(|m| m.as_array()) {
            parsed.workspace_members = members
                .iter()
                .filter_map(|m| m.as_str().map(str::to_string))
                .collect();
        }
    }
    parsed
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern_parts: Vec<&str> = pattern
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let value_parts: Vec<&str> = value
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    fn rec(p: &[&str], v: &[&str]) -> bool {
        match (p.first(), v.first()) {
            (None, None) => true,
            (Some(&"**"), _) => rec(&p[1..], v) || (!v.is_empty() && rec(p, &v[1..])),
            (Some(pat), Some(val)) if *pat == "*" || pat == val => rec(&p[1..], &v[1..]),
            _ => false,
        }
    }
    rec(&pattern_parts, &value_parts)
}

#[derive(Default)]
struct RustBinaryDiscovery {
    binaries: Vec<String>,
    has_lib: bool,
    has_deps: bool,
    members: Vec<String>,
    primary: Option<String>,
    bin_packages: BTreeMap<String, String>,
}

fn rust_binaries(ctx: &RepoContext, root: &str) -> RustBinaryDiscovery {
    let Some(root_text) = ctx.read_at(root, "Cargo.toml") else {
        return RustBinaryDiscovery::default();
    };
    let root_crate = parse_cargo(&root_text);
    let mut binaries = BTreeSet::new();
    let mut has_lib = root_crate.has_lib;
    let mut has_deps = root_crate.has_dependencies;
    let mut members = Vec::new();
    let mut primary_name = root_crate.name.clone();
    let mut member_crates: Vec<(String, CargoCrate)> = Vec::new();
    let mut bin_packages: BTreeMap<String, String> = BTreeMap::new();
    if root_crate.has_workspace {
        for member in &root_crate.workspace_members {
            for rel in ctx.rel_files(root) {
                if !rel.ends_with("Cargo.toml") {
                    continue;
                }
                let dir = rel
                    .strip_suffix("Cargo.toml")
                    .unwrap_or("")
                    .trim_end_matches('/');
                if dir.is_empty() {
                    continue;
                }
                if wildcard_match(member, dir) {
                    let workspace_rel = ctx.global(root, &rel);
                    if let Some(text) = ctx.read_at(".", &workspace_rel) {
                        let parsed = parse_cargo(&text);
                        let crate_name = parsed
                            .name
                            .clone()
                            .unwrap_or_else(|| dir.rsplit('/').next().unwrap_or(dir).to_string());
                        for bin in &parsed.bins {
                            binaries.insert(bin.clone());
                            bin_packages
                                .entry(bin.clone())
                                .or_insert_with(|| crate_name.clone());
                        }
                        // Default src/main.rs binary. An explicit [[bin]] target
                        // that already points at src/main.rs replaces this default
                        // (for example name = "demo", path = "src/main.rs").
                        let main_rel = format!("{dir}/src/main.rs");
                        if parsed.autobins
                            && !parsed.explicit_main_bin
                            && !parsed.bins.contains(&crate_name)
                            && ctx.has(root, &main_rel)
                        {
                            binaries.insert(crate_name.clone());
                            bin_packages
                                .entry(crate_name.clone())
                                .or_insert_with(|| crate_name.clone());
                        }
                        has_lib |= parsed.has_lib;
                        has_deps |= parsed.has_dependencies;
                        members.push(crate_name.clone());
                        if primary_name.is_none() {
                            primary_name = Some(crate_name.clone());
                        }
                        member_crates.push((dir.to_string(), parsed));
                    }
                }
            }
        }
    }
    if let Some(name) = &root_crate.name {
        for bin in &root_crate.bins {
            binaries.insert(bin.clone());
            bin_packages
                .entry(bin.clone())
                .or_insert_with(|| name.clone());
        }
        if root_crate.autobins
            && root_crate.bins.is_empty()
            && !root_crate.explicit_main_bin
            && ctx.has(root, "src/main.rs")
        {
            binaries.insert(name.clone());
            bin_packages
                .entry(name.clone())
                .or_insert_with(|| name.clone());
        }
        if root_crate.autobins {
            for rel in ctx.rel_files(root) {
                if let Some(stem) = rel
                    .strip_prefix("src/bin/")
                    .and_then(|r| r.strip_suffix(".rs"))
                {
                    if !stem.contains('/') {
                        binaries.insert(stem.to_string());
                        bin_packages
                            .entry(stem.to_string())
                            .or_insert_with(|| name.clone());
                    }
                }
            }
        }
        has_lib |= ctx.has(root, "src/lib.rs");
    }
    // Do not treat a root helper binary as a second app when the root package owns it.
    let _ = member_crates;
    let has_bins = !binaries.is_empty();
    RustBinaryDiscovery {
        binaries: binaries.into_iter().collect(),
        has_lib: has_lib || (root_crate.name.is_none() && !has_bins),
        has_deps,
        members,
        primary: primary_name,
        bin_packages,
    }
}

fn rust_source_looks_like_server(ctx: &RepoContext, root: &str, binaries: &[String]) -> bool {
    let mut texts = Vec::new();
    for bin in binaries {
        texts.push(ctx.read_at(root, &format!("src/bin/{bin}.rs")));
    }
    texts.push(ctx.read_at(root, "src/main.rs"));
    texts.into_iter().flatten().any(|text| {
        [
            "axum::",
            "actix_web",
            "rocket::",
            "warp::",
            "TcpListener::bind",
            "hyper::Server",
            "hyper::server",
            "poem::",
            "tide::",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    })
}

pub struct RustProvider;

impl Provider for RustProvider {
    fn id(&self) -> &'static str {
        "rust"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Rust"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let Some(text) = ctx.read_at(root, "Cargo.toml") else {
            return Vec::new();
        };
        let root_crate = parse_cargo(&text);
        let RustBinaryDiscovery {
            binaries,
            has_lib,
            has_deps,
            members,
            primary,
            ..
        } = rust_binaries(ctx, root);
        let mut evidence = vec!["Cargo.toml".to_string()];
        if ctx.has(root, "Cargo.lock") {
            evidence.push("Cargo.lock".into());
        }
        if root_crate.has_workspace {
            evidence.push(format!(
                "Cargo workspace ({} resolved member crates)",
                members.len()
            ));
        }
        let mut detection = new_detection(
            "rust",
            "Rust",
            "rust",
            root,
            if root_crate.has_workspace { 0.98 } else { 0.96 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some("cargo".into());
        detection.build_system = Some("cargo".into());
        detection.toolchains = vec!["rust".into()];
        for bin in &binaries {
            detection.evidence.push(format!("binary: {bin}"));
        }
        if has_lib && binaries.is_empty() {
            detection.evidence.push("library crate".into());
            detection.kind = RuntimeKind::Library;
        } else if binaries.is_empty() {
            detection
                .evidence
                .push("no binary target discovered".into());
            detection.kind = RuntimeKind::Library;
        } else if rust_source_looks_like_server(ctx, root, &binaries) {
            detection.kind = RuntimeKind::Server;
        } else {
            detection.kind = RuntimeKind::Cli;
        }
        detection.metadata.insert("bins".into(), binaries.join(","));
        if let Some(primary) = primary {
            detection.metadata.insert("name".into(), primary);
        }
        if has_deps {
            detection
                .metadata
                .insert("has_dependencies".into(), "true".into());
        }
        if root_crate.has_workspace {
            detection
                .metadata
                .insert("workspace_wide".into(), "true".into());
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("rust", &["cargo", "rustc"], None)];
        plan.package_manager = Some("cargo".into());
        plan.build_system = Some("cargo".into());
        let root_crate = ctx
            .read_at(root, "Cargo.toml")
            .map(|t| parse_cargo(&t))
            .unwrap_or_default();
        let has_workspace =
            root_crate.has_workspace || detection.metadata.contains_key("workspace_wide");
        let RustBinaryDiscovery {
            binaries: bins,
            has_deps,
            bin_packages,
            ..
        } = rust_binaries(ctx, root);
        let bins: Vec<String> = if bins.is_empty() {
            detection
                .metadata
                .get("bins")
                .map(|s| {
                    s.split(',')
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            bins
        };
        let cargo_home = ctx.global(root, ".lingopack/cargo-home");
        let target_dir = ctx.global(root, ".lingopack/target");
        let vendor_present = ctx.exists_on_disk(root, "vendor");
        let cargo_home_present = ctx.exists_on_disk(root, ".lingopack/cargo-home");
        let offline_capable = vendor_present || cargo_home_present;
        let mut deps = Vec::new();
        if has_deps && !offline_capable {
            let fetch = if ctx.has(root, "Cargo.lock") {
                vec!["cargo", "fetch", "--locked"]
            } else {
                vec!["cargo", "fetch"]
            };
            let mut stage = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv(fetch)],
            )
            .with_desc("Fetch Cargo dependencies into an isolated CARGO_HOME")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[cargo_home.as_str()])
            .cache_paths(&[cargo_home.as_str()])
            .env("CARGO_HOME", &format!("${{WORKSPACE}}/{cargo_home}"))
            .env("CARGO_TERM_COLOR", "never");
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "Cargo.toml",
                    "Cargo.lock",
                    ".cargo/config.toml",
                    ".cargo/config",
                    "rust-toolchain.toml",
                    "rust-toolchain",
                    "**/Cargo.toml",
                ],
            );
            if ctx.has(root, "Cargo.lock") {
                let registry = format!("{cargo_home}/registry");
                let git = format!("{cargo_home}/git");
                stage = stage.package_store_paths("cargo", &[registry.as_str(), git.as_str()]);
            }
            plan.stages.push(stage);
            plan.cache_paths.push(cargo_home.clone());
            deps.push("install".into());
        }
        let lockfile = ctx.has(root, "Cargo.lock");
        // If dependencies are declared but there is no lockfile, Cargo must resolve them; keep the build stage network-free and let it fail closed under a deny policy unless lockfile is committed.
        let mut build_argv: Vec<String> = vec!["cargo".into(), "build".into(), "--release".into()];
        if lockfile {
            build_argv.push("--locked".into());
        }
        // For workspaces, compile only the package(s) that own the discovered
        // application binaries. `--workspace` builds unrelated members too;
        // selecting packages/bins keeps the artifact identical while avoiding
        // cold-build work on helper crates.
        let targeted_workspace = has_workspace
            && !bins.is_empty()
            && bins.iter().all(|bin| bin_packages.contains_key(bin));
        if targeted_workspace {
            let mut packages: BTreeSet<String> = BTreeSet::new();
            for bin in &bins {
                if let Some(package) = bin_packages.get(bin) {
                    packages.insert(package.clone());
                }
            }
            for package in packages {
                build_argv.push("--package".into());
                build_argv.push(package);
            }
            for bin in &bins {
                build_argv.push("--bin".into());
                build_argv.push(bin.clone());
            }
        } else if has_workspace {
            build_argv.push("--workspace".into());
        }
        if offline_capable {
            build_argv.push("--offline".into());
        }
        let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
        let mut build_stage =
            StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(refs)])
                .with_desc(if has_workspace {
                    "Compile the Cargo workspace application targets in fast release mode"
                } else {
                    "Compile the Rust crate in fast release mode"
                })
                .in_dir(root)
                .env("CARGO_HOME", &format!("${{WORKSPACE}}/{cargo_home}"))
                .env("CARGO_TARGET_DIR", &format!("${{WORKSPACE}}/{target_dir}"))
                .env("CARGO_TERM_COLOR", "never")
                .env("CARGO_PROFILE_RELEASE_STRIP", "symbols")
                // Cold-build speed profile: incremental compilation and
                // release LTO add significant compile/cache-save overhead,
                // while opt-level=2 and 256 codegen units still produce a
                // production-optimized binary. Explicit --env/[build.environment]
                // values can override these defaults.
                .env("CARGO_INCREMENTAL", "0")
                .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "2")
                .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "256")
                .env("CARGO_PROFILE_RELEASE_DEBUG", "false")
                .env("CARGO_PROFILE_RELEASE_LTO", "off")
                .outputs(&[target_dir.as_str()])
                .cache_paths(&[target_dir.as_str()]);
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        build_stage.kind = StageKind::Build;
        // Restore the target directory (and its incremental dir) on a full
        // stage-cache miss so Cargo rebuilds only changed crates.
        build_stage.cache.incremental_paths = vec![target_dir.clone()];
        plan.stages.push(build_stage);
        plan.cache_paths.push(target_dir.clone());

        let kind = detection.kind;
        if bins.is_empty() || kind == RuntimeKind::Library {
            plan.runtime_kind = RuntimeKind::Library;
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
            let mut exclude = vec![
                ctx.global(root, ".lingopack"),
                ctx.global(root, "lingopack-output"),
                ctx.global(root, "target"),
            ];
            exclude.retain(|p| p != &global_root);
            plan.artifact = ArtifactDraft {
                include: vec![global_root.clone()],
                exclude,
                auto_discover: false,
            };
            plan.output_directory = Some(global_root);
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        let mut includes = Vec::new();
        for bin in &bins {
            let bin_path = ctx.global(root, &format!(".lingopack/target/release/{bin}"));
            includes.push(bin_path);
        }
        plan.artifact = ArtifactDraft {
            include: includes,
            exclude: Vec::new(),
            auto_discover: false,
        };
        plan.output_directory = Some(ctx.global(root, ".lingopack/target/release"));
        if bins.len() > 1 {
            plan.runtime_kind = RuntimeKind::MultiService;
            let mut runtime = runtime_draft(RuntimeKind::MultiService, &[], &global_root);
            for bin in &bins {
                let component_name = lingopack_core::ids::sanitize_app_name(bin);
                runtime.components.push(RuntimeComponentDraft {
                    name: component_name,
                    kind: RuntimeKind::Cli,
                    command: vec![format!("./.lingopack/target/release/{bin}")],
                    working_directory: global_root.clone(),
                    port: None,
                    required_env: Vec::new(),
                    healthcheck: None,
                });
            }
            plan.runtime = runtime;
        } else {
            let bin = &bins[0];
            let command = [format!("./.lingopack/target/release/{bin}")];
            let cmd_refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(kind, &cmd_refs, &global_root);
            if kind == RuntimeKind::Server {
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        Some("3000"),
                        "TCP port the application should listen on",
                    ));
            }
            plan.runtime_kind = kind;
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::collect_test_files;
    use std::fs;

    fn write(root: &std::path::Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn explicit_workspace_bin_path_is_not_duplicated_as_default_bin() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\"]\n",
        );
        write(
            dir.path(),
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"demo\"\npath = \"src/main.rs\"\n",
        );
        write(dir.path(), "crates/app/src/main.rs", "fn main() {}\n");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = RustProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(
            detection.metadata.get("bins").map(String::as_str),
            Some("demo")
        );
        let plan = RustProvider.plan(&ctx, &detection).unwrap();
        assert_eq!(
            plan.artifact.include,
            vec![".lingopack/target/release/demo".to_string()]
        );
    }

    #[test]
    fn rust_plan_declares_incremental_target_and_cargo_store() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "Cargo.toml", "[package]\nname = \"rust-cache-test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde = \"1\"\n");
        write(
            dir.path(),
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\n",
        );
        write(
            dir.path(),
            "src/main.rs",
            "fn main() { println!(\"hi\"); }\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = RustProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = RustProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.inputs, vec!["Cargo.lock", "Cargo.toml"]);
        let store = install.cache.package_store.get("cargo").unwrap();
        assert!(store.contains(&".lingopack/cargo-home/registry".to_string()));
        assert!(store.contains(&".lingopack/cargo-home/git".to_string()));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build
            .cache
            .incremental_paths
            .contains(&".lingopack/target".to_string()));
        assert_eq!(
            build
                .environment
                .get("CARGO_INCREMENTAL")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_PROFILE_RELEASE_OPT_LEVEL")
                .map(String::as_str),
            Some("2")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
                .map(String::as_str),
            Some("256")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_PROFILE_RELEASE_DEBUG")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_PROFILE_RELEASE_LTO")
                .map(String::as_str),
            Some("off")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_PROFILE_RELEASE_STRIP")
                .map(String::as_str),
            Some("symbols")
        );
        assert_eq!(
            install.environment.get("CARGO_HOME").map(String::as_str),
            Some("${WORKSPACE}/.lingopack/cargo-home")
        );
        assert_eq!(
            build.environment.get("CARGO_HOME").map(String::as_str),
            Some("${WORKSPACE}/.lingopack/cargo-home")
        );
        assert_eq!(
            build
                .environment
                .get("CARGO_TARGET_DIR")
                .map(String::as_str),
            Some("${WORKSPACE}/.lingopack/target")
        );
    }

    #[test]
    fn workspace_build_selects_only_discovered_binary_packages() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/unused\"]\n",
        );
        write(
            dir.path(),
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"demo\"\npath = \"src/main.rs\"\n",
        );
        write(
            dir.path(),
            "crates/app/src/main.rs",
            "fn main() { println!(\"demo\"); }\n",
        );
        write(
            dir.path(),
            "crates/unused/Cargo.toml",
            "[package]\nname = \"unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(
            dir.path(),
            "crates/unused/src/lib.rs",
            "pub fn unused() {}\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = RustProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = RustProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let argv = &build.commands[0].argv;
        assert!(argv.windows(2).any(|pair| pair == ["--package", "app"]));
        assert!(argv.windows(2).any(|pair| pair == ["--bin", "demo"]));
        assert!(!argv.iter().any(|arg| arg == "--workspace"));
    }
}
