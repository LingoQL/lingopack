use std::collections::BTreeSet;

use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeComponentDraft, RuntimeKind,
    StageDraft, StageKind, StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

fn go_mod_info(ctx: &RepoContext, root: &str) -> (Option<String>, bool) {
    let Some(text) = ctx.read_at(root, "go.mod") else {
        return (None, false);
    };
    let mut module = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("module ") {
            module = Some(rest.trim().to_string());
        }
    }
    let has_requires = text
        .lines()
        .map(str::trim)
        .any(|l| l.starts_with("require ") || l.starts_with("require(") || l == "require (")
        || text.contains("\n\t") && text.contains(" v");
    (
        module,
        has_requires
            || ctx.has(root, "go.sum")
                && ctx
                    .read_at(root, "go.sum")
                    .is_some_and(|s| !s.trim().is_empty()),
    )
}

fn go_main_packages(ctx: &RepoContext, root: &str) -> Vec<(String, String)> {
    // Returns (binary name, relative package dir).
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for rel in ctx.files_with_extensions(root, &["go"]) {
        if rel.ends_with("_test.go") {
            continue;
        }
        let Some(text) = ctx.read_at(root, &rel) else {
            continue;
        };
        let is_main = text.lines().take(80).any(|l| l.trim() == "package main");
        if !is_main {
            continue;
        }
        let dir = rel
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or(".")
            .to_string();
        dirs.insert(dir);
    }
    let mut out = Vec::new();
    for dir in dirs {
        let name = if dir == "." {
            ctx.read_at(root, "go.mod")
                .and_then(|t| {
                    t.lines()
                        .find_map(|l| l.trim().strip_prefix("module ").map(str::to_string))
                })
                .and_then(|m| m.rsplit('/').next().map(str::to_string))
                .unwrap_or_else(|| "app".into())
        } else {
            dir.rsplit('/').next().unwrap_or("app").to_string()
        };
        out.push((
            lingopack_core::ids::sanitize_app_name(&name),
            if dir == "." { ".".into() } else { dir },
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn go_source_looks_like_server(ctx: &RepoContext, root: &str) -> bool {
    for rel in ctx.files_with_extensions(root, &["go"]) {
        if let Some(text) = ctx.read_at(root, &rel) {
            if [
                "ListenAndServe",
                "gin.Default(",
                "gin.New(",
                "fiber.New(",
                "echo.New(",
                "http.Server{",
                "http.HandleFunc(",
                "grpc.NewServer(",
            ]
            .iter()
            .any(|n| text.contains(n))
            {
                return true;
            }
        }
    }
    false
}

fn go_has_cgo(ctx: &RepoContext, root: &str) -> bool {
    for rel in ctx.files_with_extensions(root, &["go"]) {
        if let Some(text) = ctx.read_at(root, &rel) {
            if text.lines().any(|l| l.trim() == "import \"C\"") {
                return true;
            }
        }
    }
    false
}

pub struct GoProvider;

impl Provider for GoProvider {
    fn id(&self) -> &'static str {
        "go"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Go"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        if !ctx.has(root, "go.mod") {
            return Vec::new();
        }
        let (module, has_deps) = go_mod_info(ctx, root);
        let mains = go_main_packages(ctx, root);
        let lib_only = mains.is_empty()
            && ctx
                .files_with_extensions(root, &["go"])
                .iter()
                .any(|f| !f.ends_with("_test.go"));
        if mains.is_empty() && !lib_only {
            return Vec::new();
        }
        let mut evidence = vec!["go.mod".to_string()];
        if ctx.has(root, "go.sum") {
            evidence.push("go.sum".into());
        }
        if let Some(module) = &module {
            evidence.push(format!("module: {module}"));
        }
        for (name, dir) in &mains {
            evidence.push(format!("main package: {name} ({dir})"));
        }
        if lib_only {
            evidence.push("library package (no package main)".into());
        }
        let mut detection = new_detection(
            "go",
            "Go",
            "go",
            root,
            0.97,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some("go".into());
        detection.build_system = Some("go build".into());
        detection.toolchains = vec!["go".into()];
        detection.kind = if lib_only {
            RuntimeKind::Library
        } else if go_source_looks_like_server(ctx, root) {
            RuntimeKind::Server
        } else {
            RuntimeKind::Cli
        };
        detection.metadata.insert(
            "bins".into(),
            mains
                .iter()
                .map(|(name, dir)| format!("{name}={dir}"))
                .collect::<Vec<_>>()
                .join(","),
        );
        if has_deps {
            detection
                .metadata
                .insert("has_dependencies".into(), "true".into());
        }
        if let Some(module) = module {
            detection.metadata.insert(
                "name".into(),
                module.rsplit('/').next().unwrap_or("app").to_string(),
            );
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("go", &["go"], None)];
        plan.package_manager = Some("go".into());
        plan.build_system = Some("go build".into());
        let (_module, has_deps) = go_mod_info(ctx, root);
        let has_deps = has_deps || detection.metadata.contains_key("has_dependencies");
        let mains: Vec<(String, String)> = detection
            .metadata
            .get("bins")
            .map(|s| {
                s.split(',')
                    .filter_map(|entry| {
                        let (a, b) = entry.split_once('=')?;
                        Some((a.to_string(), b.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let vendor = ctx.exists_on_disk(root, "vendor");
        let modcache_present = ctx.exists_on_disk(root, ".lingopack/gomodcache");
        let mut deps = Vec::new();
        let env_prefix = "${WORKSPACE}";
        let modcache = ctx.global(root, ".lingopack/gomodcache");
        let gocache = ctx.global(root, ".lingopack/gocache");
        let gopath = ctx.global(root, ".lingopack/gopath");
        let go_locked = ctx.has(root, "go.sum") || ctx.has(root, "go.work.sum");
        if has_deps && !vendor && !modcache_present {
            let mut stage = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv(["go", "mod", "download"])],
            )
            .with_desc("Download Go modules into a tenant-isolated cache")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[modcache.as_str()])
            .cache_paths(&[modcache.as_str()])
            .env("GOMODCACHE", &format!("{env_prefix}/{modcache}"))
            .env("GOCACHE", &format!("{env_prefix}/{gocache}"))
            .env("GOPATH", &format!("{env_prefix}/{gopath}"))
            .env("GOTOOLCHAIN", "local");
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "go.mod",
                    "go.sum",
                    "go.work",
                    "go.work.sum",
                    "vendor/modules.txt",
                ],
            );
            if go_locked {
                stage = stage.package_store_paths("go", &[modcache.as_str()]);
            }
            plan.stages.push(stage);
            plan.cache_paths.push(modcache.clone());
            deps.push("install".into());
        }
        let mut build_commands = Vec::new();
        if mains.is_empty() {
            build_commands.push(CommandDraft::argv([
                "go",
                "build",
                "-trimpath",
                "-buildvcs=false",
                "./...",
            ]));
        } else {
            for (name, dir) in &mains {
                let pkg = if dir == "." {
                    ".".to_string()
                } else {
                    format!("./{dir}")
                };
                let out = format!(".lingopack/out/{name}");
                let mut argv: Vec<&str> = vec![
                    "go",
                    "build",
                    "-trimpath",
                    "-buildvcs=false",
                    "-ldflags=-s -w -buildid=",
                    "-o",
                    &out,
                    &pkg,
                ];
                if vendor {
                    argv.insert(2, "-mod=vendor");
                }
                build_commands.push(CommandDraft::argv(argv));
            }
        }
        let out_dir = ctx.global(root, ".lingopack/out");
        let mut build_stage = StageDraft::new("build", StageKind::Build, build_commands)
            .with_desc("Compile Go binaries with trimmed paths and stripped symbols")
            .in_dir(root)
            .outputs(&[out_dir.as_str()])
            .cache_paths(&[out_dir.as_str()])
            .env("GOMODCACHE", &format!("{env_prefix}/{modcache}"))
            .env("GOCACHE", &format!("{env_prefix}/{gocache}"))
            .env("GOPATH", &format!("{env_prefix}/{gopath}"))
            .env("GOTOOLCHAIN", "local")
            .env("GOTELEMETRY", "off");
        if !go_has_cgo(ctx, root) {
            build_stage
                .environment
                .insert("CGO_ENABLED".into(), "0".into());
        }
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        build_stage.cache.incremental_paths = vec![gocache.clone()];
        if go_locked {
            build_stage = build_stage.package_store_paths("go", &[modcache.as_str()]);
        }
        if mains.is_empty() || detection.kind == RuntimeKind::Library {
            // `go build ./...` for a library-only module creates no
            // `.lingopack/out` directory; caching a missing path would never
            // store a successful entry. Cache the validation result instead.
            build_stage.outputs.clear();
            build_stage.cache.paths.clear();
        }
        plan.stages.push(build_stage);
        plan.cache_paths.push(out_dir.clone());
        let kind = detection.kind;
        if mains.is_empty() || kind == RuntimeKind::Library {
            plan.runtime_kind = RuntimeKind::Library;
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
            plan.artifact = ArtifactDraft {
                include: vec![global_root.clone()],
                exclude: vec![
                    ctx.global(root, ".lingopack"),
                    ctx.global(root, "lingopack-output"),
                ],
                auto_discover: false,
            };
            plan.output_directory = Some(global_root);
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        let mut includes = Vec::new();
        for (name, _) in &mains {
            includes.push(ctx.global(root, &format!(".lingopack/out/{name}")));
        }
        plan.artifact = ArtifactDraft {
            include: includes,
            exclude: Vec::new(),
            auto_discover: false,
        };
        plan.output_directory = Some(out_dir);
        if mains.len() > 1 {
            plan.runtime_kind = RuntimeKind::MultiService;
            let mut runtime = runtime_draft(RuntimeKind::MultiService, &[], &global_root);
            for (name, _) in &mains {
                runtime.components.push(RuntimeComponentDraft {
                    name: name.clone(),
                    kind: RuntimeKind::Cli,
                    command: vec![format!("./.lingopack/out/{name}")],
                    working_directory: global_root.clone(),
                    port: None,
                    required_env: Vec::new(),
                    healthcheck: None,
                });
            }
            plan.runtime = runtime;
        } else {
            let (name, _) = &mains[0];
            let command = [format!("./.lingopack/out/{name}")];
            let cmd_refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(kind, &cmd_refs, &global_root);
            if kind == RuntimeKind::Server {
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        Some("8080"),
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
    fn go_plan_declares_gocache_incremental_and_gomodcache_store() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "go.mod",
            "module example.com/cachetest\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
        );
        write(dir.path(), "go.sum", "example.com/dep v1.0.0 h1:abc=\n");
        write(dir.path(), "main.go", "package main\n\nfunc main() {}\n");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = GoProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = GoProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.inputs, vec!["go.mod", "go.sum"]);
        assert!(install
            .cache
            .package_store
            .get("go")
            .unwrap()
            .contains(&".lingopack/gomodcache".to_string()));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build
            .cache
            .incremental_paths
            .contains(&".lingopack/gocache".to_string()));
        assert!(build
            .cache
            .package_store
            .get("go")
            .unwrap()
            .contains(&".lingopack/gomodcache".to_string()));
    }
}
