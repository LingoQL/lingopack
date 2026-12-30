use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

fn project_extensions() -> [&'static str; 3] {
    ["csproj", "fsproj", "vbproj"]
}

fn find_project(ctx: &RepoContext, root: &str) -> Option<(String, String)> {
    if let Some(sln) = ctx.first_existing(root, &["solution.sln"]) {
        return Some((sln, "sln".into()));
    }
    for rel in ctx.rel_files(root) {
        if rel.to_ascii_lowercase().ends_with(".sln") && !rel.contains('/') {
            return Some((rel, "sln".into()));
        }
    }
    // Root project first, then conventional project directories.
    let exts = project_extensions();
    let mut candidates = Vec::new();
    for rel in ctx.rel_files(root) {
        let lower = rel.to_ascii_lowercase();
        if exts.iter().any(|ext| lower.ends_with(&format!(".{ext}"))) {
            candidates.push(rel);
        }
    }
    candidates.sort_by_key(|rel| (rel.matches('/').count(), rel.clone()));
    candidates
        .into_iter()
        .next()
        .map(|rel| (rel, "project".into()))
}

fn summarize_projects(ctx: &RepoContext, root: &str) -> (bool, bool, bool, String) {
    // Returns (has_packages, is_web, is_exe, all_text).
    let mut has_packages =
        ctx.has(root, "Directory.Packages.props") || ctx.has(root, "packages.lock.json");
    let mut is_web = false;
    let mut is_exe = false;
    let mut all_text = String::new();
    for rel in ctx.rel_files(root) {
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".csproj")
            || lower.ends_with(".fsproj")
            || lower.ends_with(".vbproj")
            || lower.ends_with(".props")
            || lower.ends_with(".cs")
            || lower.ends_with(".fs")
            || lower.ends_with(".vb")
        {
            if let Some(text) = ctx.read_at(root, &rel) {
                if text.contains("PackageReference") || text.contains("PackageVersion") {
                    has_packages = true;
                }
                if text.contains("Microsoft.NET.Sdk.Web")
                    || text.contains("Microsoft.NET.Sdk.Razor")
                    || text.contains("Microsoft.NET.Sdk.Worker")
                {
                    is_web = true;
                }
                if text.contains("<OutputType>Exe</OutputType>")
                    || text.contains("<OutputType>WinExe</OutputType>")
                    || text.contains("WebApplication.CreateBuilder")
                    || text.contains("CreateHostBuilder")
                    || text.contains("WebHost.CreateDefaultBuilder")
                    || text.contains("Host.CreateDefaultBuilder")
                {
                    is_exe = true;
                }
                if all_text.len() < 2 * 1024 * 1024 {
                    all_text.push_str(&text);
                    all_text.push('\n');
                }
            }
        }
    }
    (has_packages, is_web, is_exe, all_text)
}

pub struct DotnetProvider;

impl Provider for DotnetProvider {
    fn id(&self) -> &'static str {
        "dotnet"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["C#", ".NET", "F#", "Visual Basic .NET"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let project = find_project(ctx, root);
        let sources = ctx.files_with_extensions(root, &["cs", "fs", "vb"]);
        if project.is_none() && sources.is_empty() {
            return Vec::new();
        }
        if project.is_none() {
            let other = [
                "package.json",
                "Cargo.toml",
                "go.mod",
                "pyproject.toml",
                "requirements.txt",
                "pom.xml",
                "build.gradle",
                "Gemfile",
                "composer.json",
                "mix.exs",
                "gleam.toml",
                "Package.swift",
            ];
            if other.iter().any(|m| ctx.has(root, m)) {
                return Vec::new();
            }
        }
        let rel_files = ctx.rel_files(root);
        let language = if rel_files
            .iter()
            .any(|f| f.ends_with(".fsproj") || f.ends_with(".fs"))
            && !rel_files
                .iter()
                .any(|f| f.ends_with(".csproj") || f.ends_with(".cs"))
        {
            "F#"
        } else if rel_files
            .iter()
            .any(|f| f.ends_with(".vbproj") || f.ends_with(".vb"))
            && !rel_files
                .iter()
                .any(|f| f.ends_with(".csproj") || f.ends_with(".cs"))
        {
            "Visual Basic .NET"
        } else {
            "C#"
        };
        let (has_packages, is_web, is_exe, _text) = summarize_projects(ctx, root);
        let mut evidence = Vec::new();
        if let Some((target, kind)) = &project {
            evidence.push(format!("dotnet {kind}: {target}"));
        }
        if !sources.is_empty() {
            evidence.push(format!("{} {language} source file(s)", sources.len()));
        }
        if ctx.has(root, "global.json") {
            evidence.push("global.json".into());
        }
        if has_packages {
            evidence.push("NuGet package references present".into());
        }
        let mut detection = new_detection(
            "dotnet",
            language,
            "dotnet",
            root,
            0.95,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some("nuget".into());
        detection.build_system = Some("dotnet".into());
        detection.toolchains = vec!["dotnet".into()];
        detection.kind = if is_web {
            RuntimeKind::Server
        } else if is_exe || project.is_some() {
            RuntimeKind::Cli
        } else {
            RuntimeKind::Library
        };
        detection.metadata.insert(
            "target".into(),
            project
                .as_ref()
                .map(|(target, _)| target.clone())
                .unwrap_or_else(|| ".".into()),
        );
        detection.metadata.insert(
            "has_packages".into(),
            if has_packages {
                "true".into()
            } else {
                "false".into()
            },
        );
        detection.metadata.insert(
            "is_exe".into(),
            if is_exe || is_web {
                "true".into()
            } else {
                "false".into()
            },
        );
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let target = detection
            .metadata
            .get("target")
            .cloned()
            .unwrap_or_else(|| ".".into());
        let has_packages = detection
            .metadata
            .get("has_packages")
            .is_some_and(|v| v == "true");
        let is_exe = detection
            .metadata
            .get("is_exe")
            .is_some_and(|v| v == "true");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("dotnet", &["dotnet"], None)];
        plan.package_manager = Some("nuget".into());
        plan.build_system = Some("dotnet".into());
        let out_dir = ctx.global(root, ".lingopack/out");
        let nuget_cache = ctx.global(root, ".lingopack/nuget");
        let mut argv: Vec<String> = vec![
            "dotnet".into(),
            "publish".into(),
            target.clone(),
            "-c".into(),
            "Release".into(),
            "-o".into(),
            ".lingopack/out".into(),
            "--nologo".into(),
        ];
        if !has_packages {
            argv.push("--ignore-failed-sources".into());
        }
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let mut build_stage =
            StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(refs)])
                .with_desc("Publish the .NET application in Release configuration")
                .in_dir(root)
                .outputs(&[out_dir.as_str()])
                .cache_paths(&[out_dir.as_str(), nuget_cache.as_str()]);
        if has_packages {
            build_stage = build_stage.with_network(StageNetwork::Registries);
        }
        build_stage.inputs = vec![global_root.clone()];
        build_stage
            .environment
            .insert("DOTNET_CLI_TELEMETRY_OPTOUT".into(), "1".into());
        build_stage
            .environment
            .insert("DOTNET_NOLOGO".into(), "1".into());
        build_stage.environment.insert(
            "NUGET_PACKAGES".into(),
            format!("${{WORKSPACE}}/{nuget_cache}"),
        );
        build_stage
            .environment
            .insert("NuGetAudit".into(), "false".into());
        // Restore the NuGet package cache and the MSBuild intermediate `obj`
        // trees across source edits. Solution builds can contain many projects;
        // discover each project directory instead of only handling a single
        // project target.
        let mut incremental_paths = vec![nuget_cache.clone()];
        if !target.to_ascii_lowercase().ends_with(".sln") {
            let project_dir = target.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(".");
            let obj_dir = if project_dir == "." {
                ctx.global(root, "obj")
            } else {
                ctx.global(root, &format!("{project_dir}/obj"))
            };
            incremental_paths.push(obj_dir);
        } else {
            let mut project_dirs: Vec<String> = Vec::new();
            for file in ctx.rel_files(root) {
                let lower = file.to_ascii_lowercase();
                if !(lower.ends_with(".csproj")
                    || lower.ends_with(".fsproj")
                    || lower.ends_with(".vbproj")
                    || lower.ends_with(".proj"))
                {
                    continue;
                }
                let dir = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                if !project_dirs.iter().any(|existing| existing == dir) {
                    project_dirs.push(dir.to_string());
                }
            }
            if project_dirs.is_empty() {
                project_dirs.push(String::new());
            }
            project_dirs.sort();
            for dir in project_dirs {
                let obj = if dir.is_empty() {
                    "obj".to_string()
                } else {
                    format!("{dir}/obj")
                };
                incremental_paths.push(ctx.global(root, &obj));
            }
        }
        incremental_paths.sort();
        incremental_paths.dedup();
        build_stage.cache.incremental_paths = incremental_paths;
        if has_packages {
            build_stage = build_stage.package_store_paths("nuget", &[nuget_cache.as_str()]);
        }
        plan.stages.push(build_stage);
        plan.cache_paths.push(out_dir.clone());
        plan.cache_paths.push(nuget_cache);
        plan.artifact = ArtifactDraft {
            include: vec![out_dir.clone()],
            exclude: Vec::new(),
            auto_discover: false,
        };
        plan.output_directory = Some(out_dir.clone());
        let kind = detection.kind;
        if kind == RuntimeKind::Library || !is_exe && kind != RuntimeKind::Server {
            plan.runtime_kind = RuntimeKind::Library;
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &out_dir);
        } else {
            let command = ["dotnet".into(), "${ARTIFACT}".into()];
            let refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(kind, &refs, &out_dir);
            plan.runtime_kind = kind;
            if kind == RuntimeKind::Server {
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "ASPNETCORE_URLS",
                        Some("http://0.0.0.0:8080"),
                        "Addresses the ASP.NET Core server should bind",
                    ));
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        None,
                        "Optional platform port; map it into ASPNETCORE_URLS",
                    ));
            }
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}
