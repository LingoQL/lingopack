//! Built-in providers, declarative planning, and the language compatibility catalog.
//!
//! Providers never execute commands. They inspect the read-only repository view
//! and return a typed `ProviderPlan` that the planner validates and the policy
//! engine constrains.

pub mod build_systems;
pub mod catalog;
pub mod compiled;
pub mod dotnet;
pub mod go;
pub mod javascript;
pub mod jvm;
pub mod python;
pub mod rust;
pub mod scripting;
pub mod static_site;
pub mod tables;
pub mod util;

use std::collections::BTreeSet;

use lingopack_core::model::{Detection, ProviderPlan};
use lingopack_core::{Result, VERSION};

pub use util::RepoContext;

pub trait Provider: Send + Sync {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str {
        VERSION
    }
    fn languages(&self) -> Vec<&'static str>;
    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection>;
    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan>;
}

/// Providers that can own an application or language at a root, in priority order.
pub fn core_providers() -> Vec<Box<dyn Provider>> {
    let mut providers: Vec<Box<dyn Provider>> = vec![
        Box::new(javascript::NodeProvider),
        Box::new(javascript::BunProvider),
        Box::new(javascript::DenoProvider),
        Box::new(python::PythonProvider),
        Box::new(rust::RustProvider),
        Box::new(go::GoProvider),
        Box::new(jvm::JvmProvider),
        Box::new(dotnet::DotnetProvider),
        Box::new(compiled::CProvider),
        Box::new(compiled::SwiftProvider),
        Box::new(compiled::ZigProvider),
        Box::new(compiled::DartProvider),
        Box::new(compiled::CrystalProvider),
        Box::new(scripting::RubyProvider),
        Box::new(scripting::PhpProvider),
        Box::new(tables::ElixirProvider),
        Box::new(tables::GleamProvider),
        Box::new(tables::HaskellProvider),
        Box::new(tables::ShellProvider),
        Box::new(static_site::StaticProvider),
    ];
    providers.extend(tables::table_providers());
    providers
}

/// Every built-in provider including the existing-build-system adapter.
pub fn builtin_providers() -> Vec<Box<dyn Provider>> {
    let mut providers = core_providers();
    providers.push(Box::new(build_systems::BuildSystemProvider));
    providers
}

pub fn provider_by_id(id: &str) -> Option<Box<dyn Provider>> {
    let normalized = id.trim().to_ascii_lowercase();
    builtin_providers()
        .into_iter()
        .find(|provider| provider.id() == normalized)
}

fn detect_at_root(ctx: &RepoContext, root: &str) -> Vec<Detection> {
    let priority = build_systems::detect_priority(ctx, root);
    if !priority.is_empty() {
        return priority;
    }
    let mut detections: Vec<Detection> = Vec::new();
    for provider in core_providers() {
        for detection in provider.detect(ctx, root) {
            // A provider may not claim a different root than requested.
            if detection.root != root {
                continue;
            }
            if detection.evidence.is_empty() || detection.language.trim().is_empty() {
                continue;
            }
            let duplicate = detections.iter().any(|existing| {
                existing.provider_id == detection.provider_id
                    && existing.language == detection.language
                    && existing.framework == detection.framework
            });
            if !duplicate {
                detections.push(detection);
            }
        }
    }
    if detections.is_empty() {
        let adapter = build_systems::BuildSystemProvider;
        detections.extend(adapter.detect(ctx, root));
    }
    detections
}

fn discover_nested_roots(ctx: &RepoContext, has_root_detections: bool) -> Vec<String> {
    let manifests = [
        "package.json",
        "Cargo.toml",
        "go.mod",
        "pyproject.toml",
        "requirements.txt",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Gemfile",
        "composer.json",
        "mix.exs",
        "gleam.toml",
        "pubspec.yaml",
        "build.zig",
        "Package.swift",
        "shard.yml",
        "build.sbt",
        "Makefile",
        "CMakeLists.txt",
        "deno.json",
        "deno.jsonc",
        "main.py",
        "app.py",
        "manage.py",
        "index.html",
        "Staticfile",
    ];
    let service_prefixes = [
        "services",
        "apps",
        "packages",
        "workers",
        "functions",
        "cmd",
        "components",
        "examples",
    ];
    let mut roots = BTreeSet::new();
    for file in ctx.files {
        let name = file.rsplit('/').next().unwrap_or(file);
        let is_manifest = manifests.contains(&name)
            || name.ends_with(".csproj")
            || name.ends_with(".fsproj")
            || name.ends_with(".vbproj");
        if !is_manifest {
            continue;
        }
        let Some((dir, _)) = file.rsplit_once('/') else {
            continue;
        };
        if dir.is_empty() || dir == "." {
            continue;
        }
        let depth = dir.split('/').count();
        if has_root_detections {
            if depth > 3 {
                continue;
            }
            let first = dir.split('/').next().unwrap_or("");
            if !service_prefixes.contains(&first) {
                continue;
            }
        } else if depth > 2 {
            continue;
        }
        if dir.split('/').any(|component| {
            component == "node_modules" || component == "target" || component == "vendor"
        }) {
            continue;
        }
        roots.insert(dir.to_string());
    }
    roots.into_iter().collect()
}

/// Detect all applications in a repository, including conventional multi-service
/// layouts (`services/*`, `apps/*`, `packages/*`, and similar). Root detections
/// that declare a workspace-wide build stop nested scanning so workspace members
/// are not scheduled twice.
pub fn detect_all(ctx: &RepoContext) -> Vec<Detection> {
    let root_detections = detect_at_root(ctx, ".");
    let workspace_wide = root_detections.iter().any(|detection| {
        detection
            .metadata
            .get("workspace_wide")
            .is_some_and(|value| value == "true")
    });
    let mut all = root_detections.clone();
    if workspace_wide {
        return all;
    }
    let nested_roots = discover_nested_roots(ctx, !root_detections.is_empty());
    for root in nested_roots {
        for detection in detect_at_root(ctx, &root) {
            let duplicate = all.iter().any(|existing| {
                existing.root == detection.root
                    && existing.provider_id == detection.provider_id
                    && existing.language == detection.language
                    && existing.framework == detection.framework
            });
            if !duplicate {
                all.push(detection);
            }
        }
    }
    // Root-level detection stays first; other roots are ordered lexicographically.
    all.sort_by_key(|detection| {
        if detection.root == "." {
            String::new()
        } else {
            format!("1/{}", detection.root)
        }
    });
    all
}
