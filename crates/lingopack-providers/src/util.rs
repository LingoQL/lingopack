use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, EnvRequirement, ProviderPlan, RuntimeDraft,
    RuntimeKind, StageDraft, StageKind, StageNetwork, ToolchainRequirement,
};
use serde_json::Value;

/// POSIX-shell expression that resolves available CPU parallelism for build
/// tools that default to single-threaded execution (GNU make, autotools, SCons).
pub const PARALLEL_JOBS_SHELL: &str =
    "$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)";

/// Everything a provider may inspect. Providers are pure planners: they never
/// execute commands, open sockets, or mutate the repository.
#[derive(Clone, Copy)]
pub struct RepoContext<'a> {
    pub root: &'a Path,
    /// Sorted workspace-relative POSIX paths, excluding VCS, heavy caches, and
    /// dependency directories.
    pub files: &'a [String],
}

impl<'a> RepoContext<'a> {
    /// Workspace-relative path for a path relative to a detection root.
    pub fn global(&self, root: &str, relative: &str) -> String {
        global_path(root, relative)
    }

    /// Files under a detection root, relative to that root.
    pub fn rel_files(&self, root: &str) -> Vec<String> {
        let prefix = if root == "." || root.is_empty() {
            String::new()
        } else {
            format!("{root}/")
        };
        self.files
            .iter()
            .filter_map(|path| path.strip_prefix(&prefix).map(|rest| rest.to_string()))
            .collect()
    }

    pub fn has(&self, root: &str, relative: &str) -> bool {
        let target = global_path(root, relative);
        self.files.binary_search(&target).is_ok()
    }

    pub fn read_at(&self, root: &str, relative: &str) -> Option<String> {
        let workspace_rel = global_path(root, relative);
        let path = self.root.join(&workspace_rel);
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > 2 * 1024 * 1024
        {
            return None;
        }
        fs::read_to_string(path).ok()
    }

    pub fn read_json(&self, root: &str, relative: &str) -> Option<Value> {
        let text = self.read_at(root, relative)?;
        let cleaned = strip_jsonc(&text);
        serde_json::from_str(&cleaned).ok()
    }

    pub fn read_toml(&self, root: &str, relative: &str) -> Option<toml::Value> {
        self.read_at(root, relative)?.parse().ok()
    }

    pub fn package_json(&self, root: &str) -> Option<Value> {
        self.read_json(root, "package.json")
    }

    /// First existing path relative to root from a candidate list.
    pub fn first_existing(&self, root: &str, candidates: &[&str]) -> Option<String> {
        candidates
            .iter()
            .find(|c| self.has(root, c))
            .map(|c| (*c).to_string())
    }

    /// All relative paths under root with one of the given extensions.
    pub fn files_with_extensions(&self, root: &str, extensions: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = self
            .rel_files(root)
            .into_iter()
            .filter(|path| {
                let lower = path.to_ascii_lowercase();
                extensions.iter().any(|ext| {
                    lower.ends_with(&format!(
                        ".{}",
                        ext.trim_start_matches('.').to_ascii_lowercase()
                    ))
                })
            })
            .collect();
        out.sort();
        out
    }

    /// True if a path exists on disk under root (even if omitted from the source
    /// file list, such as `node_modules`).
    pub fn exists_on_disk(&self, root: &str, relative: &str) -> bool {
        fs::symlink_metadata(self.root.join(global_path(root, relative))).is_ok()
    }
}

pub fn global_path(root: &str, relative: &str) -> String {
    let relative = relative.trim_start_matches("./");
    let root = root.trim_end_matches('/');
    match (
        root.is_empty() || root == ".",
        relative.is_empty() || relative == ".",
    ) {
        (true, true) => ".".into(),
        (true, false) => relative.to_string(),
        (false, true) => root.to_string(),
        (false, false) => format!("{root}/{relative}"),
    }
}

/// Strip `//`, `/* */` comments and trailing commas from JSONC outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut without_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            without_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            without_comments.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        without_comments.push(c);
        i += 1;
    }
    // Remove trailing commas outside strings.
    let chars: Vec<char> = without_comments.chars().collect();
    let mut out = String::with_capacity(without_comments.len());
    let mut in_string = false;
    let mut escaped = false;
    for idx in 0..chars.len() {
        let c = chars[idx];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            continue;
        }
        if c == ',' {
            let mut j = idx + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                continue;
            }
        }
        out.push(c);
    }
    out
}

pub fn pkg_scripts(package: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(scripts) = package.get("scripts").and_then(Value::as_object) {
        for (key, value) in scripts {
            if let Some(text) = value.as_str() {
                out.insert(key.clone(), text.to_string());
            }
        }
    }
    out
}

pub fn pkg_dependencies(package: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for key in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(map) = package.get(key).and_then(Value::as_object) {
            for name in map.keys() {
                out.insert(name.clone());
            }
        }
    }
    out
}

pub fn pkg_has_dep(package: &Value, names: &[&str]) -> bool {
    let deps = pkg_dependencies(package);
    names.iter().any(|name| deps.contains(*name))
}

pub fn pkg_has_runtime_deps(package: &Value) -> bool {
    let optional = package
        .get("optionalDependencies")
        .and_then(Value::as_object);
    let deps = package.get("dependencies").and_then(Value::as_object);
    deps.is_some_and(|m| !m.is_empty()) || optional.is_some_and(|m| !m.is_empty())
}

pub fn pkg_has_any_deps(package: &Value) -> bool {
    !pkg_dependencies(package).is_empty()
}

pub fn pkg_bin_value(package: &Value) -> Option<String> {
    match package.get("bin") {
        Some(Value::String(path)) => Some(path.clone()),
        Some(Value::Object(map)) => map.values().find_map(Value::as_str).map(str::to_string),
        _ => None,
    }
}

pub fn new_detection(
    provider_id: &str,
    language: &str,
    ecosystem: &str,
    root: &str,
    confidence: f32,
    evidence: &[&str],
) -> Detection {
    Detection {
        provider_id: provider_id.into(),
        language: language.into(),
        ecosystem: ecosystem.into(),
        framework: None,
        package_manager: None,
        build_system: None,
        kind: RuntimeKind::Unknown,
        confidence,
        root: root.into(),
        evidence: evidence.iter().map(|s| s.to_string()).collect(),
        toolchains: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn base_plan(detection: &Detection) -> ProviderPlan {
    ProviderPlan {
        provider_id: detection.provider_id.clone(),
        language: detection.language.clone(),
        framework: detection.framework.clone(),
        runtime_kind: detection.kind,
        stages: Vec::new(),
        artifact: ArtifactDraft::default(),
        runtime: RuntimeDraft::default(),
        toolchains: Vec::new(),
        package_manager: detection.package_manager.clone(),
        build_system: detection.build_system.clone(),
        environment: BTreeMap::new(),
        output_directory: None,
        cache_paths: Vec::new(),
        container_image: None,
    }
}

pub fn build_stage(id: &str, description: &str, argv: &[&str], root: &str) -> StageDraft {
    StageDraft::new(
        id,
        StageKind::Build,
        vec![CommandDraft::argv(argv.iter().copied())],
    )
    .with_desc(description)
    .in_dir(root)
}

pub fn shell_build_stage(id: &str, description: &str, script: &str, root: &str) -> StageDraft {
    StageDraft::new(id, StageKind::Build, vec![CommandDraft::shell(script)])
        .with_desc(description)
        .in_dir(root)
}

pub fn install_stage(id: &str, description: &str, argv: &[&str], root: &str) -> StageDraft {
    StageDraft::new(
        id,
        StageKind::Install,
        vec![CommandDraft::argv(argv.iter().copied())],
    )
    .with_desc(description)
    .in_dir(root)
    .with_network(StageNetwork::Registries)
}

pub fn runtime_draft(kind: RuntimeKind, command: &[&str], working_directory: &str) -> RuntimeDraft {
    RuntimeDraft {
        kind,
        command: command.iter().map(|s| s.to_string()).collect(),
        working_directory: working_directory.into(),
        ..RuntimeDraft::default()
    }
}

pub fn env_optional(name: &str, default: Option<&str>, description: &str) -> EnvRequirement {
    EnvRequirement::optional(name, default, description)
}

pub fn node_pm_command(pm: &str, subcommand: &str) -> Vec<String> {
    // pnpm/yarn are provisioned directly by the Node provider (no Corepack).
    // Build-time commands invoke the provisioned JS entry explicitly; runtime
    // commands use the manager exposed on PATH by the generated image or the
    // developer's toolchain.
    match (pm, subcommand) {
        ("pnpm", "exec") => vec!["pnpm".into(), "exec".into()],
        ("yarn", "exec") => vec!["yarn".into()],
        ("bun", "exec") => vec!["bunx".into()],
        (_, "exec") => vec!["npm".into(), "exec".into(), "--".into()],
        ("pnpm", "run") => vec!["pnpm".into(), "run".into()],
        ("yarn", "run") => vec!["yarn".into(), "run".into()],
        ("bun", "run") => vec!["bun".into(), "run".into()],
        (_, "run") => vec!["npm".into(), "run".into()],
        ("pnpm", _) => vec!["pnpm".into(), subcommand.into()],
        ("yarn", _) => vec!["yarn".into(), subcommand.into()],
        ("bun", _) => vec!["bun".into(), subcommand.into()],
        (_, _) => vec!["npm".into(), subcommand.into()],
    }
}

pub fn split_command(command: &str) -> Vec<String> {
    // Conservative shell-like splitter for simple provider commands. Config
    // commands are executed by /bin/sh inside the sandbox instead.
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in command.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '\\' => escaped = true,
            None if c.is_whitespace() => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            None => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

pub fn toolchain(id: &str, executables: &[&str], version: Option<&str>) -> ToolchainRequirement {
    let mut requirement = ToolchainRequirement::builtin(id, executables);
    if let Some(version) = version {
        requirement.version = Some(version.into());
    }
    requirement
}

/// Minimal wildcard matcher for manifest candidate lists: `*` matches any
/// sequence (including `/`) and `?` matches one character.
fn candidate_matches(path: &str, pattern: &str) -> bool {
    fn rec(pattern: &[char], value: &[char]) -> bool {
        match (pattern.first(), value.first()) {
            (None, None) => true,
            (Some('*'), _) => {
                rec(&pattern[1..], value) || (!value.is_empty() && rec(pattern, &value[1..]))
            }
            (Some('?'), Some(_)) => rec(&pattern[1..], &value[1..]),
            (Some(p), Some(v)) if p == v => rec(&pattern[1..], &value[1..]),
            _ => false,
        }
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = path.chars().collect();
    rec(&pattern, &value)
}

/// True when any of the candidate manifest/lock paths exists under the
/// detection root. Supports simple `*`/`?` wildcards against snapshot files.
pub fn has_any_manifest(ctx: &RepoContext, root: &str, candidates: &[&str]) -> bool {
    let rel_files = ctx.rel_files(root);
    candidates.iter().any(|candidate| {
        let candidate = candidate.trim_start_matches("./");
        if candidate.contains('*') || candidate.contains('?') {
            rel_files
                .iter()
                .any(|rel| candidate_matches(rel, candidate))
        } else {
            ctx.has(root, candidate)
        }
    })
}

/// Build a conservative dependency-install input list from manifest, lockfile
/// and package-manager config files. When at least one candidate exists only
/// those files are included (so source edits do not invalidate dependency
/// caches); otherwise falls back to the whole detection root.
pub fn manifest_inputs(ctx: &RepoContext, root: &str, candidates: &[&str]) -> Vec<String> {
    let rel_files = ctx.rel_files(root);
    let mut inputs: Vec<String> = Vec::new();
    for candidate in candidates {
        let candidate = candidate.trim_start_matches("./");
        if candidate.is_empty() {
            continue;
        }
        if candidate.contains('*') || candidate.contains('?') {
            for rel in &rel_files {
                if candidate_matches(rel, candidate) {
                    inputs.push(ctx.global(root, rel));
                }
            }
        } else if ctx.has(root, candidate) {
            inputs.push(ctx.global(root, candidate));
        }
    }
    inputs.sort();
    inputs.dedup();
    if inputs.is_empty() {
        inputs.push(ctx.global(root, "."));
    }
    inputs
}

/// Collect the sorted workspace-relative file list a `RepoContext` expects.
/// Test-only helper shared by provider unit tests.
#[cfg(test)]
pub(crate) fn collect_test_files(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let Some(relative) = relative.to_str() else {
                continue;
            };
            let relative = relative.replace('\\', "/");
            if path.is_dir() {
                walk(&path, root, out);
            } else {
                out.push(relative);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// True when the root carries an existing build-system definition that should
/// be orchestrated by the build-system adapter instead of a generic compiler table.
pub fn has_build_system_manifest(ctx: &RepoContext, root: &str) -> bool {
    [
        "CMakeLists.txt",
        "meson.build",
        "build.ninja",
        "Makefile",
        "makefile",
        "GNUmakefile",
        "WORKSPACE",
        "WORKSPACE.bazel",
        "MODULE.bazel",
        "BUILD.bazel",
        ".buckconfig",
        "BUCK",
        "pants.toml",
        "plz.toml",
        ".plzconfig",
        "SConstruct",
        "flake.nix",
        "default.nix",
        "Earthfile",
        "Taskfile.yml",
        "Taskfile.yaml",
        "justfile",
        "Justfile",
        ".justfile",
        "turbo.json",
        "nx.json",
        "lerna.json",
        "rush.json",
        "lage.config.js",
        "configure.ac",
    ]
    .iter()
    .any(|name| ctx.has(root, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_stripper_handles_comments_trailing_commas_and_strings() {
        let input = r#"{ // comment
          "url": "https://example.test/a//b", /* block */
          "items": [1, 2,],
        }"#;
        let parsed: Value = serde_json::from_str(&strip_jsonc(input)).unwrap();
        assert_eq!(parsed["url"], "https://example.test/a//b");
        assert_eq!(parsed["items"][1], 2);
    }

    #[test]
    fn global_paths_are_stable() {
        assert_eq!(global_path(".", "dist"), "dist");
        assert_eq!(global_path("services/api", "dist"), "services/api/dist");
        assert_eq!(global_path("services/api", "."), "services/api");
        assert_eq!(global_path(".", "."), ".");
    }

    #[test]
    fn split_command_handles_quotes() {
        assert_eq!(
            split_command("npm run build -- --mode 'production mode'"),
            vec!["npm", "run", "build", "--", "--mode", "production mode"]
        );
    }

    #[test]
    fn manifest_inputs_narrow_to_present_manifests_and_fall_back_to_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        fs::write(dir.path().join("src.ts"), "export {};").unwrap();
        let files = vec![
            "package-lock.json".to_string(),
            "package.json".to_string(),
            "src.ts".to_string(),
        ];
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let inputs = manifest_inputs(
            &ctx,
            ".",
            &["package.json", "package-lock.json", "yarn.lock"],
        );
        assert_eq!(inputs, vec!["package-lock.json", "package.json"]);
        let fallback = manifest_inputs(&ctx, ".", &["Cargo.toml", "Cargo.lock"]);
        assert_eq!(fallback, vec!["."]);
        assert!(has_any_manifest(&ctx, ".", &["package*.json"]));
        assert!(!has_any_manifest(&ctx, ".", &["Cargo.toml"]));
    }

    #[test]
    fn manifest_inputs_match_workspace_manifests() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("crates/a")).unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[workspace]").unwrap();
        fs::write(dir.path().join("crates/a/Cargo.toml"), "[package]").unwrap();
        let files = vec!["Cargo.toml".to_string(), "crates/a/Cargo.toml".to_string()];
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let inputs = manifest_inputs(&ctx, ".", &["Cargo.toml", "**/Cargo.toml"]);
        assert_eq!(inputs, vec!["Cargo.toml", "crates/a/Cargo.toml"]);
    }
}
