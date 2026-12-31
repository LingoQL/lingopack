use lingopack_core::images::{PYTHON_310_IMAGE, PYTHON_312_IMAGE, PYTHON_IMAGE};
use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

fn root_glob(root: &str, pattern: &str) -> String {
    if root == "." || root.is_empty() {
        pattern.to_string()
    } else {
        format!("{root}/{pattern}")
    }
}

fn has_requirements(ctx: &RepoContext, root: &str) -> bool {
    for name in [
        "requirements.txt",
        "requirements-prod.txt",
        "requirements/main.txt",
    ] {
        if let Some(text) = ctx.read_at(root, name) {
            if text
                .lines()
                .map(str::trim)
                .any(|l| !l.is_empty() && !l.starts_with('#'))
            {
                return true;
            }
        }
    }
    false
}

fn pyproject_has_dependencies(ctx: &RepoContext, root: &str) -> bool {
    let Some(text) = ctx.read_at(root, "pyproject.toml") else {
        return false;
    };
    let Ok(value) = toml::from_str::<toml::Value>(&text) else {
        return false;
    };
    if value
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        return true;
    }
    if value
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_table())
        .is_some_and(|t| t.keys().any(|k| k != "python"))
    {
        return true;
    }
    false
}

/// PEP 735 dependency groups that conventionally hold development-only tools.
/// Runtime groups (for example `prod`, `production` or `runtime`) must not
/// be mistaken for these.
fn is_development_dependency_group(name: &str) -> bool {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            matches!(
                token.to_ascii_lowercase().as_str(),
                "dev"
                    | "development"
                    | "test"
                    | "tests"
                    | "lint"
                    | "format"
                    | "fmt"
                    | "docs"
                    | "doc"
                    | "typing"
                    | "typecheck"
                    | "coverage"
                    | "ci"
                    | "benchmark"
                    | "benchmarks"
                    | "debug"
                    | "all"
            )
        })
}

/// Non-development PEP 735 `[dependency-groups]` that should be installed at
/// runtime. `uv export --no-dev` only emits main project dependencies and
/// default groups, so groups such as Django's `prod` (which carries the
/// PostgreSQL driver and gunicorn) are omitted unless explicitly requested.
/// Group names come from untrusted project metadata, so only shell-safe names
/// are accepted.
fn uv_runtime_dependency_groups(ctx: &RepoContext, root: &str) -> Vec<String> {
    let Some(text) = ctx.read_at(root, "pyproject.toml") else {
        return Vec::new();
    };
    let Ok(value) = toml::from_str::<toml::Value>(&text) else {
        return Vec::new();
    };
    let Some(groups) = value.get("dependency-groups").and_then(|v| v.as_table()) else {
        return Vec::new();
    };
    let mut selected: Vec<String> = groups
        .keys()
        .filter(|name| {
            !is_development_dependency_group(name)
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
        .cloned()
        .collect();
    selected.sort();
    selected
}

fn project_name(ctx: &RepoContext, root: &str, fallback: &str) -> String {
    if let Some(text) = ctx.read_at(root, "pyproject.toml") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            if let Some(name) = value
                .get("project")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
            {
                return name.to_string();
            }
            if let Some(name) = value
                .get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
            {
                return name.to_string();
            }
        }
    }
    fallback.to_string()
}

fn python_package_manager(ctx: &RepoContext, root: &str) -> (&'static str, String) {
    let has_uv = ctx.has(root, "uv.lock") || ctx.has(root, "uv.toml");
    if has_uv && ctx.exists_on_disk(root, "uv") {
        return ("uv", "uv.lock".into());
    }
    if ctx.has(root, "uv.lock") {
        return ("uv", "uv.lock".into());
    }
    let pyproject = ctx.read_at(root, "pyproject.toml").unwrap_or_default();
    if ctx.has(root, "poetry.lock") || pyproject.contains("[tool.poetry]") {
        return (
            "poetry",
            if ctx.has(root, "poetry.lock") {
                "poetry.lock".into()
            } else {
                "[tool.poetry] in pyproject.toml".into()
            },
        );
    }
    if ctx.has(root, "Pipfile") || ctx.has(root, "Pipfile.lock") {
        return ("pipenv", "Pipfile".into());
    }
    (
        "pip",
        if ctx.has(root, "requirements.txt") {
            "requirements.txt".into()
        } else {
            "pyproject.toml / default pip".into()
        },
    )
}

fn python_entry(ctx: &RepoContext, root: &str) -> Option<String> {
    let candidates = [
        "app.py",
        "main.py",
        "server.py",
        "src/app.py",
        "src/main.py",
        "src/server.py",
        "manage.py",
        "__main__.py",
        "src/__main__.py",
    ];
    if let Some(found) = ctx.first_existing(root, &candidates) {
        return Some(found);
    }
    // A single top-level .py file acts as the application entry point.
    let top_level: Vec<String> = ctx
        .rel_files(root)
        .into_iter()
        .filter(|p| p.ends_with(".py") && !p.contains('/') && !p.starts_with("."))
        .collect();
    if top_level.len() == 1 {
        return Some(top_level[0].clone());
    }
    None
}

fn python_server_command(
    ctx: &RepoContext,
    root: &str,
    entry: &str,
) -> Option<(Vec<String>, RuntimeKind)> {
    if entry == "manage.py" {
        return Some((
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "exec python3 manage.py runserver 0.0.0.0:${PORT:-8000}".into(),
            ],
            RuntimeKind::Server,
        ));
    }
    let source = ctx.read_at(root, entry).unwrap_or_default();
    let module = entry
        .trim_end_matches(".py")
        .trim_start_matches("./")
        .replace('/', ".");
    if source.contains("FastAPI(") || source.contains("from fastapi") {
        let app_var = "app";
        return Some((vec!["/bin/sh".into(), "-c".into(), format!("exec python3 -m uvicorn {module}:{app_var} --host 0.0.0.0 --port ${{PORT:-8000}}")], RuntimeKind::Api));
    }
    if source.contains("Flask(") || source.contains("from flask") {
        return Some((vec!["/bin/sh".into(), "-c".into(), format!("exec python3 -m flask --app {module} run --host 0.0.0.0 --port ${{PORT:-5000}}")], RuntimeKind::Server));
    }
    if source.contains("http.server")
        || source.contains("HTTPServer(")
        || source.contains("socketserver")
        || source.contains("uvicorn.run")
        || source.contains("aiohttp.web")
    {
        return Some((
            vec!["python3".into(), entry.to_string()],
            RuntimeKind::Server,
        ));
    }
    None
}

/// Official Python images the provider may select from project constraints.
/// Ordered newest first: the first release allowed by `requires-python` and
/// the locked dependency set wins. `PYTHON_IMAGE` remains the default and is
/// never written onto the plan explicitly, so unconstrained projects keep
/// their existing image.
const PYTHON_RELEASES: &[(u32, u32, &str)] = &[
    (3, 15, PYTHON_IMAGE),
    (3, 12, PYTHON_312_IMAGE),
    (3, 10, PYTHON_310_IMAGE),
];

/// The official Python images ship neither Poetry nor uv. Both are installed
/// into a workspace-local directory with pip and cached like any other stage.
const POETRY_VERSION: &str = "1.8.5";
const UV_VERSION: &str = "0.14.0";
const PYTHON_TOOLS_DIR: &str = ".lingopack/tools";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PythonVersion {
    major: u32,
    minor: u32,
    patch: u32,
}

impl PythonVersion {
    fn new(major: u32, minor: u32) -> Self {
        Self {
            major,
            minor,
            patch: 0,
        }
    }
}

/// Parse the leading numeric version of a specifier operand. Returns the
/// version, the number of specified components and whether it ended in `.*`.
fn parse_python_version(text: &str) -> Option<(PythonVersion, usize, bool)> {
    let text = text.trim().trim_start_matches('v');
    if text.is_empty() || text == "*" {
        return Some((PythonVersion::new(0, 0), 0, true));
    }
    let wildcard = text.ends_with(".*");
    let core = text.trim_end_matches(".*");
    let mut numbers = Vec::new();
    for part in core.split('.').take(3) {
        let number: u32 = part.trim().parse().ok()?;
        numbers.push(number);
    }
    if numbers.is_empty() {
        return None;
    }
    let components = numbers.len();
    Some((
        PythonVersion {
            major: numbers[0],
            minor: numbers.get(1).copied().unwrap_or(0),
            patch: numbers.get(2).copied().unwrap_or(0),
        },
        components,
        wildcard,
    ))
}

fn wildcard_matches(pattern: PythonVersion, components: usize, candidate: PythonVersion) -> bool {
    if pattern.major != candidate.major {
        return false;
    }
    components < 2 || pattern.minor == candidate.minor
}

/// Evaluate one PEP 440 / Poetry version clause against a CPython release.
/// Unparseable clauses are treated as non-constraining so a project is never
/// rejected because of specifier syntax the provider does not understand.
fn python_clause_allows(clause: &str, candidate: PythonVersion) -> bool {
    let clause = clause
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if clause.is_empty() || clause == "*" {
        return true;
    }
    let (operator, operand) = ["===", "==", "!=", ">=", "<=", "~=", ">", "<", "^", "~", "="]
        .into_iter()
        .find_map(|operator| {
            clause
                .strip_prefix(operator)
                .map(|operand| (operator, operand.trim()))
        })
        .unwrap_or(("==", clause));
    let Some((version, components, wildcard)) = parse_python_version(operand) else {
        return true;
    };
    let eq = if wildcard {
        wildcard_matches(version, components, candidate)
    } else {
        candidate == version
    };
    match operator {
        "==" | "===" | "=" => eq,
        "!=" => !eq,
        ">=" => candidate >= version,
        ">" => candidate > version,
        "<=" => candidate <= version,
        "<" => candidate < version,
        "^" => {
            let upper = PythonVersion::new(version.major + 1, 0);
            candidate >= version && candidate < upper
        }
        "~=" => {
            let upper = if components >= 3 {
                PythonVersion::new(version.major, version.minor + 1)
            } else {
                PythonVersion::new(version.major + 1, 0)
            };
            candidate >= version && candidate < upper
        }
        "~" => {
            let upper = PythonVersion::new(version.major, version.minor + 1);
            candidate >= version && candidate < upper
        }
        _ => true,
    }
}

/// True when a `requires-python` / Poetry `python` specifier allows the
/// candidate release. Supports comma-separated conjunctions and `||` unions.
fn python_spec_allows(spec: &str, candidate: PythonVersion) -> bool {
    let spec = spec.trim();
    if spec.is_empty() {
        return true;
    }
    let mut alternatives = spec.split("||").map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = alternatives.next() else {
        return true;
    };
    std::iter::once(first)
        .chain(alternatives)
        .any(|alternative| {
            let clauses: Vec<&str> = alternative
                .split(',')
                .map(str::trim)
                .filter(|clause| !clause.is_empty())
                .collect();
            clauses.is_empty()
                || clauses
                    .iter()
                    .all(|clause| python_clause_allows(clause, candidate))
        })
}

/// Extract the project's declared Python support range from PEP 621, Poetry,
/// `setup.cfg`, or the resolved uv lockfile.
fn python_requires_spec(ctx: &RepoContext, root: &str) -> Option<String> {
    if let Some(text) = ctx.read_at(root, "pyproject.toml") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            let project = value
                .get("project")
                .and_then(|p| p.get("requires-python"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(spec) = project {
                return Some(spec.to_string());
            }
            let poetry = value
                .get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("dependencies"))
                .and_then(|d| d.get("python"));
            let spec = poetry.and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("version").and_then(|v| v.as_str()))
            });
            if let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) {
                return Some(spec.to_string());
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "setup.cfg") {
        let mut in_options = false;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                in_options = line == "[options]";
                continue;
            }
            if in_options {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim() == "python_requires" && !value.trim().is_empty() {
                        return Some(value.trim().to_string());
                    }
                }
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "uv.lock") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            if let Some(spec) = value
                .get("requires-python")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(spec.to_string());
            }
        }
    }
    None
}

/// Extract exact `name==version` pins from requirement-style text.
fn parse_requirement_pins(text: &str) -> Vec<(String, String)> {
    let mut pins = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let requirement = line.split(';').next().unwrap_or("").trim();
        let Some((name_part, version_part)) = requirement.split_once("==") else {
            continue;
        };
        let name = name_part
            .split('[')
            .next()
            .unwrap_or(name_part)
            .trim()
            .to_ascii_lowercase();
        let version = version_part
            .trim()
            .trim_start_matches('=')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .trim_matches('\'');
        if name.is_empty() || version.is_empty() || version.contains('*') {
            continue;
        }
        pins.push((name, version.to_string()));
    }
    pins
}

/// Collect pinned package versions from requirement files and lockfiles.
fn pinned_package_versions(ctx: &RepoContext, root: &str) -> Vec<(String, String)> {
    let mut pins = Vec::new();
    for manifest in [
        "requirements.txt",
        "requirements-prod.txt",
        "requirements/main.txt",
        "constraints.txt",
    ] {
        if let Some(text) = ctx.read_at(root, manifest) {
            pins.extend(parse_requirement_pins(&text));
        }
    }
    for lock in ["poetry.lock", "uv.lock"] {
        if let Some(text) = ctx.read_at(root, lock) {
            if let Ok(value) = toml::from_str::<toml::Value>(&text) {
                if let Some(packages) = value.get("package").and_then(|p| p.as_array()) {
                    for package in packages {
                        let name = package.get("name").and_then(|v| v.as_str());
                        let version = package.get("version").and_then(|v| v.as_str());
                        if let (Some(name), Some(version)) = (name, version) {
                            pins.push((name.to_ascii_lowercase(), version.to_string()));
                        }
                    }
                }
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "Pipfile.lock") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            for section in ["default", "develop"] {
                if let Some(packages) = value.get(section).and_then(|v| v.as_object()) {
                    for (name, package) in packages {
                        if let Some(version) = package.get("version").and_then(|v| v.as_str()) {
                            pins.push((
                                name.to_ascii_lowercase(),
                                version.trim().trim_start_matches("==").to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "pyproject.toml") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            if let Some(deps) = value
                .get("project")
                .and_then(|p| p.get("dependencies"))
                .and_then(|d| d.as_array())
            {
                for dep in deps.iter().filter_map(|d| d.as_str()) {
                    pins.extend(parse_requirement_pins(dep));
                }
            }
            if let Some(deps) = value
                .get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("dependencies"))
                .and_then(|d| d.as_table())
            {
                for (name, spec) in deps {
                    if name == "python" {
                        continue;
                    }
                    let version = spec
                        .as_str()
                        .or_else(|| spec.get("version").and_then(|v| v.as_str()));
                    let Some(version) = version.map(str::trim) else {
                        continue;
                    };
                    if version.starts_with(|c: char| c.is_ascii_digit()) && !version.contains('*') {
                        pins.push((name.to_ascii_lowercase(), version.to_string()));
                    }
                }
            }
        }
    }
    pins
}

/// Highest CPython release a pinned package can still build/run on.
///
/// These bounds mirror the upstream support window of the exact pinned
/// release: greenlet 1.1.x predates Python 3.11 (and 3.0.x predates 3.13).
/// Unpinned requirements are resolved by pip for the selected interpreter;
/// packages without a verified upper bound keep the provider default.
fn pinned_python_cap(package: &str, version: &str) -> Option<PythonVersion> {
    let (parsed, _, _) = parse_python_version(version)?;
    match package {
        "greenlet" if parsed.major < 2 => Some(PythonVersion::new(3, 10)),
        "greenlet" if parsed.major == 2 => Some(PythonVersion::new(3, 11)),
        "greenlet" if parsed.major == 3 && parsed.minor == 0 => Some(PythonVersion::new(3, 12)),
        "greenlet" if parsed.major == 3 && parsed.minor == 1 => Some(PythonVersion::new(3, 13)),
        _ => None,
    }
}

fn lock_python_cap(ctx: &RepoContext, root: &str) -> Option<PythonVersion> {
    pinned_package_versions(ctx, root)
        .iter()
        .filter_map(|(name, version)| pinned_python_cap(name, version))
        .min()
}

/// Pick an official Python builder image from `requires-python` and pinned
/// dependency constraints. Returns `None` when the default image already
/// satisfies the project so existing plans are unchanged.
fn select_python_image(ctx: &RepoContext, root: &str) -> Option<String> {
    let requires = python_requires_spec(ctx, root);
    let cap = lock_python_cap(ctx, root);
    if requires.is_none() && cap.is_none() {
        return None;
    }
    for &(major, minor, image) in PYTHON_RELEASES {
        let candidate = PythonVersion::new(major, minor);
        if requires
            .as_deref()
            .is_some_and(|spec| !python_spec_allows(spec, candidate))
        {
            continue;
        }
        if cap.is_some_and(|cap| candidate > cap) {
            continue;
        }
        if image == PYTHON_IMAGE {
            return None;
        }
        return Some(image.to_string());
    }
    None
}

/// Provision a pinned Python package manager into `.lingopack/tools` with the
/// image's pip. The stage has no project inputs, so manifest and source edits
/// never re-download the tool; its cache entry is keyed only by the pinned
/// command (package and version).
fn python_tool_provision_stage(
    id: &str,
    description: &str,
    package: &str,
    version: &str,
    ctx: &RepoContext,
    root: &str,
    pip_cache: &str,
) -> StageDraft {
    let tools_dir = ctx.global(root, PYTHON_TOOLS_DIR);
    let script = format!(
        "set -eu\n\
         tools='{PYTHON_TOOLS_DIR}'\n\
         marker=\"$tools/.lingopack-{package}\"\n\
         if [ -f \"$marker\" ] && [ \"$(cat \"$marker\")\" = '{version}' ]; then exit 0; fi\n\
         mkdir -p \"$tools\"\n\
         python3 -m pip install --disable-pip-version-check --no-input --upgrade --target \"$tools\" '{package}=={version}'\n\
         printf '%s' '{version}' > \"$marker\"\n"
    );
    let mut stage = StageDraft::new(id, StageKind::Install, vec![CommandDraft::shell(script)])
        .with_desc(description)
        .in_dir(root)
        .with_network(lingopack_core::model::StageNetwork::Registries)
        .outputs(&[tools_dir.as_str()])
        .cache_paths(&[tools_dir.as_str()]);
    stage.inputs.clear();
    stage
        .environment
        .insert("PIP_DISABLE_PIP_VERSION_CHECK".into(), "1".into());
    stage.environment.insert(
        "PIP_CACHE_DIR".into(),
        format!("${{WORKSPACE}}/{pip_cache}"),
    );
    stage = stage.package_store_paths("python", &[pip_cache]);
    stage
}

pub struct PythonProvider;

impl Provider for PythonProvider {
    fn id(&self) -> &'static str {
        "python"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Python"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let manifests: Vec<&str> = [
            "pyproject.toml",
            "requirements.txt",
            "setup.py",
            "setup.cfg",
            "Pipfile",
            "poetry.lock",
            "uv.lock",
        ]
        .into_iter()
        .filter(|name| ctx.has(root, name))
        .collect();
        let py_files = ctx.files_with_extensions(root, &["py"]);
        let entry = python_entry(ctx, root);
        // A random helper .py file in a non-Python repository must not hijack the build.
        let other_manifests = [
            "package.json",
            "Cargo.toml",
            "go.mod",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "Gemfile",
            "composer.json",
            "mix.exs",
            "gleam.toml",
            "Package.swift",
        ];
        let has_python_marker = !manifests.is_empty()
            || matches!(entry.as_deref(), Some("main.py" | "app.py" | "manage.py"))
                && ctx.has(root, "main.py")
            || ctx.has(root, "app.py")
            || ctx.has(root, "manage.py");
        let other_present = other_manifests.iter().any(|name| ctx.has(root, name));
        if py_files.is_empty() && manifests.is_empty() {
            return Vec::new();
        }
        if manifests.is_empty() && other_present && !has_python_marker {
            return Vec::new();
        }
        if manifests.is_empty() && entry.is_none() {
            return Vec::new();
        }
        let (pm, pm_evidence) = python_package_manager(ctx, root);
        let scripts = ctx
            .package_json(root)
            .map(|p| pkg_scripts(&p))
            .unwrap_or_default();
        let mut evidence: Vec<String> =
            manifests.iter().map(|m| format!("manifest: {m}")).collect();
        if let Some(entry) = &entry {
            evidence.push(format!("entry: {entry}"));
        }
        evidence.push(format!("package manager: {pm} ({pm_evidence})"));
        let mut detection = new_detection(
            "python",
            "Python",
            "python",
            root,
            if manifests.is_empty() { 0.72 } else { 0.95 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some(pm.into());
        detection.build_system = Some("python".into());
        detection.toolchains = vec!["python".into()];
        if let Some(entry) = &entry {
            detection.metadata.insert("entry".into(), entry.clone());
            if let Some((_, kind)) = python_server_command(ctx, root, entry) {
                detection.kind = kind;
                detection
                    .evidence
                    .push(format!("server pattern detected in {entry}"));
            } else if scripts.contains_key("start") {
                detection.kind = RuntimeKind::Server;
                detection.evidence.push("start script present".into());
            } else {
                detection.kind = RuntimeKind::Cli;
            }
        } else if !ctx.files_with_extensions(root, &["py"]).is_empty() {
            detection.kind = RuntimeKind::Library;
        } else {
            return Vec::new();
        }
        let name = project_name(ctx, root, &detect_root_name(root));
        detection.metadata.insert("name".into(), name);
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("python", &["python3"], None)];
        plan.package_manager = detection.package_manager.clone();
        plan.build_system = Some("python".into());
        if let Some(name) = detection.metadata.get("name") {
            plan.environment
                .insert("LINGOPACK_APP_NAME".into(), name.clone());
        }
        let pm = detection.package_manager.as_deref().unwrap_or("pip");
        let deps_dir = ctx.global(root, ".lingopack/deps");
        let tools_dir = ctx.global(root, PYTHON_TOOLS_DIR);
        let pip_cache = ctx.global(root, ".lingopack/cache/pip");
        let uv_cache = ctx.global(root, ".lingopack/cache/uv");
        let poetry_cache = ctx.global(root, ".lingopack/cache/poetry");
        plan.container_image = select_python_image(ctx, root);
        let has_deps = ctx.exists_on_disk(root, ".lingopack/deps")
            || has_requirements(ctx, root)
            || pyproject_has_dependencies(ctx, root)
            || ctx.has(root, "poetry.lock")
            || ctx.has(root, "uv.lock")
            || ctx.has(root, "Pipfile.lock");
        let mut deps: Vec<String> = Vec::new();
        if has_deps && !ctx.exists_on_disk(root, ".lingopack/deps") {
            // The official Python builder images ship neither Poetry nor uv.
            // Provision the pinned manager once into a workspace-local tools
            // directory (cached independently of source and manifests) and run
            // the install stage through the provisioned tool.
            let provision_stage = match pm {
                "uv" => Some(("provision-uv", "uv", UV_VERSION)),
                "poetry" => Some(("provision-poetry", "poetry", POETRY_VERSION)),
                _ => None,
            };
            let mut provision_stage_id: Option<String> = None;
            if let Some((id, package, version)) = provision_stage {
                let provision = python_tool_provision_stage(
                    id,
                    &format!("Provision {package} {version} into .lingopack/tools"),
                    package,
                    version,
                    ctx,
                    root,
                    &pip_cache,
                );
                plan.stages.push(provision);
                plan.cache_paths.push(tools_dir.clone());
                provision_stage_id = Some(id.to_string());
            }
            let script = match pm {
                "uv" => {
                    let mut script = String::from(
                        "set -eu; export PATH=\"$PWD/.lingopack/tools/bin:$PATH\"; uv export --frozen --no-dev --no-hashes",
                    );
                    // Runtime dependency groups (e.g. `prod`) are not part
                    // of the default export; request them explicitly while
                    // leaving development/test groups out.
                    for group in uv_runtime_dependency_groups(ctx, root) {
                        script.push_str(" --group ");
                        script.push_str(&group);
                    }
                    script.push_str(
                        " --output-file .lingopack/requirements.lock && uv pip install --target .lingopack/deps -r .lingopack/requirements.lock",
                    );
                    script
                }
                "poetry" => "set -eu; PYTHONPATH=\"$PWD/.lingopack/tools\" python3 -m poetry export --without-hashes --without dev -f requirements.txt -o .lingopack/requirements.lock && python3 -m pip install --target .lingopack/deps -r .lingopack/requirements.lock".to_string(),
                "pipenv" => "set -eu; pipenv requirements > .lingopack/requirements.lock && python3 -m pip install --target .lingopack/deps -r .lingopack/requirements.lock".to_string(),
                _ => if has_requirements(ctx, root) { "set -eu; python3 -m pip install --disable-pip-version-check --target .lingopack/deps -r requirements.txt".to_string() } else { "set -eu; python3 -m pip install --disable-pip-version-check --target .lingopack/deps .".to_string() },
            };
            let mut stage = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::shell(script)],
            )
            .with_desc(&format!(
                "Install Python dependencies with {pm} into .lingopack/deps"
            ))
            .in_dir(root)
            .with_network(lingopack_core::model::StageNetwork::Registries)
            .outputs(&[deps_dir.as_str()])
            .cache_paths(&[deps_dir.as_str()]);
            stage
                .environment
                .insert("PIP_DISABLE_PIP_VERSION_CHECK".into(), "1".into());
            stage.environment.insert(
                "PIP_CACHE_DIR".into(),
                format!("${{WORKSPACE}}/{pip_cache}"),
            );
            if pm == "uv" {
                stage
                    .environment
                    .insert("UV_CACHE_DIR".into(), format!("${{WORKSPACE}}/{uv_cache}"));
                // The selected official image already provides the interpreter.
                stage
                    .environment
                    .insert("UV_PYTHON_DOWNLOADS".into(), "never".into());
            }
            if pm == "poetry" {
                stage.environment.insert(
                    "POETRY_CACHE_DIR".into(),
                    format!("${{WORKSPACE}}/{poetry_cache}"),
                );
                stage
                    .environment
                    .insert("POETRY_VIRTUALENVS_CREATE".into(), "false".into());
            }
            if let Some(id) = &provision_stage_id {
                stage.depends_on.push(id.clone());
            }
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "pyproject.toml",
                    "requirements.txt",
                    "requirements-prod.txt",
                    "requirements/main.txt",
                    "requirements*.txt",
                    "constraints.txt",
                    "poetry.lock",
                    "uv.lock",
                    "Pipfile",
                    "Pipfile.lock",
                    "setup.py",
                    "setup.cfg",
                ],
            );
            // Only share package download caches when a lock/requirements file
            // pins the dependency graph.
            let has_lock = has_requirements(ctx, root)
                || ctx.has(root, "poetry.lock")
                || ctx.has(root, "uv.lock")
                || ctx.has(root, "Pipfile.lock");
            if has_lock {
                let mut stores: Vec<&str> = vec![pip_cache.as_str()];
                if pm == "uv" {
                    stores.push(uv_cache.as_str());
                }
                stage = stage.package_store_paths("python", &stores);
            }
            plan.stages.push(stage);
            plan.cache_paths.push(deps_dir.clone());
            deps.push("install".into());
            // Poetry and uv are provisioned inside the workspace, so they are
            // not host/container toolchain requirements (only python3 is).
            if pm == "pipenv" {
                plan.toolchains.push(toolchain("pipenv", &["pipenv"], None));
            }
        }
        // Compile to workspace-relative cache paths with checked-hash pyc
        // headers. PYTHONPYCACHEPREFIX embeds the absolute temporary workspace
        // path, so restored cache entries would never match a fresh workspace.
        let compile_script = r#"set -eu
python3 - <<'PY'
import importlib.util
import pathlib
import py_compile

root = pathlib.Path(".").resolve()
out = root / ".lingopack" / "pycache"
skip = {".lingopack", ".venv", "venv", "node_modules", "__pycache__"}
for source in sorted(root.rglob("*.py")):
    rel = source.relative_to(root)
    if any(part in skip for part in rel.parts):
        continue
    dest = out / rel.with_suffix(".pyc")
    data = source.read_bytes()
    digest = importlib.util.source_hash(data)
    if dest.exists():
        header = dest.read_bytes()[:16]
        if (
            len(header) == 16
            and header[:4] == importlib.util.MAGIC_NUMBER
            and (int.from_bytes(header[4:8], "little") & 3) == 3
            and header[8:16] == digest
        ):
            continue
    dest.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(
        str(source),
        cfile=str(dest),
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )
PY
"#;
        let mut build_stage = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::shell(compile_script)],
        )
        .with_desc("Byte-compile Python sources to validate syntax")
        .in_dir(root);
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        // Keep compiled bytecode outside the source tree so it can be
        // restored as an incremental cache on source edits.
        let pycache = ctx.global(root, ".lingopack/pycache");
        build_stage.cache.incremental_paths = vec![pycache.clone()];
        plan.stages.push(build_stage);

        let entry = detection
            .metadata
            .get("entry")
            .cloned()
            .or_else(|| python_entry(ctx, root));
        let mut kind = detection.kind;
        let mut runtime_command: Vec<String> = Vec::new();
        if let Some(entry) = &entry {
            if let Some((command, server_kind)) = python_server_command(ctx, root, entry) {
                runtime_command = command;
                kind = server_kind;
            } else if ctx.has(root, "package.json")
                && pkg_scripts(&ctx.package_json(root).unwrap_or(serde_json::Value::Null))
                    .contains_key("start")
            {
                runtime_command = vec!["npm".into(), "run".into(), "start".into()];
                kind = RuntimeKind::Server;
            } else {
                runtime_command = vec!["python3".into(), entry.clone()];
                kind = if kind == RuntimeKind::Unknown {
                    RuntimeKind::Cli
                } else {
                    kind
                };
            }
        }
        let cmd_refs: Vec<&str> = runtime_command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &cmd_refs, &global_root);
        let pythonpath = if entry.as_deref().is_some_and(|e| e.starts_with("src/")) {
            ".lingopack/deps:src".to_string()
        } else {
            ".lingopack/deps".to_string()
        };
        plan.runtime
            .required_env
            .push(EnvRequirementHelper::optional(
                "PYTHONPATH",
                Some(&pythonpath),
                "Location of bundled Python dependencies and source root",
            ));
        if matches!(
            kind,
            RuntimeKind::Server | RuntimeKind::Api | RuntimeKind::WebSocket
        ) {
            plan.runtime
                .required_env
                .push(EnvRequirementHelper::optional(
                    "PORT",
                    Some("8000"),
                    "TCP port the application should listen on",
                ));
        }
        plan.runtime_kind = kind;
        // uv/poetry/pipenv export a provider-generated `requirements.lock`
        // under `.lingopack` for the install stage. It is build metadata, not
        // project source: warm install-cache hits restore only `.lingopack/deps`
        // and would otherwise omit the lockfile that a cold artifact included.
        let generates_requirements_lock = has_deps
            && !ctx.exists_on_disk(root, ".lingopack/deps")
            && matches!(pm, "uv" | "poetry" | "pipenv");
        let mut excludes = vec![
            root_glob(root, "**/__pycache__"),
            root_glob(root, "**/*.pyc"),
            root_glob(root, "**/*.pyo"),
            ctx.global(root, ".lingopack/cache"),
            ctx.global(root, ".lingopack/pycache"),
            ctx.global(root, ".lingopack/toolchains"),
            // Provisioned Poetry/uv live here and must not ship in the artifact.
            ctx.global(root, ".lingopack/tools"),
            ctx.global(root, ".lingopack-build-check"),
            ctx.global(root, ".venv"),
            ctx.global(root, ".pytest_cache"),
            ctx.global(root, ".mypy_cache"),
            ctx.global(root, ".ruff_cache"),
            ctx.global(root, "lingopack-output"),
            root_glob(root, "**/.DS_Store"),
        ];
        if generates_requirements_lock {
            excludes.push(ctx.global(root, ".lingopack/requirements.lock"));
        }
        plan.artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: excludes,
            auto_discover: false,
        };
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

struct EnvRequirementHelper;
impl EnvRequirementHelper {
    fn optional(
        name: &str,
        default: Option<&str>,
        description: &str,
    ) -> lingopack_core::model::EnvRequirement {
        lingopack_core::model::EnvRequirement::optional(name, default, description)
    }
}

fn detect_root_name(root: &str) -> String {
    if root == "." || root.is_empty() {
        "app".into()
    } else {
        root.rsplit('/').next().unwrap_or("app").to_string()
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
    fn python_plan_declares_pycache_and_pip_cache() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.py", "print('hi')\n");
        write(dir.path(), "requirements.txt", "six==1.17.0\n");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = PythonProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = PythonProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.inputs, vec!["requirements.txt"]);
        assert!(install
            .cache
            .package_store
            .get("python")
            .unwrap()
            .contains(&".lingopack/cache/pip".to_string()));
        assert!(install.environment.contains_key("PIP_CACHE_DIR"));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build
            .cache
            .incremental_paths
            .contains(&".lingopack/pycache".to_string()));
        // Bytecode paths are workspace-relative; PYTHONPYCACHEPREFIX embeds
        // the transient absolute workspace path and is deliberately not used.
        assert!(!build.environment.contains_key("PYTHONPYCACHEPREFIX"));
        let script = build.commands[0].shell.as_deref().unwrap_or("");
        assert!(script.contains("CHECKED_HASH"));
        assert!(script.contains(".lingopack\" / \"pycache"));
        assert!(script.contains("CHECKED_HASH"));
        assert!(script.contains(".lingopack\" / \"pycache"));
        // Plain pip projects keep the existing install command and never get a
        // package-manager provisioning stage or a pinned image.
        let install_script = install.commands[0].shell.as_deref().unwrap_or("");
        assert!(install_script.contains("python3 -m pip install --disable-pip-version-check --target .lingopack/deps -r requirements.txt"));
        assert!(!plan.stages.iter().any(|s| s.id.starts_with("provision-")));
        assert_eq!(plan.container_image, None);
    }

    fn plan_for(files: &[(&str, &str)]) -> ProviderPlan {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            write(dir.path(), rel, content);
        }
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = PythonProvider.detect(&ctx, ".").into_iter().next().unwrap();
        PythonProvider.plan(&ctx, &detection).unwrap()
    }

    #[test]
    fn python_image_selection_respects_requires_python_and_locked_greenlet() {
        // No constraints: keep the existing default image untouched.
        let plan = plan_for(&[
            ("main.py", "print('hi')\n"),
            ("requirements.txt", "six==1.17.0\n"),
        ]);
        assert_eq!(plan.container_image, None);

        // FastAPI RealWorld: the Poetry lock pins greenlet 1.1.2 (CPython <= 3.10).
        let plan = plan_for(&[
            (
                "app/main.py",
                "from fastapi import FastAPI\napp = FastAPI()\n",
            ),
            (
                "pyproject.toml",
                "[tool.poetry]\nname = \"app\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\nfastapi = \"^0.79.1\"\n",
            ),
            (
                "poetry.lock",
                "[[package]]\nname = \"greenlet\"\nversion = \"1.1.2\"\n\n[[package]]\nname = \"fastapi\"\nversion = \"0.79.1\"\n",
            ),
        ]);
        assert_eq!(plan.container_image.as_deref(), Some(PYTHON_310_IMAGE));

        // Flask microblog: requirements pin greenlet 3.0.1 (CPython <= 3.12).
        let plan = plan_for(&[
            (
                "microblog.py",
                "from flask import Flask\napp = Flask(__name__)\n",
            ),
            ("requirements.txt", "Flask==3.0.0\ngreenlet==3.0.1\n"),
        ]);
        assert_eq!(plan.container_image.as_deref(), Some(PYTHON_312_IMAGE));

        // Django djangoproject: requires-python ==3.12.* selects the 3.12 image.
        let plan = plan_for(&[
            ("manage.py", "import django\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"site\"\nrequires-python = \"==3.12.*\"\ndependencies = [\"django==6.1.4\"]\n",
            ),
        ]);
        assert_eq!(plan.container_image.as_deref(), Some(PYTHON_312_IMAGE));

        // A bounded range chooses the highest compatible stable image.
        let plan = plan_for(&[
            ("main.py", "print('hi')\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\nrequires-python = \">=3.9,<3.13\"\ndependencies = [\"six\"]\n",
            ),
        ]);
        assert_eq!(plan.container_image.as_deref(), Some(PYTHON_312_IMAGE));

        // A bounded range that still allows the default leaves the image unset.
        let plan = plan_for(&[
            ("main.py", "print('hi')\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\nrequires-python = \">=3.9\"\ndependencies = [\"six\"]\n",
            ),
        ]);
        assert_eq!(plan.container_image, None);
    }

    #[test]
    fn python_specifier_evaluation_handles_ranges_and_wildcards() {
        let allows = |spec: &str, major: u32, minor: u32| {
            python_spec_allows(spec, PythonVersion::new(major, minor))
        };
        assert!(allows("^3.9", 3, 10));
        assert!(allows("^3.9", 3, 15));
        assert!(allows("==3.12.*", 3, 12));
        assert!(!allows("==3.12.*", 3, 15));
        assert!(allows(">=3.10,<3.13", 3, 12));
        assert!(!allows(">=3.10,<3.13", 3, 15));
        assert!(allows(">=3.10,<3.13", 3, 10));
        assert!(allows("~=3.10", 3, 10));
        assert!(allows("~=3.10", 3, 12));
        assert!(!allows("~=3.10", 3, 9));
        assert!(allows("3.12.* || >=3.15", 3, 15));
        assert!(!allows("!=3.12.*", 3, 12));
    }

    #[test]
    fn poetry_plan_provisions_pinned_poetry_and_runs_it_from_tools() {
        let plan = plan_for(&[
            ("main.py", "print('hi')\n"),
            (
                "pyproject.toml",
                "[tool.poetry]\nname = \"app\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\nrequests = \"^2.0\"\n",
            ),
            (
                "poetry.lock",
                "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n",
            ),
        ]);
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-poetry")
            .expect("poetry provision stage");
        assert!(provision.inputs.is_empty());
        assert_eq!(provision.outputs, vec![".lingopack/tools".to_string()]);
        assert_eq!(provision.cache.paths, vec![".lingopack/tools".to_string()]);
        let provision_script = provision.commands[0].shell.as_deref().unwrap_or("");
        assert!(provision_script.contains(&format!("poetry=={POETRY_VERSION}")));
        assert!(provision_script.contains(".lingopack/tools"));
        assert!(provision
            .cache
            .package_store
            .get("python")
            .unwrap()
            .contains(&".lingopack/cache/pip".to_string()));
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(install.depends_on.contains(&"provision-poetry".to_string()));
        let install_script = install.commands[0].shell.as_deref().unwrap_or("");
        assert!(install_script.contains("PYTHONPATH=\"$PWD/.lingopack/tools\""));
        assert!(install_script.contains("python3 -m poetry export"));
        assert!(plan.cache_paths.contains(&".lingopack/tools".to_string()));
        assert!(plan
            .artifact
            .exclude
            .contains(&".lingopack/tools".to_string()));
        // Provisioned tools are not host/container toolchain requirements.
        assert!(!plan.toolchains.iter().any(|t| t.id == "poetry"));
        assert!(plan.toolchains.iter().any(|t| t.id == "python"));
    }

    #[test]
    fn uv_plan_provisions_pinned_uv_and_runs_it_from_tools() {
        let plan = plan_for(&[
            ("manage.py", "import django\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"site\"\nrequires-python = \"==3.12.*\"\ndependencies = [\"django==6.1.4\"]\n",
            ),
            (
                "uv.lock",
                "version = 1\nrequires-python = \"==3.12.*\"\n\n[[package]]\nname = \"django\"\nversion = \"6.1.4\"\n",
            ),
        ]);
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-uv")
            .expect("uv provision stage");
        assert!(provision.inputs.is_empty());
        assert!(provision.commands[0]
            .shell
            .as_deref()
            .unwrap_or("")
            .contains(&format!("uv=={UV_VERSION}")));
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(install.depends_on.contains(&"provision-uv".to_string()));
        let script = install.commands[0].shell.as_deref().unwrap_or("");
        assert!(script.contains(".lingopack/tools/bin"));
        assert!(script.contains("uv export --frozen"));
        assert!(install.environment.contains_key("UV_CACHE_DIR"));
        assert!(!plan.toolchains.iter().any(|t| t.id == "uv"));
        assert_eq!(plan.container_image.as_deref(), Some(PYTHON_312_IMAGE));
    }

    #[test]
    fn uv_plan_exports_runtime_dependency_groups_without_dev_tools() {
        let plan = plan_for(&[
            ("manage.py", "import django\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"site\"\ndependencies = [\"django==6.1.4\"]\n\n[dependency-groups]\ndev = [\"ruff==0.16.3\"]\ntests = [\"pytest==9.0.0\"]\nprod = [\"psycopg[c]==3.3.4\", \"gunicorn==26.0.0\"]\n",
            ),
            (
                "uv.lock",
                "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"django\"\nversion = \"6.1.4\"\n",
            ),
        ]);
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let script = install.commands[0].shell.as_deref().unwrap_or("");
        assert!(script.contains("uv export --frozen --no-dev --no-hashes"));
        assert!(script.contains(" --group prod "));
        assert!(!script.contains("--group dev"));
        assert!(!script.contains("--group tests"));
    }

    #[test]
    fn uv_plan_without_dependency_groups_keeps_default_export() {
        let plan = plan_for(&[
            ("manage.py", "import django\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"site\"\ndependencies = [\"django==6.1.4\"]\n",
            ),
            (
                "uv.lock",
                "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"django\"\nversion = \"6.1.4\"\n",
            ),
        ]);
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let script = install.commands[0].shell.as_deref().unwrap_or("");
        assert!(script.contains("uv export --frozen --no-dev --no-hashes --output-file"));
        assert!(!script.contains("--group "));
    }

    #[test]
    fn poetry_plan_excludes_generated_requirements_lock_metadata() {
        let plan = plan_for(&[
            ("app/main.py", "print('hi')\n"),
            (
                "pyproject.toml",
                "[tool.poetry]\nname = \"app\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\nrequests = \"^2.0\"\n",
            ),
            (
                "poetry.lock",
                "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n",
            ),
        ]);
        assert!(
            plan.artifact
                .exclude
                .contains(&".lingopack/requirements.lock".to_string()),
            "expected generated requirements lock in {:?}",
            plan.artifact.exclude
        );
        // The project's own lockfile remains part of the artifact.
        assert!(!plan.artifact.exclude.iter().any(|p| p == "poetry.lock"));
    }

    #[test]
    fn pip_artifact_keeps_existing_dot_lingopack_files() {
        let plan = plan_for(&[
            ("main.py", "print('hi')\n"),
            ("requirements.txt", "six==1.17.0\n"),
            (".lingopack/requirements.lock", "six==1.17.0\n"),
        ]);
        // Only uv/poetry/pipenv generate this lockfile; plain pip plans must
        // not drop a file that already existed in the source snapshot.
        assert!(!plan
            .artifact
            .exclude
            .iter()
            .any(|p| p == ".lingopack/requirements.lock"));
    }
}
