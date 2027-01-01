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

/// Declared web runtime dependencies used to gate ASGI/WSGI detection.
/// A top-level `app` assignment alone is not enough: CLI frameworks use the
/// same variable name, so dependency-free CLI/library projects stay unchanged.
#[derive(Clone, Copy, Default)]
struct PythonWebDependencies {
    flask: bool,
    uvicorn: bool,
    gunicorn: bool,
    django: bool,
}

impl PythonWebDependencies {
    fn any(self) -> bool {
        self.flask || self.uvicorn || self.gunicorn || self.django
    }
}

/// Parse a requirement-style entry (`fastapi[all]>=0.100; python_version>="3"`)
/// into its normalized distribution name.
fn normalize_python_package(raw: &str) -> Option<String> {
    let raw = raw.split('#').next().unwrap_or("").trim();
    if raw.is_empty() || raw.starts_with('-') {
        return None;
    }
    let raw = raw.split(';').next().unwrap_or(raw).trim();
    let raw = raw.split(" @ ").next().unwrap_or(raw).trim();
    let name: String = raw
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    if name.is_empty() || name == "." || name.starts_with('.') {
        return None;
    }
    Some(name.to_ascii_lowercase().replace('_', "-"))
}

fn python_requirement_file_dependencies(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some(name) = normalize_python_package(line) {
            names.push(name);
        }
    }
    names
}

fn python_requirement_files(ctx: &RepoContext, root: &str) -> Vec<String> {
    let mut files = Vec::new();
    for name in [
        "requirements.txt",
        "requirements-prod.txt",
        "requirements/main.txt",
    ] {
        if ctx.has(root, name) {
            files.push(name.to_string());
        }
    }
    for path in ctx.rel_files(root) {
        if files.iter().any(|seen| seen == &path) {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);
        let parent = lower.rsplit_once('/').map(|(parent, _)| parent);
        if !(parent.is_none() || parent == Some("requirements"))
            || !base.starts_with("requirements")
            || !base.ends_with(".txt")
        {
            continue;
        }
        if is_development_dependency_group(base.trim_end_matches(".txt")) {
            continue;
        }
        files.push(path);
    }
    files
}

fn push_python_package(names: &mut Vec<String>, raw: &str) {
    if let Some(name) = normalize_python_package(raw) {
        names.push(name);
    }
}

fn python_pyproject_dependencies(value: &toml::Value) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(deps) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(|deps| deps.as_array())
    {
        for dep in deps.iter().filter_map(|dep| dep.as_str()) {
            push_python_package(&mut names, dep);
        }
    }
    if let Some(poetry) = value.get("tool").and_then(|tool| tool.get("poetry")) {
        if let Some(deps) = poetry.get("dependencies").and_then(|deps| deps.as_table()) {
            for name in deps.keys().filter(|name| name.as_str() != "python") {
                push_python_package(&mut names, name);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(|groups| groups.as_table()) {
            for (group, table) in groups {
                if is_development_dependency_group(group) {
                    continue;
                }
                if let Some(deps) = table.get("dependencies").and_then(|deps| deps.as_table()) {
                    for name in deps.keys() {
                        push_python_package(&mut names, name);
                    }
                }
            }
        }
    }
    if let Some(groups) = value
        .get("dependency-groups")
        .and_then(|groups| groups.as_table())
    {
        for (group, entries) in groups {
            if is_development_dependency_group(group) {
                continue;
            }
            if let Some(entries) = entries.as_array() {
                for dep in entries.iter().filter_map(|entry| entry.as_str()) {
                    push_python_package(&mut names, dep);
                }
            }
        }
    }
    names
}

fn python_setup_py_dependencies(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let Some(start) = text.find("install_requires") else {
        return names;
    };
    let mut in_string = false;
    let mut quote = '\0';
    let mut escaped = false;
    let mut current = String::new();
    for c in text[start..].chars() {
        if in_string {
            if escaped {
                escaped = false;
                current.push(c);
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                in_string = false;
                push_python_package(&mut names, &current);
                current.clear();
            } else {
                current.push(c);
            }
        } else if c == '\'' || c == '"' {
            in_string = true;
            quote = c;
            current.clear();
        } else if c == ']' || c == ')' {
            break;
        }
    }
    names
}

fn python_setup_cfg_dependencies(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_options = false;
    let mut in_install_requires = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_options = trimmed == "[options]";
            in_install_requires = false;
            continue;
        }
        if !in_options {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            let (key, value) = trimmed.split_once('=').unwrap_or((trimmed, ""));
            in_install_requires = key.trim() == "install_requires";
            if in_install_requires {
                for item in value.split(',') {
                    push_python_package(&mut names, item);
                }
            }
            continue;
        }
        if in_install_requires {
            for item in trimmed.split(',') {
                push_python_package(&mut names, item);
            }
        }
    }
    names
}

fn python_declared_dependencies(ctx: &RepoContext, root: &str) -> Vec<String> {
    let mut names = Vec::new();
    for path in python_requirement_files(ctx, root) {
        if let Some(text) = ctx.read_at(root, &path) {
            names.extend(python_requirement_file_dependencies(&text));
        }
    }
    if let Some(text) = ctx.read_at(root, "pyproject.toml") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            names.extend(python_pyproject_dependencies(&value));
        }
    }
    if let Some(text) = ctx.read_at(root, "Pipfile") {
        if let Ok(value) = toml::from_str::<toml::Value>(&text) {
            if let Some(packages) = value
                .get("packages")
                .and_then(|packages| packages.as_table())
            {
                for name in packages.keys() {
                    push_python_package(&mut names, name);
                }
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "setup.py") {
        names.extend(python_setup_py_dependencies(&text));
    }
    if let Some(text) = ctx.read_at(root, "setup.cfg") {
        names.extend(python_setup_cfg_dependencies(&text));
    }
    names.sort();
    names.dedup();
    names
}

fn python_locked_dependencies(ctx: &RepoContext, root: &str) -> Vec<String> {
    let mut names = Vec::new();
    for lock in ["poetry.lock", "uv.lock"] {
        if let Some(text) = ctx.read_at(root, lock) {
            if let Ok(value) = toml::from_str::<toml::Value>(&text) {
                if let Some(packages) = value
                    .get("package")
                    .and_then(|packages| packages.as_array())
                {
                    for package in packages {
                        if let Some(name) = package.get("name").and_then(|name| name.as_str()) {
                            push_python_package(&mut names, name);
                        }
                    }
                }
            }
        }
    }
    if let Some(text) = ctx.read_at(root, "Pipfile.lock") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(packages) = value
                .get("default")
                .and_then(|packages| packages.as_object())
            {
                for name in packages.keys() {
                    push_python_package(&mut names, name);
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

fn python_web_dependencies(ctx: &RepoContext, root: &str) -> PythonWebDependencies {
    let declared = python_declared_dependencies(ctx, root);
    // Lockfiles may include development-only tools, so only fall back to them
    // when the project declares no runtime dependencies directly.
    let names = if declared.is_empty() {
        python_locked_dependencies(ctx, root)
    } else {
        declared
    };
    let mut deps = PythonWebDependencies::default();
    for name in &names {
        match name.as_str() {
            "fastapi" | "starlette" | "uvicorn" | "quart" | "litestar" => deps.uvicorn = true,
            "flask" => deps.flask = true,
            "gunicorn" => deps.gunicorn = true,
            "django" => deps.django = true,
            _ => {}
        }
    }
    deps
}

/// Find a module-level assignment (`app = ...`, `app: FastAPI = ...`) at
/// column zero. Indented assignments inside functions or classes are ignored.
fn find_top_level_assignment<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    for line in source.lines() {
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.starts_with('#')
        {
            continue;
        }
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        let rest = rest.trim_start();
        let rhs = if let Some(after) = rest.strip_prefix(':') {
            let Some(index) = after.find('=') else {
                continue;
            };
            &after[index + 1..]
        } else if let Some(after) = rest.strip_prefix('=') {
            after
        } else {
            continue;
        };
        let rhs = rhs.trim();
        if !rhs.is_empty() {
            return Some(rhs);
        }
    }
    None
}

const PYTHON_APP_VARIABLES: &[&str] = &[
    "app",
    "application",
    "asgi_app",
    "wsgi_app",
    "web_app",
    "api_app",
];

fn python_app_variable(source: &str) -> Option<(&'static str, &str)> {
    for &name in PYTHON_APP_VARIABLES {
        if let Some(rhs) = find_top_level_assignment(source, name) {
            return Some((name, rhs));
        }
    }
    None
}

fn python_source_uses_fastapi(source: &str) -> bool {
    source.contains("FastAPI(")
        || source.contains("from fastapi")
        || source.contains("Starlette(")
        || source.contains("from starlette.applications")
}

fn python_source_uses_flask(source: &str) -> bool {
    source.contains("Flask(") || source.contains("from flask")
}

/// Whether an app variable's right-hand side looks like an ASGI/WSGI app or
/// factory rather than an unrelated CLI object (for example `typer.Typer()`).
fn python_app_value_looks_like_web_app(rhs: &str) -> bool {
    const MARKERS: &[&str] = &[
        "FastAPI(",
        "Flask(",
        "Starlette(",
        "Quart(",
        "Sanic(",
        "Bottle(",
        "Litestar(",
        "get_application",
        "get_app",
        "create_app",
        "create_application",
        "make_app",
        "build_app",
        "get_wsgi_application",
        "get_asgi_application",
    ];
    if MARKERS.iter().any(|marker| rhs.contains(marker)) {
        return true;
    }
    let head: String = rhs
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
        .collect();
    let head = head.to_ascii_lowercase();
    head.contains("app")
        || head.contains("application")
        || head.contains("asgi")
        || head.contains("wsgi")
}

fn python_module_name(entry: &str) -> String {
    entry
        .trim_start_matches("./")
        .trim_end_matches(".py")
        .replace('/', ".")
}

fn python_uvicorn_command(entry: &str, app_var: &str) -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            "exec python3 -m uvicorn {}:{app_var} --host 0.0.0.0 --port ${{PORT:-8000}}",
            python_module_name(entry)
        ),
    ]
}

fn python_flask_command(entry: &str, app_var: &str) -> Vec<String> {
    let module = python_module_name(entry);
    let target = if matches!(app_var, "app" | "application") {
        module
    } else {
        format!("{module}:{app_var}")
    };
    vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("exec python3 -m flask --app {target} run --host 0.0.0.0 --port ${{PORT:-5000}}"),
    ]
}

fn python_gunicorn_command(entry: &str, app_var: &str) -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            "exec python3 -m gunicorn {}:{app_var} --bind 0.0.0.0:${{PORT:-8000}}",
            python_module_name(entry)
        ),
    ]
}

fn python_server_command_for_source(
    entry: &str,
    source: &str,
    deps: &PythonWebDependencies,
    require_app_variable: bool,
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
    let app_variable = python_app_variable(source);
    if require_app_variable && app_variable.is_none() {
        return None;
    }
    let app_var = app_variable
        .as_ref()
        .map(|(name, _)| *name)
        .unwrap_or("app");
    if python_source_uses_fastapi(source) {
        return Some((python_uvicorn_command(entry, app_var), RuntimeKind::Api));
    }
    if python_source_uses_flask(source) {
        return Some((python_flask_command(entry, app_var), RuntimeKind::Server));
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
    let (_, rhs) = app_variable?;
    if !python_app_value_looks_like_web_app(rhs) {
        return None;
    }
    if deps.flask {
        return Some((python_flask_command(entry, app_var), RuntimeKind::Server));
    }
    if deps.uvicorn {
        return Some((python_uvicorn_command(entry, app_var), RuntimeKind::Api));
    }
    if deps.gunicorn || deps.django {
        return Some((python_gunicorn_command(entry, app_var), RuntimeKind::Server));
    }
    None
}

fn python_server_command(
    ctx: &RepoContext,
    root: &str,
    entry: &str,
) -> Option<(Vec<String>, RuntimeKind)> {
    let source = ctx.read_at(root, entry).unwrap_or_default();
    let deps = python_web_dependencies(ctx, root);
    python_server_command_for_source(entry, &source, &deps, false)
}

fn python_web_candidate_allowed(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    let Some((name, parents)) = parts.split_last() else {
        return false;
    };
    if parents.iter().any(|part| {
        part.starts_with('.')
            || matches!(
                *part,
                "tests"
                    | "test"
                    | "migrations"
                    | "node_modules"
                    | "venv"
                    | "docs"
                    | "examples"
                    | "benchmarks"
                    | "scripts"
            )
    }) {
        return false;
    }
    !(name.starts_with("test_")
        || name.ends_with("_test.py")
        || matches!(*name, "conftest.py" | "setup.py" | "tests.py" | "test.py"))
}

fn python_entry_like_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "main.py" | "app.py" | "server.py" | "asgi.py" | "wsgi.py" | "application.py" | "api.py"
    )
}

fn python_web_candidate_score(path: &str, source: &str) -> i32 {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut score = match name {
        "main.py" | "app.py" => 100,
        "server.py" => 95,
        "asgi.py" | "wsgi.py" => 90,
        "application.py" | "api.py" => 85,
        _ => 40,
    };
    // A root-level application module (for example Flask's microblog.py)
    // outranks helper/task modules in a package that merely import the
    // framework. A conventional nested entrypoint (app/main.py, src/main.py)
    // still wins through its entry-name score.
    if !path.contains('/') {
        score += 40;
    } else {
        let mut components = path.split('/');
        if matches!(components.next(), Some("src" | "app")) {
            score += 10;
        }
        if path.matches('/').count() == 1 {
            score += 10;
        }
    }
    if python_source_uses_fastapi(source) || python_source_uses_flask(source) {
        score += 10;
    }
    score
}

fn python_web_entry(ctx: &RepoContext, root: &str) -> Option<(String, RuntimeKind)> {
    let deps = python_web_dependencies(ctx, root);
    let has_server_dependency = deps.any();
    let mut best: Option<(i32, String, RuntimeKind)> = None;
    for file in ctx.files_with_extensions(root, &["py"]) {
        if !python_web_candidate_allowed(&file) {
            continue;
        }
        if !has_server_dependency && !python_entry_like_name(&file) {
            continue;
        }
        let Some(source) = ctx.read_at(root, &file) else {
            continue;
        };
        if python_app_variable(&source).is_none() {
            continue;
        }
        let Some((_, kind)) = python_server_command_for_source(&file, &source, &deps, true) else {
            continue;
        };
        let score = python_web_candidate_score(&file, &source);
        let better = best
            .as_ref()
            .is_none_or(|(best_score, _, _)| score > *best_score);
        if better {
            best = Some((score, file, kind));
        }
    }
    best.map(|(_, file, kind)| (file, kind))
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

/// Fixed build environment for Python dependency installs. Native extension
/// directory and compiler debug paths in `.so` files, which changes both the
/// binary and every wheel RECORD hash across fresh builds. The flags add no
/// work for pure-Python packages and make installs deterministic even when the
/// build was not requested with `--reproducible`.
const PYTHON_DETERMINISTIC_COMPILER_FLAGS: &str =
    "-g0 -ffile-prefix-map=${WORKSPACE}=/workspace -fdebug-prefix-map=${WORKSPACE}=/workspace";

fn apply_deterministic_python_install_environment(stage: &mut StageDraft) {
    stage
        .environment
        .insert("SOURCE_DATE_EPOCH".into(), "0".into());
    stage
        .environment
        .insert("PYTHONHASHSEED".into(), "0".into());
    stage.environment.insert("ZERO_AR_DATE".into(), "1".into());
    stage
        .environment
        .insert("CFLAGS".into(), PYTHON_DETERMINISTIC_COMPILER_FLAGS.into());
    stage.environment.insert(
        "CXXFLAGS".into(),
        PYTHON_DETERMINISTIC_COMPILER_FLAGS.into(),
    );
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
    apply_deterministic_python_install_environment(&mut stage);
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
        let mut entry = python_entry(ctx, root);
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
        let mut server_kind: Option<RuntimeKind> = None;
        if let Some(current) = &entry {
            if let Some((_, kind)) = python_server_command(ctx, root, current) {
                server_kind = Some(kind);
                detection
                    .evidence
                    .push(format!("server pattern detected in {current}"));
            }
        }
        if server_kind.is_none() {
            if let Some((found, kind)) = python_web_entry(ctx, root) {
                if entry.as_deref() != Some(found.as_str()) {
                    detection.evidence.push(format!("entry: {found}"));
                }
                detection
                    .evidence
                    .push(format!("server pattern detected in {found}"));
                server_kind = Some(kind);
                entry = Some(found);
            }
        }
        if let Some(kind) = server_kind {
            detection.kind = kind;
        } else if entry.is_some() {
            if scripts.contains_key("start") {
                detection.kind = RuntimeKind::Server;
                detection.evidence.push("start script present".into());
            } else {
                detection.kind = RuntimeKind::Cli;
            }
        } else if !py_files.is_empty() {
            detection.kind = RuntimeKind::Library;
        } else {
            return Vec::new();
        }
        if let Some(current) = &entry {
            detection.metadata.insert("entry".into(), current.clone());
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
            apply_deterministic_python_install_environment(&mut stage);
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
            // Flask's built-in server defaults to 5000; ASGI/Django/gunicorn
            // commands default to 8000. Advertise the matching default in the
            // runtime contract and Dockerfile EXPOSE.
            let default_port = if runtime_command.iter().any(|arg| arg.contains("PORT:-5000")) {
                "5000"
            } else {
                "8000"
            };
            plan.runtime.port = default_port.parse::<u16>().ok();
            plan.runtime
                .required_env
                .push(EnvRequirementHelper::optional(
                    "PORT",
                    Some(default_port),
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

    fn detect_and_plan_for(files: &[(&str, &str)]) -> (Detection, ProviderPlan) {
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
        let plan = PythonProvider.plan(&ctx, &detection).unwrap();
        (detection, plan)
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

    #[test]
    fn fastapi_realworld_layout_detects_asgi_entrypoint_and_runtime_command() {
        let (detection, plan) = detect_and_plan_for(&[
            ("app/__init__.py", ""),
            (
                "app/main.py",
                r#"from fastapi import FastAPI


def get_application() -> FastAPI:
    application = FastAPI()
    return application


app = get_application()
"#,
            ),
            (
                "pyproject.toml",
                r#"[tool.poetry]
name = "fastapi-realworld-example-app"
[tool.poetry.dependencies]
python = "^3.9"
fastapi = "^0.79.1"
uvicorn = "^0.18.2"
"#,
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Api);
        assert_eq!(
            detection.metadata.get("entry").map(String::as_str),
            Some("app/main.py")
        );
        assert_eq!(plan.runtime_kind, RuntimeKind::Api);
        let command = plan.runtime.command.join(" ");
        assert!(
            command.contains("python3 -m uvicorn app.main:app"),
            "{command}"
        );
        assert!(command.contains("--host 0.0.0.0"), "{command}");
        assert!(command.contains("PORT:-8000"), "{command}");
        assert_eq!(plan.runtime.port, Some(8000));
    }

    #[test]
    fn dependency_gated_asgi_factory_entrypoint_is_detected_without_framework_import() {
        let (detection, plan) = detect_and_plan_for(&[
            (
                "app/__init__.py",
                r#"def create_app():
    return object()
"#,
            ),
            (
                "app/main.py",
                r#"from app import create_app

app = create_app()
"#,
            ),
            (
                "requirements.txt",
                "fastapi==0.110.0
uvicorn==0.29.0
",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Api);
        assert_eq!(
            detection.metadata.get("entry").map(String::as_str),
            Some("app/main.py")
        );
        let command = plan.runtime.command.join(" ");
        assert!(
            command.contains("python3 -m uvicorn app.main:app"),
            "{command}"
        );
    }

    #[test]
    fn fastapi_module_variable_other_than_app_is_used_in_command() {
        let (detection, plan) = detect_and_plan_for(&[(
            "main.py",
            "from fastapi import FastAPI

application = FastAPI()
",
        )]);
        assert_eq!(detection.kind, RuntimeKind::Api);
        let command = plan.runtime.command.join(" ");
        assert!(command.contains("uvicorn main:application"), "{command}");
    }

    #[test]
    fn src_layout_asgi_entrypoint_uses_dotted_module_and_src_pythonpath() {
        let (detection, plan) = detect_and_plan_for(&[
            ("src/__init__.py", ""),
            (
                "src/main.py",
                "from fastapi import FastAPI

app = FastAPI()
",
            ),
            (
                "requirements.txt",
                "fastapi==0.110.0
uvicorn==0.29.0
",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Api);
        let command = plan.runtime.command.join(" ");
        assert!(command.contains("uvicorn src.main:app"), "{command}");
        let pythonpath = plan
            .runtime
            .required_env
            .iter()
            .find(|env| env.name == "PYTHONPATH")
            .unwrap();
        assert_eq!(pythonpath.default.as_deref(), Some(".lingopack/deps:src"));
    }

    #[test]
    fn flask_factory_entrypoint_from_requirements_detects_server_command() {
        let (detection, plan) = detect_and_plan_for(&[
            (
                "microblog.py",
                "from app import create_app

app = create_app()
",
            ),
            (
                "app/__init__.py",
                "from flask import Flask

def create_app():
    return Flask(__name__)
",
            ),
            (
                "app/tasks.py",
                "from flask import render_template
from app import create_app

app = create_app()
",
            ),
            ("config.py", "SECRET_KEY = 'x'\n"),
            ("tests.py", "import unittest\n"),
            (
                "requirements.txt",
                "Flask==3.0.0
gunicorn==21.2.0
",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(
            detection.metadata.get("entry").map(String::as_str),
            Some("microblog.py")
        );
        let command = plan.runtime.command.join(" ");
        assert!(
            command.contains("python3 -m flask --app microblog run"),
            "{command}"
        );
        assert!(command.contains("PORT:-5000"), "{command}");
        assert_eq!(plan.runtime.port, Some(5000));
        let port = plan
            .runtime
            .required_env
            .iter()
            .find(|env| env.name == "PORT")
            .unwrap();
        assert_eq!(port.default.as_deref(), Some("5000"));
    }

    #[test]
    fn cli_and_library_plans_without_web_entrypoint_stay_unchanged() {
        let (detection, plan) = detect_and_plan_for(&[
            (
                "mylib/__init__.py",
                "def add(a, b):
    return a + b
",
            ),
            (
                "pyproject.toml",
                r#"[project]
name = "mylib"
dependencies = ["requests==2.31.0"]
"#,
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Library);
        assert_eq!(plan.runtime_kind, RuntimeKind::Library);
        assert!(plan.runtime.command.is_empty());

        // A CLI that happens to depend on a web framework but exposes no web
        // app entrypoint must remain a CLI.
        let (detection, plan) = detect_and_plan_for(&[
            (
                "main.py",
                r#"def main():
    print("hi")


if __name__ == "__main__":
    main()
"#,
            ),
            (
                "requirements.txt",
                "fastapi==0.110.0
uvicorn==0.29.0
",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Cli);
        assert_eq!(plan.runtime_kind, RuntimeKind::Cli);
        assert_eq!(
            plan.runtime.command,
            vec!["python3".to_string(), "main.py".to_string()]
        );

        // A CLI app object (Typer) is not an ASGI/WSGI app even when a server
        // dependency is also declared.
        let (detection, _plan) = detect_and_plan_for(&[
            (
                "main.py",
                r#"import typer

app = typer.Typer()


@app.command()
def hi():
    print("hi")
"#,
            ),
            (
                "requirements.txt",
                "typer==0.12.0
fastapi==0.110.0
",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Cli);
    }

    #[test]
    fn python_install_stage_sets_deterministic_native_build_environment() {
        let plan = plan_for(&[
            (
                "main.py",
                "print('hi')
",
            ),
            (
                "requirements.txt",
                "asyncpg==0.26.0
",
            ),
        ]);
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let env = &install.environment;
        assert_eq!(env.get("SOURCE_DATE_EPOCH").map(String::as_str), Some("0"));
        assert_eq!(env.get("PYTHONHASHSEED").map(String::as_str), Some("0"));
        assert_eq!(env.get("ZERO_AR_DATE").map(String::as_str), Some("1"));
        let cflags = env.get("CFLAGS").expect("CFLAGS must be set");
        assert!(cflags.contains("-g0"), "{cflags}");
        assert!(
            cflags.contains("-ffile-prefix-map=${WORKSPACE}=/workspace"),
            "{cflags}"
        );
        assert!(
            cflags.contains("-fdebug-prefix-map=${WORKSPACE}=/workspace"),
            "{cflags}"
        );
        assert_eq!(env.get("CXXFLAGS"), Some(cflags));

        // Tool provisioning is also a pip install and gets the same env.
        let plan = plan_for(&[
            (
                "main.py",
                "print('hi')
",
            ),
            (
                "pyproject.toml",
                "[tool.poetry]
name = \"app\"
[tool.poetry.dependencies]
python = \"^3.9\"
requests = \"^2.0\"
",
            ),
            (
                "poetry.lock",
                "[[package]]
name = \"requests\"
version = \"2.31.0\"
",
            ),
        ]);
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-poetry")
            .unwrap();
        assert_eq!(
            provision
                .environment
                .get("SOURCE_DATE_EPOCH")
                .map(String::as_str),
            Some("0")
        );
        assert!(provision
            .environment
            .get("CFLAGS")
            .is_some_and(|flags| flags.contains("-g0")));
    }
}
