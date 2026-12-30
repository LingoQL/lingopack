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
        let has_deps = ctx.exists_on_disk(root, ".lingopack/deps")
            || has_requirements(ctx, root)
            || pyproject_has_dependencies(ctx, root)
            || ctx.has(root, "poetry.lock")
            || ctx.has(root, "uv.lock")
            || ctx.has(root, "Pipfile.lock");
        let mut deps: Vec<String> = Vec::new();
        if has_deps && !ctx.exists_on_disk(root, ".lingopack/deps") {
            let script = match pm {
                "uv" => "set -eu; uv export --frozen --no-dev --no-hashes --output-file .lingopack/requirements.lock && uv pip install --target .lingopack/deps -r .lingopack/requirements.lock".to_string(),
                "poetry" => "set -eu; poetry export --without-hashes --without dev -f requirements.txt -o .lingopack/requirements.lock && python3 -m pip install --target .lingopack/deps -r .lingopack/requirements.lock".to_string(),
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
            let pip_cache = ctx.global(root, ".lingopack/cache/pip");
            let uv_cache = ctx.global(root, ".lingopack/cache/uv");
            stage.environment.insert(
                "PIP_CACHE_DIR".into(),
                format!("${{WORKSPACE}}/{pip_cache}"),
            );
            if pm == "uv" {
                stage
                    .environment
                    .insert("UV_CACHE_DIR".into(), format!("${{WORKSPACE}}/{uv_cache}"));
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
            if pm == "uv" {
                plan.toolchains.push(toolchain("uv", &["uv"], None));
            }
            if pm == "poetry" {
                plan.toolchains.push(toolchain("poetry", &["poetry"], None));
            }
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
        let excludes = vec![
            root_glob(root, "**/__pycache__"),
            root_glob(root, "**/*.pyc"),
            root_glob(root, "**/*.pyo"),
            ctx.global(root, ".lingopack/cache"),
            ctx.global(root, ".lingopack/pycache"),
            ctx.global(root, ".lingopack/toolchains"),
            ctx.global(root, ".lingopack-build-check"),
            ctx.global(root, ".venv"),
            ctx.global(root, ".pytest_cache"),
            ctx.global(root, ".mypy_cache"),
            ctx.global(root, ".ruff_cache"),
            ctx.global(root, "lingopack-output"),
            root_glob(root, "**/.DS_Store"),
        ];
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
    }
}
