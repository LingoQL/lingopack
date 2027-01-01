use std::collections::BTreeMap;

use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
};
use lingopack_core::{LingoPackError, Result};
use serde_json::Value;

use crate::util::*;
use crate::Provider;

/// Production registry fetches should fail over quickly instead of sitting
/// idle for npm's 10-second default backoff. These are defaults only; project
/// `[build.environment]` and `--env` can override them.
fn apply_node_network_defaults(stage: &mut StageDraft, pm: &str) {
    if !matches!(pm, "pnpm" | "npm") {
        return;
    }
    // npm reads npm_config_*; pnpm 11 reads pnpm_config_* for these settings.
    for prefix in ["npm_config_", "pnpm_config_"] {
        for (key, value) in [
            ("fetch_retries", "5"),
            ("fetch_retry_mintimeout", "1000"),
            ("fetch_retry_maxtimeout", "5000"),
            ("fetch_retry_factor", "2"),
            ("network_concurrency", "32"),
            ("maxsockets", "32"),
        ] {
            stage
                .environment
                .entry(format!("{prefix}{key}"))
                .or_insert_with(|| value.to_string());
        }
    }
}

const NODE_PM_HOME: &str = ".lingopack/home/node-pm";
/// Deterministic fallbacks used only when a project does not pin an exact
/// packageManager version. They are installed from npm at build time; Corepack
/// is never required.
const DEFAULT_PNPM_VERSION: &str = "11.22.0";
const DEFAULT_YARN_CLASSIC_VERSION: &str = "1.22.22";
const DEFAULT_YARN_BERRY_VERSION: &str = "4.19.0";

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeclaredPackageManager {
    name: &'static str,
    version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedPackageManager {
    name: &'static str,
    version: String,
    yarn_berry: bool,
    source: String,
    fallback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NodePmProvision {
    pm: &'static str,
    version: String,
    yarn_berry: bool,
    root: String,
}

impl NodePmProvision {
    fn npm_spec(&self) -> String {
        if self.pm == "yarn" && self.yarn_berry {
            format!("@yarnpkg/cli-dist@{}", self.version)
        } else {
            format!("{}@{}", self.pm, self.version)
        }
    }

    fn js_entry(&self) -> String {
        let (package, bin) = match (self.pm, self.yarn_berry) {
            ("pnpm", _) => ("pnpm", "bin/pnpm.cjs"),
            ("yarn", true) => ("@yarnpkg/cli-dist", "bin/yarn.js"),
            ("yarn", false) => ("yarn", "bin/yarn.js"),
            _ => ("npm", "bin/npm-cli.js"),
        };
        format!("{NODE_PM_HOME}/lib/node_modules/{package}/{bin}")
    }

    fn stage_command(&self, subcommand: &str, args: &[String]) -> Vec<String> {
        let mut argv = vec![
            "node".into(),
            workspace_relative_to_root(&self.root, &self.js_entry()),
        ];
        if !(self.pm == "yarn" && subcommand == "exec") {
            argv.push(subcommand.into());
        }
        argv.extend(args.iter().cloned());
        argv
    }
}

/// Convert a workspace-relative path into a path relative to a provider
/// working directory (for example `frontend` -> `../.lingopack/...`).
fn workspace_relative_to_root(root: &str, path: &str) -> String {
    let depth = root
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .count();
    if depth == 0 {
        path.to_string()
    } else {
        format!("{}{}", "../".repeat(depth), path)
    }
}

/// Workspace-local bin directory created by `npm install --global --prefix`.
/// Both the build workspace and the generated runtime image (which copies
/// `.lingopack/home/node-pm` to `/home/lingopack/node-pm`) expose `pnpm` and
/// `yarn` shims here.
fn node_pm_bin_path(provision: &NodePmProvision) -> String {
    workspace_relative_to_root(&provision.root, &format!("{NODE_PM_HOME}/bin"))
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Run a provisioned package-manager command with the manager's bin directory
/// on PATH, so lifecycle scripts and nested tooling (for example a workspace
/// root `postinstall: pnpm lint:ws`) invoke the same pnpm/Yarn release instead
/// of depending on a global installation or Corepack.
///
/// The PATH export has to happen inside the command shell: Docker appends the
/// image PATH after an explicit stage `PATH`, while native backends replace
/// `PATH` with the host/toolchain path, so a stage environment value alone
/// would not reach either backend reliably. `$PWD` is the stage working
/// directory, which lets the workspace-relative bin path work for subdirectory
/// roots and when a lifecycle script changes into a workspace package.
fn with_provisioned_pm_path(command: CommandDraft, provision: &NodePmProvision) -> CommandDraft {
    let export = format!("export PATH=\"$PWD/{}:$PATH\"", node_pm_bin_path(provision));
    let CommandDraft { argv, shell, env } = command;
    if let Some(script) = shell {
        let mut wrapped = CommandDraft::shell(format!("{export}\n{script}"));
        wrapped.env = env;
        return wrapped;
    }
    // `true` is the explicit no-op build command; wrapping it would hide the
    // no-op from the build-stage cache handling.
    if argv.len() == 1 && argv[0] == "true" {
        return CommandDraft {
            argv,
            shell: None,
            env,
        };
    }
    // Keep the original argv verbatim after the shell so tests and audit
    // tooling can still inspect the exact package-manager command being run.
    let mut wrapped = CommandDraft::argv([
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("{export}\nexec \"$@\""),
        "sh".to_string(),
    ]);
    wrapped.argv.extend(argv);
    wrapped.env = env;
    wrapped
}

fn package_manager_name(name: &str) -> std::result::Result<&'static str, String> {
    match name {
        "npm" => Ok("npm"),
        "pnpm" => Ok("pnpm"),
        "yarn" => Ok("yarn"),
        "bun" | "deno" => Err(format!(
            "packageManager '{name}' is handled by the dedicated {} provider",
            if name == "bun" { "Bun" } else { "Deno" }
        )),
        other => Err(format!(
            "unsupported Node package manager '{other}' (supported: npm, pnpm, yarn)"
        )),
    }
}

/// Parse an exact `name@version` declaration. Ranges, tags and path-like
/// versions are rejected: provisioning must install one immutable version.
fn exact_package_manager_version(version: &str) -> std::result::Result<String, String> {
    let version = version.split('+').next().unwrap_or("").trim();
    let valid = !version.is_empty()
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    if !valid {
        return Err(format!(
            "package manager version '{version}' is not an exact pinned version (ranges, tags, and paths are rejected)"
        ));
    }
    Ok(version.to_string())
}

fn parse_package_manager_field(raw: &str) -> std::result::Result<DeclaredPackageManager, String> {
    let Some((name, version)) = raw.split_once('@') else {
        return Err(format!(
            "packageManager '{raw}' must declare an exact name@version"
        ));
    };
    let name = package_manager_name(name.trim())?;
    let version = exact_package_manager_version(version)?;
    Ok(DeclaredPackageManager {
        name,
        version: Some(version),
    })
}

/// `devEngines.packageManager` may be an object or an array. An exact version
/// is used when present; a missing or non-exact version falls back to the
/// deterministic default for that manager.
fn parse_dev_engines_package_manager(
    package: &Value,
) -> std::result::Result<Option<DeclaredPackageManager>, String> {
    let Some(entry) = package
        .get("devEngines")
        .and_then(|value| value.get("packageManager"))
    else {
        return Ok(None);
    };
    let entries: Vec<&Value> = match entry.as_array() {
        Some(items) => items.iter().collect(),
        None => vec![entry],
    };
    let mut found: Option<DeclaredPackageManager> = None;
    for item in entries {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let name = package_manager_name(name.trim())?;
        let version = item
            .get("version")
            .and_then(Value::as_str)
            .and_then(|value| exact_package_manager_version(value).ok());
        let declared = DeclaredPackageManager { name, version };
        if let Some(previous) = &found {
            if previous.name != declared.name {
                return Err(format!(
                    "conflicting devEngines.packageManager entries: '{}' and '{}'",
                    previous.name, declared.name
                ));
            }
            if let (Some(a), Some(b)) = (&previous.version, &declared.version) {
                if a != b {
                    return Err(format!(
                        "conflicting devEngines.packageManager versions: '{}' and '{}'",
                        a, b
                    ));
                }
            }
            if previous.version.is_none() && declared.version.is_some() {
                found = Some(declared);
            }
        } else {
            found = Some(declared);
        }
    }
    Ok(found)
}

fn declared_package_manager(
    package: &Value,
) -> std::result::Result<Option<DeclaredPackageManager>, String> {
    if let Some(raw) = package.get("packageManager").and_then(Value::as_str) {
        return parse_package_manager_field(raw).map(Some);
    }
    parse_dev_engines_package_manager(package)
}

fn node_lockfile_managers(ctx: &RepoContext, root: &str) -> Vec<(&'static str, &'static str)> {
    let mut found = Vec::new();
    if ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json") {
        found.push(("npm", "package-lock.json/npm-shrinkwrap.json"));
    }
    if ctx.has(root, "pnpm-lock.yaml") {
        found.push(("pnpm", "pnpm-lock.yaml"));
    }
    if ctx.has(root, "yarn.lock") {
        found.push(("yarn", "yarn.lock"));
    }
    found
}

fn yarn_major(version: &str) -> Option<u64> {
    version.split('.').next()?.parse().ok()
}

fn yarn_berry_uses_pnp(ctx: &RepoContext, root: &str, resolved: &ResolvedPackageManager) -> bool {
    if resolved.name != "yarn" || !resolved.yarn_berry {
        return false;
    }
    let Some(text) = ctx.read_at(root, ".yarnrc.yml") else {
        return true;
    };
    !text.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("").trim();
        line.starts_with("nodeLinker:") && line.contains("node-modules")
    })
}

fn resolve_package_manager(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
) -> std::result::Result<ResolvedPackageManager, String> {
    let declared = declared_package_manager(package)?;
    let lockfiles = node_lockfile_managers(ctx, root);
    let yarnrc = ctx.has(root, ".yarnrc.yml");
    if let Some(declared) = declared {
        let conflicts: Vec<String> = lockfiles
            .iter()
            .filter(|(name, _)| *name != declared.name)
            .map(|(name, file)| format!("{name} ({file})"))
            .collect();
        if !conflicts.is_empty() {
            return Err(format!(
                "packageManager declares '{}' but conflicting lockfile(s) are present: {}",
                declared.name,
                conflicts.join(", ")
            ));
        }
        let source = if package.get("packageManager").is_some() {
            "packageManager field"
        } else {
            "devEngines.packageManager"
        };
        return match declared.name {
            "npm" => Ok(ResolvedPackageManager {
                name: "npm",
                version: declared.version.unwrap_or_else(|| "bundled".into()),
                yarn_berry: false,
                source: source.into(),
                fallback: false,
            }),
            "pnpm" => {
                let fallback = declared.version.is_none();
                Ok(ResolvedPackageManager {
                    name: "pnpm",
                    version: declared
                        .version
                        .unwrap_or_else(|| DEFAULT_PNPM_VERSION.into()),
                    yarn_berry: false,
                    source: source.into(),
                    fallback,
                })
            }
            "yarn" => {
                let declared_major = declared.version.as_deref().and_then(yarn_major);
                let berry = yarnrc || declared_major.is_some_and(|major| major >= 2);
                if yarnrc && declared_major == Some(1) {
                    return Err(
                        "packageManager declares Yarn 1 (Classic) but .yarnrc.yml selects Yarn Berry"
                            .into(),
                    );
                }
                if declared_major.is_some_and(|major| major >= 6) {
                    return Err(format!(
                        "Yarn {} requires Yarn Switch, which is not published by the available Yarn distribution; pin Yarn Classic 1.x or Yarn Berry 2-5",
                        declared.version.unwrap_or_default()
                    ));
                }
                let fallback = declared.version.is_none();
                let version = declared.version.unwrap_or_else(|| {
                    if berry {
                        DEFAULT_YARN_BERRY_VERSION.into()
                    } else {
                        DEFAULT_YARN_CLASSIC_VERSION.into()
                    }
                });
                Ok(ResolvedPackageManager {
                    name: "yarn",
                    version,
                    yarn_berry: berry,
                    source: source.into(),
                    fallback,
                })
            }
            _ => unreachable!(),
        };
    }
    if lockfiles.len() > 1 {
        let names = lockfiles
            .iter()
            .map(|(name, file)| format!("{name} ({file})"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "multiple Node lockfiles found without a packageManager declaration: {names}; declare packageManager in package.json"
        ));
    }
    if let Some((name, file)) = lockfiles.first().copied() {
        return Ok(match name {
            "pnpm" => ResolvedPackageManager {
                name: "pnpm",
                version: DEFAULT_PNPM_VERSION.into(),
                yarn_berry: false,
                source: format!("{} (fallback {DEFAULT_PNPM_VERSION})", file),
                fallback: true,
            },
            "yarn" => {
                let berry = yarnrc;
                let version = if berry {
                    DEFAULT_YARN_BERRY_VERSION
                } else {
                    DEFAULT_YARN_CLASSIC_VERSION
                };
                ResolvedPackageManager {
                    name: "yarn",
                    version: version.into(),
                    yarn_berry: berry,
                    source: format!("{} (fallback {version})", file),
                    fallback: true,
                }
            }
            _ => ResolvedPackageManager {
                name: "npm",
                version: "bundled".into(),
                yarn_berry: false,
                source: format!("{file} (built-in npm)"),
                fallback: false,
            },
        });
    }
    Ok(ResolvedPackageManager {
        name: "npm",
        version: "bundled".into(),
        yarn_berry: false,
        source: "default (built-in npm)".into(),
        fallback: false,
    })
}

/// Best-effort manager name for a detection that will fail later in planning
/// because of a package-manager/version conflict.
fn infer_package_manager_name(ctx: &RepoContext, root: &str, package: &Value) -> &'static str {
    if let Some(raw) = package.get("packageManager").and_then(Value::as_str) {
        if raw.starts_with("pnpm@") {
            return "pnpm";
        }
        if raw.starts_with("yarn@") {
            return "yarn";
        }
    }
    if let Some((name, _)) = node_lockfile_managers(ctx, root).into_iter().next() {
        return name;
    }
    "npm"
}

const VITE_CONFIG_FILES: &[&str] = &[
    "vite.config.ts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
    "vite.config.mts",
    "vite.config.cts",
];

const NEXT_CONFIG_FILES: &[&str] = &[
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "next.config.cjs",
];
const NUXT_CONFIG_FILES: &[&str] = &[
    "nuxt.config.ts",
    "nuxt.config.js",
    "nuxt.config.mjs",
    "nuxt.config.cjs",
];
const ASTRO_CONFIG_FILES: &[&str] = &[
    "astro.config.mjs",
    "astro.config.ts",
    "astro.config.js",
    "astro.config.cjs",
];
const REMIX_CONFIG_FILES: &[&str] = &[
    "remix.config.js",
    "remix.config.cjs",
    "remix.config.mjs",
    "remix.config.ts",
];
const SVELTE_CONFIG_FILES: &[&str] = &["svelte.config.js", "svelte.config.ts"];
const REACT_ROUTER_CONFIG_FILES: &[&str] = &[
    "react-router.config.ts",
    "react-router.config.js",
    "react-router.config.mjs",
];
const SOLIDSTART_CONFIG_FILES: &[&str] = &["app.config.ts", "app.config.js", "app.config.mjs"];

/// Direct server-framework dependencies. A `vite` devDependency in these
/// projects is usually the test runner (vitest) or a bundler plugin, not the
/// application's build tool.
fn server_framework_dependency(package: &Value) -> Option<&'static str> {
    let deps = pkg_dependencies(package);
    if deps.iter().any(|dep| {
        dep == "@nestjs/core" || dep == "@nestjs/common" || dep.starts_with("@nestjs/platform-")
    }) {
        return Some("NestJS");
    }
    const SERVER_DEPS: &[(&str, &str)] = &[
        ("express", "Express"),
        ("fastify", "Fastify"),
        ("hono", "Hono"),
        ("koa", "Koa"),
        ("@hapi/hapi", "hapi"),
        ("restify", "Restify"),
        ("@adonisjs/core", "AdonisJS"),
        ("@feathersjs/feathers", "Feathers"),
        ("elysia", "Elysia"),
    ];
    SERVER_DEPS
        .iter()
        .find_map(|(dep, name)| deps.contains(*dep).then_some(*name))
}

/// True when a script token invokes the `vite` binary (not `vitest`).
fn script_invokes_vite(script: &str) -> bool {
    script
        .split(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | '|' | '(' | ')' | '"' | '\''))
        .any(|token| token == "vite" || token.ends_with("/vite") || token == "vite.cmd")
}

/// Whether `vite` is actually the application's build tool. A bare `vite`
/// devDependency is not enough: vitest and framework test setups (for example
/// NestJS) also declare it. Require a Vite config, a production dependency on
/// Vite, a build script that invokes Vite, or Vite's conventional root
/// `index.html` entry.
fn vite_is_build_tool(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    scripts: &BTreeMap<String, String>,
    vite_config: bool,
) -> bool {
    if vite_config {
        return true;
    }
    if package
        .get("dependencies")
        .and_then(Value::as_object)
        .is_some_and(|deps| deps.contains_key("vite"))
    {
        return true;
    }
    if scripts
        .get("build")
        .is_some_and(|script| script_invokes_vite(script))
    {
        return true;
    }
    ctx.has(root, "index.html")
}

/// Classic Remix (remix.config.*) writes browser assets to `public/build` by
/// default and may override `assetsBuildDirectory`. Vite-based Remix v2 and
/// React Router framework builds write them under `build/client`.
fn remix_assets_build_directory(ctx: &RepoContext, root: &str) -> String {
    for config in [
        "remix.config.js",
        "remix.config.cjs",
        "remix.config.mjs",
        "remix.config.ts",
    ] {
        let Some(text) = ctx.read_at(root, config) else {
            continue;
        };
        let Some(position) = text.find("assetsBuildDirectory") else {
            continue;
        };
        let rest = text[position + "assetsBuildDirectory".len()..].trim_start();
        let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
        let Some(quote) = rest.chars().next() else {
            continue;
        };
        if quote != '"' && quote != '\'' {
            continue;
        }
        let value: String = rest
            .chars()
            .skip(1)
            .take_while(|character| *character != quote)
            .collect();
        let value = value.trim().trim_start_matches("./").trim_end_matches('/');
        if !value.is_empty()
            && !value.starts_with('/')
            && !value.split('/').any(|segment| segment == "..")
        {
            return value.to_string();
        }
    }
    "public/build".to_string()
}

fn detect_framework(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
) -> Option<(&'static str, &'static str, &'static str)> {
    // (framework name, kind: static|server, config marker)
    let has = |dep: &str| {
        package
            .get("dependencies")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(dep))
            || package
                .get("devDependencies")
                .and_then(Value::as_object)
                .is_some_and(|m| m.contains_key(dep))
    };
    let has_file = |names: &[&str]| ctx.first_existing(root, names).is_some();
    if has("next") || has_file(NEXT_CONFIG_FILES) {
        return Some(("Next.js", "server", "next"));
    }
    if has("nuxt") || has_file(NUXT_CONFIG_FILES) {
        return Some(("Nuxt", "server", "nuxt"));
    }
    if has("@sveltejs/kit") || has_file(SVELTE_CONFIG_FILES) {
        return Some(("SvelteKit", "server", "sveltekit"));
    }
    if has("astro") || has_file(ASTRO_CONFIG_FILES) {
        return Some(("Astro", "static", "astro"));
    }
    if has("@remix-run/react")
        || has("@remix-run/node")
        || has("@remix-run/dev")
        || has_file(REMIX_CONFIG_FILES)
    {
        return Some(("Remix", "server", "remix"));
    }
    if has_file(REACT_ROUTER_CONFIG_FILES)
        || pkg_dependencies(package)
            .iter()
            .any(|dep| dep.starts_with("@react-router/"))
    {
        return Some(("React Router", "server", "react-router"));
    }
    if has("@builder.io/qwik") || has("@builder.io/qwik-city") {
        return Some(("Qwik", "static", "qwik"));
    }
    if has("@solidjs/start") {
        return Some(("SolidStart", "server", "solidstart"));
    }
    if has("@angular/core") || has_file(&["angular.json"]) {
        return Some(("Angular", "static", "angular"));
    }
    if has("vue") || has_file(&["vue.config.js"]) {
        return Some(("Vue", "static", "vue"));
    }
    if has("svelte") {
        return Some(("Svelte", "static", "svelte"));
    }
    let vite_config = has_file(VITE_CONFIG_FILES);
    if (has("vite") || vite_config)
        && server_framework_dependency(package).is_none()
        && vite_is_build_tool(ctx, root, package, &pkg_scripts(package), vite_config)
    {
        return Some(("Vite", "static", "vite"));
    }
    if has("gatsby") || has_file(&["gatsby-config.js", "gatsby-config.ts"]) {
        return Some(("Gatsby", "static", "gatsby"));
    }
    if has("ember-source") || has_file(&["ember-cli-build.js"]) {
        return Some(("Ember", "static", "ember"));
    }
    if has("@11ty/eleventy")
        || has_file(&[".eleventy.js", "eleventy.config.js", "eleventy.config.cjs"])
    {
        return Some(("Eleventy", "static", "eleventy"));
    }
    None
}

/// Accept a simple relative path from framework config or a build script.
/// Reject absolute paths, parent traversal and interpolated values so provider
/// output roots stay inside the source workspace.
fn clean_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.contains("${")
    {
        return None;
    }
    if trimmed
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Read a plain string literal assigned to `key` in a JS/TS or JSON config.
fn config_string_value(source: &str, key: &str) -> Option<String> {
    config_values_after(source, key)
        .into_iter()
        .find_map(|raw| {
            let quote = raw.chars().next()?;
            if !matches!(quote, '"' | '\'' | '`') {
                return None;
            }
            let value: String = raw[quote.len_utf8()..]
                .chars()
                .take_while(|character| *character != quote)
                .collect();
            clean_relative_path(&value)
        })
}

fn script_dir_flag(script: &str, flag: &str) -> Option<String> {
    let tokens = script_tokens(script);
    let prefix = format!("{flag}=");
    for (index, token) in tokens.iter().enumerate() {
        if *token == flag {
            return tokens
                .get(index + 1)
                .and_then(|value| clean_relative_path(value));
        }
        if let Some(value) = token.strip_prefix(&prefix) {
            return clean_relative_path(value);
        }
    }
    None
}

fn scripts_dir_flag(
    scripts: &BTreeMap<String, String>,
    flag: &str,
    names: &[&str],
) -> Option<String> {
    names
        .iter()
        .filter_map(|name| scripts.get(*name))
        .find_map(|script| script_dir_flag(script, flag))
}

fn vite_out_dir(ctx: &RepoContext, root: &str, scripts: &BTreeMap<String, String>) -> String {
    framework_config_text(ctx, root, VITE_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "outDir"))
        .or_else(|| {
            scripts_dir_flag(
                scripts,
                "--outDir",
                &["build", "build.client", "build.server"],
            )
        })
        .unwrap_or_else(|| "dist".into())
}

fn next_dist_dir(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, NEXT_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "distDir"))
        .unwrap_or_else(|| ".next".into())
}

fn sveltekit_out_dir(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, SVELTE_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "outDir"))
        .unwrap_or_else(|| "build".into())
}

fn astro_out_dir(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, ASTRO_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "outDir"))
        .unwrap_or_else(|| "dist".into())
}

fn nuxt_major_version(package: &Value) -> Option<u64> {
    let spec = ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .find_map(|section| {
            package
                .get(*section)
                .and_then(Value::as_object)
                .and_then(|deps| deps.get("nuxt"))
                .and_then(Value::as_str)
        })?;
    let digits: String = spec
        .trim()
        .trim_start_matches(|character: char| !character.is_ascii_digit())
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn nuxt_is_legacy(package: &Value) -> bool {
    nuxt_major_version(package).is_some_and(|major| major <= 2)
}

/// Nuxt 2 generates static sites into `generate.dir` (default `dist`) while
/// Nuxt 3/4 emit Nitro static output under `.output/public`.
fn nuxt_static_output_dir(ctx: &RepoContext, root: &str, package: &Value) -> String {
    let config = framework_config_text(ctx, root, NUXT_CONFIG_FILES);
    if nuxt_is_legacy(package) {
        let custom = config.as_deref().and_then(|text| {
            let start = text.find("generate")?;
            config_string_value(&text[start..], "dir")
        });
        return custom.unwrap_or_else(|| "dist".into());
    }
    let custom_root = config.as_deref().and_then(|text| {
        let start = text.find("output")?;
        config_string_value(&text[start..], "dir")
    });
    match custom_root {
        Some(root) => format!("{root}/public"),
        None => ".output/public".into(),
    }
}

fn nuxt_server_output_dir(ctx: &RepoContext, root: &str, package: &Value) -> String {
    if nuxt_is_legacy(package) {
        framework_config_text(ctx, root, NUXT_CONFIG_FILES)
            .and_then(|text| config_string_value(&text, "buildDir"))
            .unwrap_or_else(|| ".nuxt".into())
    } else {
        let config = framework_config_text(ctx, root, NUXT_CONFIG_FILES);
        config
            .as_deref()
            .and_then(|text| {
                let start = text.find("output")?;
                config_string_value(&text[start..], "dir")
            })
            .unwrap_or_else(|| ".output".into())
    }
}

fn remix_build_directory(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, REMIX_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "buildDirectory"))
        .or_else(|| {
            framework_config_text(ctx, root, VITE_CONFIG_FILES)
                .and_then(|text| config_string_value(&text, "buildDirectory"))
        })
        .unwrap_or_else(|| "build".into())
}

fn react_router_build_directory(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, REACT_ROUTER_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "buildDirectory"))
        .unwrap_or_else(|| "build".into())
}

fn solidstart_output_dir(ctx: &RepoContext, root: &str) -> String {
    framework_config_text(ctx, root, SOLIDSTART_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "outDir"))
        .unwrap_or_else(|| ".output".into())
}

fn qwik_output_dir(ctx: &RepoContext, root: &str, scripts: &BTreeMap<String, String>) -> String {
    framework_config_text(ctx, root, VITE_CONFIG_FILES)
        .and_then(|text| config_string_value(&text, "outDir"))
        .or_else(|| {
            scripts_dir_flag(
                scripts,
                "--outDir",
                &["build.client", "build.server", "build"],
            )
        })
        .unwrap_or_else(|| "dist".into())
}

fn json_property_value<'a>(value: &'a Value, property: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(property) {
                return Some(found);
            }
            map.values()
                .find_map(|child| json_property_value(child, property))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|child| json_property_value(child, property)),
        _ => None,
    }
}

fn json_object_property_value<'a>(value: &'a Value, property: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(property) {
                if found.is_object() {
                    return Some(found);
                }
            }
            map.values()
                .find_map(|child| json_object_property_value(child, property))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|child| json_object_property_value(child, property)),
        _ => None,
    }
}

/// Angular's `outputPath` is either a string or an object with a `base` root
/// plus optional `browser`/`server` subdirectories.
fn angular_output_details(ctx: &RepoContext, root: &str) -> (String, String) {
    let fallback = ("dist".to_string(), "server".to_string());
    let Some(text) = ctx.read_at(root, "angular.json") else {
        return fallback;
    };
    let Ok(value) = serde_json::from_str::<Value>(&strip_jsonc(&text)) else {
        return fallback;
    };
    let Some(output) = json_property_value(&value, "outputPath") else {
        return fallback;
    };
    match output {
        Value::String(text) => (
            clean_relative_path(text).unwrap_or_else(|| fallback.0.clone()),
            fallback.1,
        ),
        Value::Object(map) => {
            let base = map
                .get("base")
                .and_then(Value::as_str)
                .and_then(clean_relative_path)
                .unwrap_or_else(|| fallback.0.clone());
            let server = map
                .get("server")
                .and_then(Value::as_str)
                .and_then(clean_relative_path)
                .unwrap_or_else(|| fallback.1.clone());
            (base, server)
        }
        _ => fallback,
    }
}

fn angular_output_dir(ctx: &RepoContext, root: &str) -> String {
    angular_output_details(ctx, root).0
}

/// Existing Angular tests and artifacts use the workspace-level `dist` root
/// when outputPath is nested beneath it; keep that stable while still
/// honoring outputPath values outside `dist`.
fn angular_include_dir(ctx: &RepoContext, root: &str) -> String {
    let output = angular_output_dir(ctx, root);
    if output == "dist" || output.starts_with("dist/") {
        "dist".into()
    } else {
        output
    }
}

fn framework_tool_name(framework: &str) -> &'static str {
    match framework {
        "Next.js" => "next",
        "Nuxt" => "nuxt",
        "Astro" => "astro",
        "SvelteKit" => "vite",
        "Remix" => "remix",
        "React Router" => "react-router",
        "SolidStart" => "vinxi",
        "Vite" | "Vue" | "Svelte" => "vite",
        "Qwik" => "qwik",
        "Angular" => "ng",
        "Gatsby" => "gatsby",
        "Ember" => "ember",
        "Eleventy" => "eleventy",
        _ => "vite",
    }
}

fn framework_static_output_dir(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    framework: &str,
    scripts: &BTreeMap<String, String>,
) -> String {
    match framework {
        "Next.js" => "out".into(),
        "Nuxt" => nuxt_static_output_dir(ctx, root, package),
        "Astro" => astro_out_dir(ctx, root),
        "SvelteKit" => sveltekit_out_dir(ctx, root),
        "Remix" => {
            let directory = remix_build_directory(ctx, root);
            if ctx.first_existing(root, VITE_CONFIG_FILES).is_some() {
                format!("{directory}/client")
            } else {
                directory
            }
        }
        "React Router" => format!("{}/client", react_router_build_directory(ctx, root)),
        "SolidStart" => format!("{}/public", solidstart_output_dir(ctx, root)),
        "Vite" | "Vue" | "Svelte" => vite_out_dir(ctx, root, scripts),
        "Qwik" => qwik_output_dir(ctx, root, scripts),
        "Angular" => angular_output_dir(ctx, root),
        "Gatsby" => "public".into(),
        "Eleventy" => "_site".into(),
        "Ember" => "dist".into(),
        _ => "dist".into(),
    }
}

fn framework_server_output_dirs(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    framework: &str,
    scripts: &BTreeMap<String, String>,
) -> Vec<String> {
    match framework {
        "Next.js" => vec![next_dist_dir(ctx, root)],
        "Nuxt" => vec![nuxt_server_output_dir(ctx, root, package)],
        "Astro" => vec![astro_out_dir(ctx, root)],
        "SvelteKit" => vec![sveltekit_out_dir(ctx, root)],
        "Remix" => {
            let directory = remix_build_directory(ctx, root);
            if ctx.first_existing(root, VITE_CONFIG_FILES).is_some() {
                vec![format!("{directory}/client"), format!("{directory}/server")]
            } else {
                let mut dirs = vec![directory];
                let assets = remix_assets_build_directory(ctx, root);
                if !dirs.iter().any(|existing| {
                    assets == *existing || assets.starts_with(&format!("{existing}/"))
                }) {
                    dirs.push(assets);
                }
                dirs
            }
        }
        "React Router" => {
            let directory = react_router_build_directory(ctx, root);
            vec![format!("{directory}/client"), format!("{directory}/server")]
        }
        "SolidStart" => vec![solidstart_output_dir(ctx, root)],
        "Vite" | "Vue" | "Svelte" => vec![vite_out_dir(ctx, root, scripts)],
        "Qwik" => vec![qwik_output_dir(ctx, root, scripts)],
        "Angular" => vec![angular_output_dir(ctx, root)],
        _ => Vec::new(),
    }
}

fn tsconfig_out_dir(ctx: &RepoContext, root: &str) -> (String, Option<String>) {
    let Some(text) = ctx.read_at(root, "tsconfig.json") else {
        return (".".into(), None);
    };
    let Ok(value) = serde_json::from_str::<Value>(&strip_jsonc(&text)) else {
        return (".".into(), None);
    };
    let options = value.get("compilerOptions");
    let out_dir = options
        .and_then(|o| o.get("outDir"))
        .and_then(Value::as_str)
        .unwrap_or(".")
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string();
    let root_dir = options
        .and_then(|o| o.get("rootDir"))
        .and_then(Value::as_str)
        .map(|s| s.trim_start_matches("./").trim_end_matches('/').to_string());
    (
        if out_dir.is_empty() {
            ".".into()
        } else {
            out_dir
        },
        root_dir,
    )
}

fn entry_candidates() -> &'static [&'static str] {
    &[
        "src/index.ts",
        "src/main.ts",
        "src/server.ts",
        "src/app.ts",
        "src/index.tsx",
        "src/main.tsx",
        "index.ts",
        "main.ts",
        "server.ts",
        "app.ts",
        "index.tsx",
        "main.tsx",
        "src/index.mts",
        "src/main.mts",
        "index.mts",
        "main.mts",
        "src/index.js",
        "src/main.js",
        "src/server.js",
        "src/app.js",
        "index.js",
        "main.js",
        "server.js",
        "app.js",
        "src/index.mjs",
        "index.mjs",
        "src/index.cjs",
        "index.cjs",
        "dist/index.js",
        "dist/main.js",
        "build/index.js",
    ]
}

fn source_entry(ctx: &RepoContext, root: &str, package: &Value) -> Option<String> {
    if let Some(main) = package.get("main").and_then(Value::as_str) {
        let main = main.trim_start_matches("./");
        if ctx.has(root, main) {
            return Some(main.to_string());
        }
        if !main.ends_with(".ts") {
            let ts_candidate = main.trim_end_matches(".js").to_string() + ".ts";
            if ctx.has(root, &ts_candidate) {
                return Some(ts_candidate);
            }
        }
    }
    if let Some(bin) = pkg_bin_value(package) {
        let bin = bin.trim_start_matches("./");
        if ctx.has(root, bin) {
            return Some(bin.to_string());
        }
    }
    for candidate in entry_candidates() {
        if ctx.has(root, candidate) {
            return Some((*candidate).to_string());
        }
    }
    // A lone TypeScript/JavaScript file is still an application.
    for ext in ["ts", "tsx", "mts", "js", "mjs", "cjs", "jsx"] {
        let files = ctx.files_with_extensions(root, &[ext]);
        if let Some(first) = files
            .into_iter()
            .find(|f| !f.ends_with(".d.ts") && !f.contains("/"))
        {
            return Some(first);
        }
    }
    None
}

/// A package `bin`/`main` path that points into a directory produced by the
/// build script (for example Hono's `bin: ./dist/cli.cjs` with `build: tsup`).
/// The path does not exist in the source tree, so `source_entry` cannot see
/// it, but it is the real runtime entry after the build. Using the source
/// entry instead would run TypeScript or source files that import build-only
/// paths and omit generated runtime files.
fn built_package_entry(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    scripts: &BTreeMap<String, String>,
    build_outputs: &[String],
) -> Option<String> {
    if !scripts.contains_key("build") {
        return None;
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(bin) = pkg_bin_value(package) {
        candidates.push(bin);
    }
    if let Some(main) = package.get("main").and_then(Value::as_str) {
        candidates.push(main.to_string());
    }
    for candidate in candidates {
        let candidate = candidate.trim_start_matches("./").to_string();
        let Some((directory, _)) = candidate.rsplit_once('/') else {
            continue;
        };
        if directory.is_empty() {
            continue;
        }
        let directory_global = ctx.global(root, directory);
        let built = build_outputs.iter().any(|output| {
            output == &directory_global || directory_global.starts_with(&format!("{output}/"))
        });
        if built {
            return Some(candidate);
        }
    }
    None
}

fn looks_like_server(ctx: &RepoContext, root: &str, entry: Option<&str>) -> bool {
    let Some(entry) = entry else {
        return false;
    };
    let Some(text) = ctx.read_at(root, entry) else {
        return false;
    };
    [
        "createServer(",
        ".listen(",
        "express(",
        "fastify(",
        "NestFactory.create(",
        "new Koa(",
        "new Hono(",
        "new Elysia(",
        "Bun.serve(",
        "Deno.serve(",
        "http.listen(",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// Whether a source module imports `name` (bare specifier or a subpath such
/// as `@faker-js/faker/locale/en`). Only import-like contexts count, so a
/// package name mentioned in a log message or comment does not trigger.
fn source_imports_module(text: &str, name: &str) -> bool {
    let mut rest = text;
    let mut offset = 0usize;
    while let Some(found) = rest.find(name) {
        let position = offset + found;
        let before = text[..position].chars().next_back();
        let after = &text[position + name.len()..];
        let quoted_before = matches!(before, Some('"' | '\'' | '`'));
        let boundary_after = after.starts_with('"')
            || after.starts_with('\'')
            || after.starts_with('`')
            || after.starts_with('/');
        if quoted_before && boundary_after {
            let start = position.saturating_sub(80);
            let prefix = &text[start..position];
            let statement = prefix.rsplit([';', '\n']).next().unwrap_or(prefix);
            if statement.contains("require")
                || statement.contains("import")
                || statement.contains("from")
                || statement.contains("export")
            {
                return true;
            }
        }
        offset = position + name.len();
        rest = &text[offset..];
    }
    false
}

/// Runtime source files (not tests, build configs or generated output).
fn is_runtime_source(rel: &str) -> bool {
    let extension = rel.rsplit('.').next().unwrap_or("");
    if !matches!(
        extension,
        "js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx"
    ) {
        return false;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|part| {
        matches!(
            *part,
            "node_modules"
                | "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "e2e"
                | "fixtures"
                | "coverage"
                | "dist"
                | "build"
                | ".github"
        )
    }) {
        return false;
    }
    let filename = parts.last().copied().unwrap_or("");
    if filename.ends_with(".d.ts") || filename.contains(".test.") || filename.contains(".spec.") {
        return false;
    }
    // Build/lint configuration only runs at build time, never in the runtime
    // artifact; a devDependency imported there is safe to prune.
    !(filename.contains(".config.")
        || filename.starts_with("eslint")
        || filename.starts_with("prettier")
        || filename.starts_with("tsconfig")
        || filename.starts_with("biome")
        || filename.starts_with("jest")
        || filename.starts_with("vitest")
        || filename.starts_with("knexfile")
        || filename.starts_with("drizzle.config"))
}

/// True when application source imports a package declared in
/// `devDependencies` (for example a Knex seed that runs at server boot and
/// uses `@faker-js/faker`). `npm prune --omit=dev` would delete that module
/// and break the runtime, so the finalize prune stage must be skipped.
fn dev_dependencies_imported_by_application(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
) -> bool {
    let Some(dev_dependencies) = package.get("devDependencies").and_then(Value::as_object) else {
        return false;
    };
    let mut names: Vec<&str> = dev_dependencies.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names.is_empty() {
        return false;
    }
    for file in ctx.rel_files(root) {
        if !is_runtime_source(&file) {
            continue;
        }
        let Some(text) = ctx.read_at(root, &file) else {
            continue;
        };
        if names.iter().any(|name| source_imports_module(&text, name)) {
            return true;
        }
    }
    false
}

/// Remove JavaScript/TypeScript comments while preserving string literals so
/// commented-out configuration cannot be mistaken for an active build mode.
fn strip_js_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut quote: Option<char> = None;
    let mut index = 0usize;
    while index < chars.len() {
        let character = chars[index];
        if let Some(active) = quote {
            out.push(character);
            if character == '\\' {
                index += 1;
                if let Some(next) = chars.get(index) {
                    out.push(*next);
                }
            } else if character == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                out.push(character);
                index += 1;
            }
            '/' if chars.get(index + 1) == Some(&'/') => {
                index += 2;
                while index < chars.len() {
                    let next = chars[index];
                    index += 1;
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.get(index + 1) == Some(&'*') => {
                index += 2;
                while index < chars.len() {
                    let next = chars[index];
                    index += 1;
                    if next == '*' && chars.get(index) == Some(&'/') {
                        index += 1;
                        break;
                    }
                    if next == '\n' {
                        out.push('\n');
                    }
                }
            }
            _ => {
                out.push(character);
                index += 1;
            }
        }
    }
    out
}

fn framework_config_text(ctx: &RepoContext, root: &str, names: &[&str]) -> Option<String> {
    let name = ctx.first_existing(root, names)?;
    ctx.read_at(root, &name)
        .map(|text| strip_js_comments(&text))
}

fn config_values_after<'a>(source: &'a str, key: &str) -> Vec<&'a str> {
    let mut values = Vec::new();
    let mut search = 0usize;
    while let Some(offset) = source[search..].find(key) {
        let start = search + offset;
        let end = start + key.len();
        search = end;
        let boundary_ok = source[..start].chars().next_back().is_none_or(|character| {
            !(character.is_alphanumeric() || character == '_' || character == '$')
        });
        if !boundary_ok {
            continue;
        }
        let after_key = source[end..].trim_start();
        let after_key = after_key
            .strip_prefix('"')
            .or_else(|| after_key.strip_prefix('\''))
            .unwrap_or(after_key)
            .trim_start();
        let Some(after_separator) = after_key
            .strip_prefix(':')
            .or_else(|| after_key.strip_prefix('='))
        else {
            continue;
        };
        values.push(after_separator.trim_start());
    }
    values
}

fn config_value_is(source: &str, key: &str, value: &str) -> bool {
    config_values_after(source, key).into_iter().any(|raw| {
        let raw = raw
            .strip_prefix('"')
            .or_else(|| raw.strip_prefix('\''))
            .unwrap_or(raw);
        raw.strip_prefix(value).is_some_and(|rest| {
            rest.chars().next().is_none_or(|character| {
                matches!(character, '"' | '\'' | ',' | '}' | ')' | ';') || character.is_whitespace()
            })
        })
    })
}

fn config_key_is_object(source: &str, key: &str) -> bool {
    config_values_after(source, key)
        .into_iter()
        .any(|raw| raw.starts_with('{'))
}

fn script_tokens(script: &str) -> Vec<&str> {
    script
        .split(|character: char| {
            character.is_whitespace()
                || matches!(character, '&' | ';' | '|' | '(' | ')' | '"' | '\'')
        })
        .filter(|token| !token.is_empty())
        .collect()
}

fn script_invokes_subcommand(script: &str, tools: &[&str], subcommand: &str) -> bool {
    let tokens = script_tokens(script);
    tokens.windows(2).any(|pair| {
        let tool = pair[0];
        let matches_tool = tools.iter().any(|candidate| {
            tool == *candidate
                || tool.ends_with(&format!("/{candidate}"))
                || tool == format!("{candidate}.cmd").as_str()
                || tool == format!("npm:{candidate}").as_str()
        });
        matches_tool && pair[1] == subcommand
    })
}

fn script_is_static_preview(script: &str) -> bool {
    ["vite", "astro", "nuxt", "nuxi"]
        .iter()
        .any(|tool| script_invokes_subcommand(script, &[*tool], "preview"))
}

fn script_runs_node_server(script: &str) -> bool {
    let tokens = script_tokens(script);
    tokens
        .iter()
        .any(|token| *token == "node" || token.ends_with("/node"))
        && tokens
            .iter()
            .any(|token| token.contains("dist/") || token.contains("server"))
}

fn next_config_exports_static(ctx: &RepoContext, root: &str) -> bool {
    framework_config_text(ctx, root, NEXT_CONFIG_FILES)
        .is_some_and(|text| config_value_is(&text, "output", "export"))
}

fn next_exports_static(ctx: &RepoContext, root: &str, scripts: &BTreeMap<String, String>) -> bool {
    let config_exports = next_config_exports_static(ctx, root);
    let script_exports = ["build", "export"].iter().any(|name| {
        scripts
            .get(*name)
            .is_some_and(|script| script_invokes_subcommand(script, &["next"], "export"))
    });
    config_exports || script_exports
}

fn sveltekit_adapter(ctx: &RepoContext, root: &str, package: &Value) -> &'static str {
    let config = framework_config_text(ctx, root, SVELTE_CONFIG_FILES);
    if let Some(text) = &config {
        if text.contains("adapter-static") {
            return "static";
        }
        // Any other explicit adapter (adapter-node, adapter-vercel,
        // adapter-cloudflare, adapter-auto, ...) uses a server/preview runtime.
        for adapter in [
            "adapter-node",
            "adapter-vercel",
            "adapter-netlify",
            "adapter-cloudflare",
            "adapter-aws",
            "adapter-azure",
            "adapter-auto",
            "adapter-bun",
            "adapter-deno",
        ] {
            if text.contains(adapter) {
                return "node";
            }
        }
    }
    if pkg_has_dep(package, &["@sveltejs/adapter-static"]) {
        return "static";
    }
    "node"
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameworkTarget {
    Static,
    Server,
}

#[derive(Clone, Debug)]
struct FrameworkBuildMode {
    target: FrameworkTarget,
    reason: String,
}

impl FrameworkBuildMode {
    fn is_static(&self) -> bool {
        self.target == FrameworkTarget::Static
    }

    fn static_mode(reason: impl Into<String>) -> Self {
        Self {
            target: FrameworkTarget::Static,
            reason: reason.into(),
        }
    }

    fn server_mode(reason: impl Into<String>) -> Self {
        Self {
            target: FrameworkTarget::Server,
            reason: reason.into(),
        }
    }
}

fn config_ssr_false(ctx: &RepoContext, root: &str, names: &[&str]) -> bool {
    framework_config_text(ctx, root, names)
        .is_some_and(|text| config_value_is(&text, "ssr", "false"))
}

fn remix_ssr_false(ctx: &RepoContext, root: &str) -> bool {
    config_ssr_false(ctx, root, REMIX_CONFIG_FILES)
        || config_ssr_false(ctx, root, VITE_CONFIG_FILES)
}

fn vite_ssr_dependency(package: &Value) -> Option<&'static str> {
    const SSR_DEPS: &[(&str, &str)] = &[
        ("vike", "Vike"),
        ("vite-plugin-ssr", "vite-plugin-ssr"),
        ("vite-ssr", "vite-ssr"),
        ("vite-ssr-vue", "vite-ssr-vue"),
        ("@tanstack/react-start", "TanStack Start"),
        ("@tanstack/solid-start", "TanStack Start"),
        ("@tanstack/start", "TanStack Start"),
        ("@fastify/vite", "Fastify Vite"),
        ("@analogjs/platform", "Analog"),
    ];
    let deps = pkg_dependencies(package);
    SSR_DEPS
        .iter()
        .find_map(|(dependency, name)| deps.contains(*dependency).then_some(*name))
}

fn vite_server_entry(ctx: &RepoContext, root: &str, package: &Value) -> Option<String> {
    if let Some(entry) = source_entry(ctx, root, package) {
        if looks_like_server(ctx, root, Some(&entry)) {
            return Some(entry);
        }
    }
    for candidate in [
        "server.ts",
        "server.js",
        "server.mjs",
        "server.cjs",
        "src/server.ts",
        "src/server.js",
        "src/server.mjs",
        "src/server.cjs",
        "src/entry-server.ts",
        "src/entry-server.tsx",
        "src/entry-server.js",
        "src/entry-server.jsx",
        "src/entry-server.mts",
        "src/entry-server.mjs",
        "server/index.ts",
        "server/index.js",
        "src/server/index.ts",
        "src/server/index.js",
    ] {
        if !ctx.has(root, candidate) {
            continue;
        }
        let dedicated_ssr = candidate.contains("entry-server");
        if dedicated_ssr || looks_like_server(ctx, root, Some(candidate)) {
            return Some(candidate.to_string());
        }
    }
    None
}

fn vite_build_mode(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    scripts: &BTreeMap<String, String>,
) -> FrameworkBuildMode {
    if let Some(start) = scripts.get("start") {
        if !script_is_static_preview(start) {
            return FrameworkBuildMode::server_mode(format!("start script: {start}"));
        }
    }
    if let Some(entry) = vite_server_entry(ctx, root, package) {
        return FrameworkBuildMode::server_mode(format!("server entry: {entry}"));
    }
    if let Some(dependency) = vite_ssr_dependency(package) {
        return FrameworkBuildMode::server_mode(format!("SSR dependency: {dependency}"));
    }
    if let Some(config) = framework_config_text(ctx, root, VITE_CONFIG_FILES) {
        if config_value_is(&config, "ssr", "true") {
            return FrameworkBuildMode::server_mode("vite config ssr: true");
        }
    }
    FrameworkBuildMode::static_mode("Vite static build (default)")
}

/// Angular 17+ application-builder projects may declare a dedicated `server`
/// target whose `options.outputPath` and `main` name the SSR bundle. Prefer
/// that over the build target's conventional `{outputPath}/server/server.mjs`
/// layout.
fn angular_server_target_entry(ctx: &RepoContext, root: &str) -> Option<String> {
    let text = ctx.read_at(root, "angular.json")?;
    let value: Value = serde_json::from_str(&strip_jsonc(&text)).ok()?;
    let target = json_object_property_value(&value, "server")?;
    let options = target.get("options")?;
    let output_path = options
        .get("outputPath")
        .and_then(Value::as_str)
        .and_then(clean_relative_path)?;
    let main = options
        .get("main")
        .and_then(Value::as_str)
        .unwrap_or("server.ts");
    let stem = main
        .rsplit('/')
        .next()
        .unwrap_or(main)
        .trim_end_matches(".mts")
        .trim_end_matches(".ts")
        .trim_end_matches(".mjs")
        .trim_end_matches(".js");
    Some(format!("{output_path}/{stem}.mjs"))
}

fn angular_ssr_entry(ctx: &RepoContext, root: &str) -> String {
    if let Some(entry) = angular_server_target_entry(ctx, root) {
        return entry;
    }
    let (base, server_dir) = angular_output_details(ctx, root);
    format!("{base}/{server_dir}/server.mjs")
}

/// Extract an explicit `node <entry>` server path from a package script.
fn script_node_entry(script: &str) -> Option<String> {
    let tokens = script_tokens(script);
    for (index, token) in tokens.iter().enumerate() {
        if *token == "node" || token.ends_with("/node") {
            for candidate in tokens.iter().skip(index + 1) {
                if candidate.starts_with('-') {
                    continue;
                }
                if [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"]
                    .iter()
                    .any(|extension| candidate.ends_with(extension))
                {
                    return clean_relative_path(candidate);
                }
            }
        }
    }
    None
}

/// True when a package script only executes the application source entry with
/// a runtime that consumes TypeScript directly (Node >= 22.18 type stripping,
/// tsx, ts-node, Bun). Such a build emits no output directory, so caching an
/// empty result is the correct warm-build behaviour instead of declaring
/// speculative `dist/`/`build/` outputs that do not exist.
fn script_runs_source_entry(script: &str, entry: &str) -> bool {
    let entry = entry.trim_start_matches("./");
    let tokens = script_tokens(script);
    if !tokens
        .iter()
        .any(|token| token.trim_start_matches("./") == entry)
    {
        return false;
    }
    tokens.iter().any(|token| {
        let token = token.trim_start_matches("./");
        matches!(token, "node" | "tsx" | "ts-node" | "bun")
            || token.ends_with("/node")
            || token.ends_with("/tsx")
            || token.ends_with("/ts-node")
            || token.ends_with("/bun")
    })
}

fn vite_server_command(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    scripts: &BTreeMap<String, String>,
    pm: &str,
    entry: Option<&str>,
) -> Vec<String> {
    if let Some(start) = scripts.get("start") {
        if !script_is_static_preview(start) {
            return pm_run_runtime_argv(pm, "start");
        }
    }
    if let Some(server_entry) = vite_server_entry(ctx, root, package) {
        return vec!["node".into(), server_entry];
    }
    if let Some(entry) = entry {
        if looks_like_server(ctx, root, Some(entry)) {
            return vec!["node".into(), entry.to_string()];
        }
    }
    pm_run_runtime_argv(pm, "start")
}

fn qwik_server_command(
    ctx: &RepoContext,
    root: &str,
    scripts: &BTreeMap<String, String>,
    pm: &str,
) -> Vec<String> {
    for name in ["serve", "start", "preview"] {
        if let Some(script) = scripts.get(name) {
            if script_runs_node_server(script) || script_node_entry(script).is_some() {
                return pm_run_runtime_argv(pm, name);
            }
        }
    }
    vec!["node".into(), qwik_server_entry(ctx, root, scripts)]
}

fn qwik_server_entry(ctx: &RepoContext, root: &str, scripts: &BTreeMap<String, String>) -> String {
    let out_dir = qwik_output_dir(ctx, root, scripts);
    let adapter = scripts.values().find_map(|script| {
        ["express", "node", "azure-swa", "cloudrun"]
            .iter()
            .find(|adapter| script.contains(&format!("adapters/{adapter}")))
            .copied()
    });
    let entry = if adapter == Some("express") {
        format!("{out_dir}/server/entry.express.mjs")
    } else {
        format!("{out_dir}/server/entry.mjs")
    };
    entry
}

fn angular_server_command(
    ctx: &RepoContext,
    root: &str,
    scripts: &BTreeMap<String, String>,
    pm: &str,
) -> Vec<String> {
    if let Some(name) = scripts.keys().find(|name| name.starts_with("serve:ssr")) {
        return pm_run_runtime_argv(pm, name.as_str());
    }
    if let Some(start) = scripts.get("start") {
        if !start.trim_start().starts_with("ng serve") {
            return pm_run_runtime_argv(pm, "start");
        }
    }
    if let Some(name) = ["serve", "preview"].iter().find(|name| {
        scripts
            .get(**name)
            .is_some_and(|script| script_node_entry(script).is_some())
    }) {
        return pm_run_runtime_argv(pm, name);
    }
    vec!["node".into(), angular_ssr_entry(ctx, root)]
}

fn angular_build_mode(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    scripts: &BTreeMap<String, String>,
) -> FrameworkBuildMode {
    let angular_json = ctx
        .read_at(root, "angular.json")
        .map(|text| strip_jsonc(&text));
    let config_ssr = angular_json.as_deref().is_some_and(|json| {
        config_value_is(json, "outputMode", "server")
            || config_value_is(json, "ssr", "true")
            || config_key_is_object(json, "ssr")
    });
    let config_static = angular_json.as_deref().is_some_and(|json| {
        config_value_is(json, "ssr", "false") || config_value_is(json, "outputMode", "static")
    });
    let ssr_script = scripts.keys().any(|name| name.starts_with("serve:ssr"));
    let ssr_dependency = pkg_has_dep(
        package,
        &[
            "@angular/ssr",
            "@nguniversal/express-engine",
            "@analogjs/platform",
        ],
    ) && (ctx.has(root, "server.ts")
        || ctx.has(root, "src/server.ts")
        || angular_server_target_entry(ctx, root).is_some());
    if !config_static && (config_ssr || ssr_script || ssr_dependency) {
        FrameworkBuildMode::server_mode("Angular SSR configuration")
    } else {
        FrameworkBuildMode::static_mode("Angular static build (default)")
    }
}

fn qwik_build_mode(
    ctx: &RepoContext,
    root: &str,
    scripts: &BTreeMap<String, String>,
) -> FrameworkBuildMode {
    let node_adapter = ctx.has(root, "src/entry.node-server.tsx")
        || ctx.has(root, "src/entry.node-server.ts")
        || scripts.values().any(|script| {
            [
                "adapters/node",
                "adapters/express",
                "adapters/azure-swa",
                "adapters/cloudrun",
            ]
            .iter()
            .any(|adapter| script.contains(adapter))
        });
    let node_script = scripts.iter().any(|(name, script)| {
        matches!(name.as_str(), "start" | "serve")
            && (script_runs_node_server(script) || script_node_entry(script).is_some())
    });
    if node_adapter || node_script {
        FrameworkBuildMode::server_mode("Qwik City Node server adapter")
    } else {
        FrameworkBuildMode::static_mode("Qwik static build (default)")
    }
}

fn framework_build_mode(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    framework: &str,
    scripts: &BTreeMap<String, String>,
) -> FrameworkBuildMode {
    match framework {
        "Next.js" => {
            if next_exports_static(ctx, root, scripts) {
                FrameworkBuildMode::static_mode("next.config output: export or next export script")
            } else {
                FrameworkBuildMode::server_mode("Next.js server runtime (default)")
            }
        }
        "Nuxt" => {
            let config = framework_config_text(ctx, root, NUXT_CONFIG_FILES);
            let ssr_false = config
                .as_deref()
                .is_some_and(|text| config_value_is(text, "ssr", "false"));
            let static_preset = config
                .as_deref()
                .is_some_and(|text| config_value_is(text, "preset", "static"));
            let legacy_static_target = nuxt_is_legacy(package)
                && config
                    .as_deref()
                    .is_some_and(|text| config_value_is(text, "target", "static"));
            let build_generates = scripts.get("build").is_some_and(|script| {
                script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate")
            });
            if ssr_false {
                FrameworkBuildMode::static_mode("nuxt.config ssr: false")
            } else if static_preset {
                FrameworkBuildMode::static_mode("Nuxt nitro preset: static")
            } else if legacy_static_target {
                FrameworkBuildMode::static_mode("Nuxt 2 target: static")
            } else if build_generates {
                FrameworkBuildMode::static_mode("build script runs nuxt generate")
            } else {
                FrameworkBuildMode::server_mode("Nuxt node-server runtime (default)")
            }
        }
        "SvelteKit" => {
            if sveltekit_adapter(ctx, root, package) == "static" {
                FrameworkBuildMode::static_mode("SvelteKit adapter-static")
            } else {
                FrameworkBuildMode::server_mode("SvelteKit server adapter (default node)")
            }
        }
        "Astro" => {
            let config = framework_config_text(ctx, root, ASTRO_CONFIG_FILES);
            let server_output = config.as_deref().is_some_and(|text| {
                config_value_is(text, "output", "server")
                    || config_value_is(text, "output", "hybrid")
            });
            if server_output {
                FrameworkBuildMode::server_mode("astro.config output: server/hybrid")
            } else {
                FrameworkBuildMode::static_mode("Astro static output (default)")
            }
        }
        "Remix" => {
            if remix_ssr_false(ctx, root) {
                FrameworkBuildMode::static_mode("Remix SPA mode (ssr: false)")
            } else {
                FrameworkBuildMode::server_mode("Remix Node server (default)")
            }
        }
        "React Router" => {
            if config_ssr_false(ctx, root, REACT_ROUTER_CONFIG_FILES) {
                FrameworkBuildMode::static_mode("react-router.config ssr: false (SPA mode)")
            } else {
                FrameworkBuildMode::server_mode("React Router Node server (default)")
            }
        }
        "SolidStart" => {
            let config = framework_config_text(ctx, root, SOLIDSTART_CONFIG_FILES);
            let ssr_false = config
                .as_deref()
                .is_some_and(|text| config_value_is(text, "ssr", "false"));
            let static_preset = config
                .as_deref()
                .is_some_and(|text| config_value_is(text, "preset", "static"));
            if ssr_false {
                FrameworkBuildMode::static_mode("SolidStart SPA mode (ssr: false)")
            } else if static_preset {
                FrameworkBuildMode::static_mode("SolidStart server preset: static")
            } else {
                FrameworkBuildMode::server_mode("SolidStart server runtime (default)")
            }
        }
        "Vite" | "Vue" | "Svelte" => vite_build_mode(ctx, root, package, scripts),
        "Angular" => angular_build_mode(ctx, root, package, scripts),
        "Qwik" => qwik_build_mode(ctx, root, scripts),
        _ => FrameworkBuildMode::static_mode("static site framework"),
    }
}

fn node_install_argv(
    pm: &str,
    ctx: &RepoContext,
    root: &str,
    provision: Option<&NodePmProvision>,
) -> Vec<String> {
    let args: Vec<String> = match pm {
        "pnpm" => {
            if ctx.has(root, "pnpm-lock.yaml") {
                vec!["install".into(), "--frozen-lockfile".into()]
            } else {
                vec!["install".into()]
            }
        }
        "yarn" => {
            if ctx.has(root, ".yarnrc.yml") {
                vec!["install".into(), "--immutable".into()]
            } else if ctx.has(root, "yarn.lock") {
                vec!["install".into(), "--frozen-lockfile".into()]
            } else {
                vec!["install".into()]
            }
        }
        _ => {
            if ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json") {
                vec!["ci".into(), "--no-audit".into(), "--no-fund".into()]
            } else {
                vec!["install".into(), "--no-audit".into(), "--no-fund".into()]
            }
        }
    };
    if matches!(pm, "pnpm" | "yarn") {
        let subcommand = args.first().cloned().unwrap_or_else(|| "install".into());
        let rest: Vec<String> = args.iter().skip(1).cloned().collect();
        if let Some(provision) = provision {
            provision.stage_command(&subcommand, &rest)
        } else {
            let mut argv = node_pm_command(pm, &subcommand);
            argv.extend(rest);
            argv
        }
    } else {
        let mut argv = vec!["npm".into()];
        argv.extend(args);
        argv
    }
}

/// Build-time package-manager run command. pnpm/yarn use the manager JS entry
/// provisioned inside the workspace; npm uses the image/host npm.
fn pm_run_argv(pm: &str, provision: Option<&NodePmProvision>, script: &str) -> Vec<String> {
    if let Some(provision) = provision {
        return provision.stage_command("run", &[script.to_string()]);
    }
    node_pm_command(pm, "run")
        .into_iter()
        .chain(std::iter::once(script.to_string()))
        .collect()
}
fn pm_exec_argv(
    pm: &str,
    provision: Option<&NodePmProvision>,
    tool: &str,
    args: &[&str],
) -> Vec<String> {
    let mut extra = vec![tool.to_string()];
    extra.extend(args.iter().map(|s| s.to_string()));
    if let Some(provision) = provision {
        return provision.stage_command("exec", &extra);
    }
    node_pm_command(pm, "exec")
        .into_iter()
        .chain(extra)
        .collect()
}

/// Runtime commands run in the exported workspace/image where the generated
/// image exposes the provisioned manager on PATH (and host/native installs use
/// their standard PATH). They never invoke Corepack.
fn pm_run_runtime_argv(pm: &str, script: &str) -> Vec<String> {
    node_pm_command(pm, "run")
        .into_iter()
        .chain(std::iter::once(script.to_string()))
        .collect()
}
fn pm_exec_runtime_argv(pm: &str, tool: &str, args: &[&str]) -> Vec<String> {
    node_pm_command(pm, "exec")
        .into_iter()
        .chain(std::iter::once(tool.to_string()))
        .chain(args.iter().map(|s| s.to_string()))
        .collect()
}

/// True when the package at `root` declares a Node workspace (npm/yarn
/// `workspaces` or a pnpm workspace file). Only workspace plans need member
/// package paths; single-package plans keep their existing cache surface.
fn node_workspace_wide(ctx: &RepoContext, root: &str, package: &Value) -> bool {
    package.get("workspaces").is_some_and(|workspaces| {
        workspaces.as_array().is_some_and(|items| !items.is_empty())
            || workspaces
                .as_object()
                .is_some_and(|object| !object.is_empty())
    }) || ctx.has(root, "pnpm-workspace.yaml")
}

fn node_glob_segment_matches(pattern: &str, value: &str) -> bool {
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
    let value: Vec<char> = value.chars().collect();
    rec(&pattern, &value)
}

/// Match a workspace package directory against a pnpm/npm workspace glob.
/// `*`/`?` stay within one path segment and `**` matches any number of
/// segments (including none).
fn node_workspace_glob_matches(pattern: &str, directory: &str) -> bool {
    fn rec(pattern: &[&str], directory: &[&str]) -> bool {
        match (pattern.first(), directory.first()) {
            (None, None) => true,
            (Some(&"**"), _) => {
                rec(&pattern[1..], directory)
                    || (!directory.is_empty() && rec(pattern, &directory[1..]))
            }
            (Some(segment), Some(value)) => {
                node_glob_segment_matches(segment, value) && rec(&pattern[1..], &directory[1..])
            }
            _ => false,
        }
    }
    let pattern = pattern.trim().trim_start_matches("./").trim_matches('/');
    let directory = directory.trim().trim_start_matches("./").trim_matches('/');
    let pattern: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let directory: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    rec(&pattern, &directory)
}

fn node_workspace_yaml_scalar(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").trim().to_string();
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        return rest.split('\'').next().unwrap_or("").trim().to_string();
    }
    raw.split(" #").next().unwrap_or(raw).trim().to_string()
}

/// Parse the `packages:` list from a pnpm-workspace.yaml document without
/// pulling in a YAML dependency. Supports block lists, inline arrays, and
/// quoted entries; unrelated top-level keys (catalogs, overrides) are ignored.
fn pnpm_workspace_patterns(text: &str) -> Vec<String> {
    let mut patterns = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_packages = false;
            let Some((key, rest)) = trimmed.split_once(':') else {
                continue;
            };
            if key.trim() != "packages" {
                continue;
            }
            let rest = rest.trim();
            if rest.starts_with('[') && rest.ends_with(']') {
                for entry in rest[1..rest.len() - 1].split(',') {
                    let value = node_workspace_yaml_scalar(entry);
                    if !value.is_empty() {
                        patterns.push(value);
                    }
                }
            } else if rest.is_empty() || rest.starts_with('#') {
                in_packages = true;
            }
            continue;
        }
        if !in_packages {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('-') {
            let value = node_workspace_yaml_scalar(rest);
            if !value.is_empty() {
                patterns.push(value);
            }
        } else if trimmed.contains(':') {
            in_packages = false;
        }
    }
    patterns
}

fn node_workspace_patterns(ctx: &RepoContext, root: &str, package: &Value) -> Vec<String> {
    let mut patterns = Vec::new();
    if let Some(text) = ctx.read_at(root, "pnpm-workspace.yaml") {
        patterns.extend(pnpm_workspace_patterns(&text));
    }
    if let Some(workspaces) = package.get("workspaces") {
        let entries = workspaces
            .as_array()
            .or_else(|| workspaces.get("packages").and_then(Value::as_array));
        if let Some(entries) = entries {
            for entry in entries {
                if let Some(value) = entry.as_str() {
                    let value = value.trim();
                    if !value.is_empty() {
                        patterns.push(value.to_string());
                    }
                }
            }
        }
    }
    patterns
}

/// Package directories that belong to the workspace at `root`. Returns an
/// empty list for single-package projects so their install/build cache paths
/// remain unchanged. Workspace members come from package.json manifests and
/// match the pnpm-workspace.yaml / package.json workspaces globs; when those
/// patterns cannot be parsed (or are absent) all package.json directories are
/// used as a conservative fallback.
fn node_workspace_member_dirs(ctx: &RepoContext, root: &str, package: &Value) -> Vec<String> {
    if !node_workspace_wide(ctx, root, package) {
        return Vec::new();
    }
    let patterns = node_workspace_patterns(ctx, root, package);
    let positive: Vec<&str> = patterns
        .iter()
        .filter(|pattern| !pattern.trim_start().starts_with('!'))
        .map(String::as_str)
        .collect();
    let negative: Vec<&str> = patterns
        .iter()
        .filter_map(|pattern| pattern.trim_start().strip_prefix('!'))
        .collect();
    let mut manifests: Vec<String> = Vec::new();
    for file in ctx.rel_files(root) {
        let Some(directory) = file.strip_suffix("/package.json") else {
            continue;
        };
        if directory.is_empty()
            || directory
                .split('/')
                .any(|part| part == "node_modules" || part.starts_with('.'))
            || manifests.iter().any(|existing| existing == directory)
        {
            continue;
        }
        manifests.push(directory.to_string());
    }
    manifests.sort();
    let mut members: Vec<String> = Vec::new();
    let mut any_positive_match = false;
    for directory in &manifests {
        if !positive.is_empty() {
            let matched = positive
                .iter()
                .any(|pattern| node_workspace_glob_matches(pattern, directory));
            if !matched {
                continue;
            }
            any_positive_match = true;
        }
        if negative
            .iter()
            .any(|pattern| node_workspace_glob_matches(pattern, directory))
        {
            continue;
        }
        members.push(directory.clone());
    }
    if !positive.is_empty() && !any_positive_match {
        // Unsupported glob syntax or an out-of-snapshot member manifest: fall
        // back to every package directory so cache coverage stays complete.
        members = manifests
            .into_iter()
            .filter(|directory| {
                !negative
                    .iter()
                    .any(|pattern| node_workspace_glob_matches(pattern, directory))
            })
            .collect();
    }
    members.sort();
    members.dedup();
    members
}

pub struct NodeProvider;

impl Provider for NodeProvider {
    fn id(&self) -> &'static str {
        "node"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["JavaScript", "TypeScript", "Node.js"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let Some(package) = ctx.package_json(root) else {
            return Vec::new();
        };
        if !package.is_object() {
            return Vec::new();
        }
        if ctx.has(root, "bun.lock") || ctx.has(root, "bun.lockb") || ctx.has(root, "bunfig.toml") {
            return Vec::new();
        }
        if ctx.has(root, "deno.json") || ctx.has(root, "deno.jsonc") || ctx.has(root, "deno.lock") {
            return Vec::new();
        }
        if package
            .get("packageManager")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("bun@") || s.starts_with("deno@"))
        {
            return Vec::new();
        }
        let resolved_pm = resolve_package_manager(ctx, root, &package);
        let (pm, pm_evidence) = match &resolved_pm {
            Ok(resolved) => (
                resolved.name,
                format!(
                    "{}: {}@{} {}",
                    resolved.source,
                    resolved.name,
                    resolved.version,
                    if resolved.fallback {
                        "(deterministic fallback)"
                    } else {
                        ""
                    }
                ),
            ),
            Err(error) => (
                infer_package_manager_name(ctx, root, &package),
                format!("unresolved: {error}"),
            ),
        };
        let ts_files = ctx.files_with_extensions(root, &["ts", "tsx", "mts", "cts"]);
        let ts_signal = ctx.has(root, "tsconfig.json")
            || !ts_files.is_empty()
            || pkg_has_dep(&package, &["typescript"]);
        let language = if ts_signal {
            "TypeScript"
        } else {
            "JavaScript"
        };
        let framework = detect_framework(ctx, root, &package);
        let scripts = pkg_scripts(&package);
        let entry = source_entry(ctx, root, &package);
        let framework_mode =
            framework.map(|(name, _, _)| framework_build_mode(ctx, root, &package, name, &scripts));
        let (kind, framework_name) = match framework {
            Some((name, _, _)) => {
                let static_framework = framework_mode.as_ref().is_some_and(|mode| mode.is_static());
                (
                    if static_framework {
                        RuntimeKind::StaticSite
                    } else {
                        RuntimeKind::Server
                    },
                    Some(name),
                )
            }
            None if scripts.contains_key("start")
                || looks_like_server(ctx, root, entry.as_deref()) =>
            {
                (RuntimeKind::Server, None)
            }
            None if entry.is_none() && ctx.has(root, "index.html") => {
                (RuntimeKind::StaticSite, None)
            }
            None if entry.is_none() && !scripts.contains_key("build") => {
                (RuntimeKind::Library, None)
            }
            None => (RuntimeKind::Cli, None),
        };
        let mut detection = new_detection(
            "node",
            language,
            "javascript",
            root,
            if framework.is_some() { 0.98 } else { 0.94 },
            &["package.json"],
        );
        detection
            .evidence
            .push(format!("package manager: {pm} ({pm_evidence})"));
        match &resolved_pm {
            Ok(resolved) => {
                detection
                    .metadata
                    .insert("package_manager_version".into(), resolved.version.clone());
                detection
                    .metadata
                    .insert("package_manager_source".into(), resolved.source.clone());
                detection.metadata.insert(
                    "package_manager_fallback".into(),
                    resolved.fallback.to_string(),
                );
                if resolved.name == "yarn" {
                    detection
                        .metadata
                        .insert("yarn_berry".into(), resolved.yarn_berry.to_string());
                }
            }
            Err(error) => {
                detection
                    .metadata
                    .insert("package_manager_conflict".into(), error.clone());
            }
        }
        if let Some(frame) = framework_name {
            detection.evidence.push(format!("framework: {frame}"));
            detection.framework = Some(frame.to_string());
        }
        if let Some(mode) = &framework_mode {
            detection.evidence.push(format!(
                "framework build mode: {} ({})",
                if mode.is_static() { "static" } else { "server" },
                mode.reason
            ));
        }
        if framework_name.is_none() {
            if let Some(server) = server_framework_dependency(&package) {
                detection.evidence.push(format!(
                    "server framework dependency: {server} (build script or TypeScript fallback, not Vite)"
                ));
            }
        }
        if ts_signal {
            detection.evidence.push(
                "TypeScript signal: tsconfig.json, .ts sources, or typescript dependency".into(),
            );
        }
        if scripts.contains_key("build") {
            detection.evidence.push("build script: build".into());
        }
        if scripts.contains_key("start") {
            detection.evidence.push("start script: start".into());
        }
        if let Some(entry) = &entry {
            detection.evidence.push(format!("entry candidate: {entry}"));
            detection.metadata.insert("entry".into(), entry.clone());
        }
        detection.kind = kind;
        detection.package_manager = Some(pm.into());
        detection.toolchains = vec!["node".into()];
        let workspace_wide = node_workspace_wide(ctx, root, &package);
        if workspace_wide {
            detection
                .metadata
                .insert("workspace_wide".into(), "true".into());
            detection
                .evidence
                .push("workspace definition detected (monorepo build at root)".into());
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let package = ctx.package_json(root).unwrap_or(Value::Null);
        if let Some(conflict) = detection.metadata.get("package_manager_conflict") {
            return Err(LingoPackError::InvalidInput(format!(
                "Node package manager conflict: {conflict}"
            )));
        }
        let resolved_pm = resolve_package_manager(ctx, root, &package).map_err(|error| {
            LingoPackError::InvalidInput(format!("Node package manager resolution failed: {error}"))
        })?;
        let pm = resolved_pm.name;
        let pnpm_major = if pm == "pnpm" {
            resolved_pm
                .version
                .split('.')
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
        } else {
            0
        };
        // The pnpm 11 approval workaround below writes its approval state to
        // `pnpm-workspace.yaml` when the project does not already have one. That
        // file is provider-generated metadata, not project source: a warm
        // install-cache hit restores only the declared cache paths and would
        // otherwise omit it from the artifact while a cold build included it.
        let generated_pnpm_workspace = pnpm_major >= 11 && !ctx.has(root, "pnpm-workspace.yaml");
        let yarn_pnp = yarn_berry_uses_pnp(ctx, root, &resolved_pm);
        let pm_provision = if matches!(pm, "pnpm" | "yarn") {
            Some(NodePmProvision {
                pm,
                version: resolved_pm.version.clone(),
                yarn_berry: resolved_pm.yarn_berry,
                root: root.to_string(),
            })
        } else {
            None
        };
        let framework = detection.framework.as_deref();
        let language = detection.language.as_str();
        let scripts = pkg_scripts(&package);
        let framework_mode =
            framework.map(|name| framework_build_mode(ctx, root, &package, name, &scripts));
        let framework_is_static = framework_mode.as_ref().is_some_and(|mode| mode.is_static());
        let workspace_wide = node_workspace_wide(ctx, root, &package);
        let workspace_members = node_workspace_member_dirs(ctx, root, &package);
        let next_static = framework == Some("Next.js") && framework_is_static;
        let mut plan = base_plan(detection);
        plan.runtime_kind = detection.kind;
        // pnpm/yarn are provisioned inside the build workspace from npm, so
        // the host/container only needs Node and its bundled npm. Corepack is
        // not a toolchain requirement.
        let required_tools: Vec<&str> = if matches!(pm, "pnpm" | "yarn") {
            vec!["node", "npm"]
        } else {
            vec!["node", pm]
        };
        plan.toolchains = vec![toolchain("node", &required_tools, None)];
        plan.package_manager = Some(pm.into());
        plan.build_system = Some(framework.unwrap_or("node").into());

        // Host node_modules is excluded from the isolated source snapshot, so
        // declared dependencies always come from a fresh, policy-controlled
        // install stage instead of trusting a pre-existing host tree.
        let install_needed = pkg_has_any_deps(&package);
        let mut build_deps: Vec<String> = Vec::new();
        let mut provision_stage_id: Option<String> = None;
        if let Some(provision) = &pm_provision {
            let prefix = workspace_relative_to_root(root, NODE_PM_HOME);
            let spec = provision.npm_spec();
            let argv: Vec<String> = vec![
                "npm".into(),
                "install".into(),
                "--global".into(),
                "--prefix".into(),
                prefix,
                "--ignore-scripts".into(),
                "--no-audit".into(),
                "--no-fund".into(),
                spec,
            ];
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let id = "provision-package-manager";
            let mut stage = install_stage(
                id,
                &format!(
                    "Provision {}@{} without Corepack",
                    provision.pm, provision.version
                ),
                &argv_refs,
                root,
            );
            // The only inputs are the exact manager spec and installer
            // (encoded in argv/toolchain); application source, lockfile and
            // dependency changes must not invalidate this stage.
            stage.inputs.clear();
            stage.outputs = vec![NODE_PM_HOME.into()];
            stage.cache.paths = vec![NODE_PM_HOME.into()];
            stage.environment.insert(
                "npm_config_cache".into(),
                "${WORKSPACE}/.lingopack/home/.npm".into(),
            );
            stage = stage.package_store_paths("node", &[".lingopack/home/.npm"]);
            plan.stages.push(stage);
            plan.cache_paths.push(NODE_PM_HOME.into());
            provision_stage_id = Some(id.into());
            build_deps.push(id.into());
        }
        if install_needed {
            let argv = node_install_argv(pm, ctx, root, pm_provision.as_ref());
            let install_argv = argv.clone();
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let node_modules = ctx.global(root, "node_modules");
            let mut install_outputs = if yarn_pnp {
                Vec::new()
            } else {
                vec![node_modules.clone()]
            };
            // pnpm/yarn workspaces create a `node_modules` tree (and its
            // `.bin` shims) inside every workspace package, not only at the
            // repository root. Without these paths a warm install-cache hit
            // would restore the root tree alone and leave workspace package
            // shims/dependencies missing for the build stage.
            if !yarn_pnp {
                for member in &workspace_members {
                    let path = ctx.global(root, &format!("{member}/node_modules"));
                    if !install_outputs.contains(&path) {
                        install_outputs.push(path);
                    }
                }
            }
            let mut install_cache_paths = install_outputs.clone();
            if pm == "yarn" && resolved_pm.yarn_berry {
                for global in [
                    ctx.global(root, ".pnp.cjs"),
                    ctx.global(root, ".pnp.loader.mjs"),
                    ctx.global(root, ".yarn"),
                ] {
                    install_outputs.push(global.clone());
                    install_cache_paths.push(global.clone());
                }
            }
            let output_refs: Vec<&str> = install_outputs.iter().map(String::as_str).collect();
            let cache_refs: Vec<&str> = install_cache_paths.iter().map(String::as_str).collect();
            let mut stage = install_stage(
                "install",
                &format!("Install dependencies with {pm}"),
                &argv_refs,
                root,
            )
            .outputs(&output_refs)
            .cache_paths(&cache_refs);
            // husky's prepare script requires a git checkout; builds run from
            // a source snapshot, so disable husky rather than failing install.
            stage.environment.insert("HUSKY".into(), "0".into());
            if let Some(dep) = &provision_stage_id {
                stage.depends_on.push(dep.clone());
            }
            // Dependency installation only depends on manifests/lockfiles and
            // local package-manager config, not on application source files.
            // Give the executor an explicit input set so editing src/ does not
            // invalidate the dependency stage cache.
            let mut install_inputs = vec![ctx.global(root, "package.json")];
            for manifest in [
                "pnpm-lock.yaml",
                "pnpm-workspace.yaml",
                "package-lock.json",
                "npm-shrinkwrap.json",
                "yarn.lock",
                ".npmrc",
                ".yarnrc.yml",
            ] {
                if ctx.has(root, manifest) {
                    install_inputs.push(ctx.global(root, manifest));
                }
            }
            let root_prefix = if root == "." {
                String::new()
            } else {
                format!("{root}/")
            };
            for file in ctx.files.iter() {
                if file.starts_with(&root_prefix)
                    && (file.ends_with("/package.json") || file == "package.json")
                {
                    install_inputs.push(file.clone());
                }
            }
            if ctx
                .files
                .iter()
                .any(|file| file.starts_with(&format!("{root_prefix}patches/")))
            {
                install_inputs.push(ctx.global(root, "patches"));
            }
            install_inputs.sort();
            install_inputs.dedup();
            stage.inputs = install_inputs;
            // Shared package-manager download caches. Only declare them when
            // the corresponding lockfile pins the dependency graph so a cache
            // from an unrelated resolution cannot be seeded into this build.
            let npm_lockfile =
                ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json");
            let pnpm_lockfile = ctx.has(root, "pnpm-lock.yaml");
            let yarn_lockfile = ctx.has(root, "yarn.lock");
            let mut package_store_paths: Vec<String> = Vec::new();
            if npm_lockfile {
                stage.environment.insert(
                    "npm_config_cache".into(),
                    "${WORKSPACE}/.lingopack/home/.npm".into(),
                );
                package_store_paths.push(".lingopack/home/.npm".into());
            }
            if pnpm_lockfile {
                let pnpm_store = "${WORKSPACE}/.lingopack/home/.cache/pnpm/store";
                stage
                    .environment
                    .insert("npm_config_store_dir".into(), pnpm_store.into());
                stage
                    .environment
                    .insert("pnpm_config_store_dir".into(), pnpm_store.into());
                package_store_paths.push(".lingopack/home/.cache/pnpm/store".into());
            }
            if yarn_lockfile {
                // Yarn Plug'n'Play stores package zip paths in .pnp.cjs and
                // needs the cache at runtime. Keep that cache inside the
                // artifact root for PnP; node-modules Berry/Classic can keep
                // the download cache under .lingopack (not exported).
                let yarn_cache = if yarn_pnp {
                    ctx.global(root, ".yarn/cache")
                } else {
                    ".lingopack/home/.cache/yarn".into()
                };
                stage.environment.insert(
                    "YARN_CACHE_FOLDER".into(),
                    format!("${{WORKSPACE}}/{yarn_cache}"),
                );
                package_store_paths.push(yarn_cache);
            }
            if !package_store_paths.is_empty() {
                let refs: Vec<&str> = package_store_paths.iter().map(String::as_str).collect();
                stage = stage.package_store_paths("node", &refs);
            }
            // pnpm 11 refuses to run unapproved dependency build scripts and
            // exits non-zero (ERR_PNPM_IGNORED_BUILDS). Run install once to
            // populate the pending-approvals list, approve all pending builds
            // non-interactively, then run install again so postinstall
            // binaries (esbuild, biome, sqlite bindings, etc.) are built.
            if pm == "pnpm" && pnpm_major >= 11 {
                let install_cmd = install_argv
                    .iter()
                    .map(|arg| shell_single_quote(arg))
                    .collect::<Vec<_>>()
                    .join(" ");
                let approve_argv = match pm_provision.as_ref() {
                    Some(provision) => {
                        provision.stage_command("approve-builds", &["--all".to_string()])
                    }
                    None => {
                        let mut command = node_pm_command("pnpm", "approve-builds");
                        command.push("--all".into());
                        command
                    }
                };
                let approve_cmd = approve_argv
                    .iter()
                    .map(|arg| shell_single_quote(arg))
                    .collect::<Vec<_>>()
                    .join(" ");
                let script = format!("{install_cmd} || true; {approve_cmd}; {install_cmd}");
                stage.commands.clear();
                stage.commands.push(CommandDraft::shell(script));
            }
            if let Some(provision) = pm_provision.as_ref() {
                stage.commands = stage
                    .commands
                    .drain(..)
                    .map(|command| with_provisioned_pm_path(command, provision))
                    .collect();
            }
            apply_node_network_defaults(&mut stage, pm);
            plan.stages.push(stage);
            plan.cache_paths.extend(install_outputs);
            build_deps.push("install".into());
        }

        let global_root = ctx.global(root, ".");
        let ts_compile_output = tsconfig_out_dir(ctx, root);
        let entry = detection
            .metadata
            .get("entry")
            .cloned()
            .or_else(|| source_entry(ctx, root, &package));
        let mut runtime_workdir = global_root.clone();
        let mut build_commands: Vec<CommandDraft> = Vec::new();
        let mut build_outputs: Vec<String> = Vec::new();
        let cache_build: bool;
        let mut static_root: Option<String> = None;
        let mut server_command: Vec<String> = Vec::new();
        let mut runtime_kind = detection.kind;
        let mut artifact = ArtifactDraft::default();
        // Workspace members accumulate build-tool state under their own
        // directories (notably turborepo `.turbo` logs and Next's
        // `.next/cache`). Those trees are stage cache/output paths so a warm
        // cache hit restores the same workspace, but they are not runtime
        // inputs and must stay out of the exported artifact so cold and warm
        // artifacts agree.
        let mut workspace_artifact_excludes: Vec<String> = Vec::new();
        for member in &workspace_members {
            for candidate in [
                ".turbo",
                ".parcel-cache",
                ".astro",
                ".svelte-kit",
                ".nuxt",
                ".angular",
                ".nx",
                ".next/cache",
                "node_modules/.cache",
                "node_modules/.vite",
                "node_modules/.modules.yaml",
                "node_modules/.pnpm-workspace-state-v1.json",
            ] {
                workspace_artifact_excludes
                    .push(ctx.global(root, &format!("{member}/{candidate}")));
            }
        }
        let mut exclude_generic = vec![
            ctx.global(root, ".lingopack"),
            ctx.global(root, "lingopack-output"),
            ctx.global(root, "node_modules/.cache"),
            ctx.global(root, "node_modules/.vite"),
            // pnpm rewrites these install-state files with timestamps and
            // absolute paths on every install. They are not needed to run the
            // application (the runtime disables pnpm's dependency check), and
            // keeping them makes identical builds differ.
            ctx.global(root, "node_modules/.modules.yaml"),
            ctx.global(root, "node_modules/.pnpm-workspace-state-v1.json"),
            ctx.global(root, ".turbo"),
            ctx.global(root, ".parcel-cache"),
            ctx.global(root, ".astro"),
            ctx.global(root, ".svelte-kit"),
            ctx.global(root, ".nuxt"),
            ctx.global(root, ".angular"),
            ctx.global(root, ".nx"),
        ];
        exclude_generic.extend(workspace_artifact_excludes.iter().cloned());

        let has_install_output = install_needed || ctx.exists_on_disk(root, "node_modules");
        let mut framework_includes: Vec<String> = Vec::new();
        match framework {
            Some("Next.js") => {
                let dist_dir = next_dist_dir(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "next", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if next_static {
                    let build_handles_export = scripts.get("build").is_some_and(|script| {
                        script_invokes_subcommand(script, &["next"], "export")
                    });
                    let export_script = scripts
                        .get("export")
                        .filter(|script| script_invokes_subcommand(script, &["next"], "export"));
                    if !next_config_exports_static(ctx, root)
                        && !build_handles_export
                        && export_script.is_some()
                    {
                        let export_argv = pm_run_argv(pm, pm_provision.as_ref(), "export");
                        let export_refs: Vec<&str> =
                            export_argv.iter().map(String::as_str).collect();
                        build_commands.push(CommandDraft::argv(export_refs));
                    }
                    runtime_kind = RuntimeKind::StaticSite;
                    static_root = Some(ctx.global(root, "out"));
                    framework_includes.push(ctx.global(root, "out"));
                    build_outputs.push(ctx.global(root, "out"));
                } else {
                    framework_includes.push(ctx.global(root, &dist_dir));
                    build_outputs.push(ctx.global(root, &dist_dir));
                    let start_argv = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else {
                        pm_exec_runtime_argv(pm, "next", &["start"])
                    };
                    server_command = start_argv;
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("Nuxt") => {
                if framework_is_static {
                    let builds_generate = scripts.get("build").is_some_and(|script| {
                        script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate")
                    });
                    let has_generate_script = scripts.get("generate").is_some_and(|script| {
                        script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate")
                    });
                    let build_argv = if builds_generate {
                        pm_run_argv(pm, pm_provision.as_ref(), "build")
                    } else if has_generate_script {
                        pm_run_argv(pm, pm_provision.as_ref(), "generate")
                    } else {
                        pm_exec_argv(pm, pm_provision.as_ref(), "nuxt", &["generate"])
                    };
                    let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                    build_commands.push(CommandDraft::argv(refs));
                    let public_dir = ctx.global(root, &nuxt_static_output_dir(ctx, root, &package));
                    framework_includes.push(public_dir.clone());
                    build_outputs.push(public_dir.clone());
                    static_root = Some(public_dir);
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    let build_argv = if scripts.contains_key("build") {
                        pm_run_argv(pm, pm_provision.as_ref(), "build")
                    } else {
                        pm_exec_argv(pm, pm_provision.as_ref(), "nuxt", &["build"])
                    };
                    let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                    build_commands.push(CommandDraft::argv(refs));
                    let output_dir = nuxt_server_output_dir(ctx, root, &package);
                    framework_includes.push(ctx.global(root, &output_dir));
                    build_outputs.push(ctx.global(root, &output_dir));
                    server_command = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else if nuxt_is_legacy(&package) {
                        pm_exec_runtime_argv(pm, "nuxt", &["start"])
                    } else {
                        vec!["node".into(), format!("{output_dir}/server/index.mjs")]
                    };
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("Astro") => {
                let out_dir = astro_out_dir(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "astro", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if framework_is_static {
                    static_root = Some(ctx.global(root, &out_dir));
                    build_outputs.push(ctx.global(root, &out_dir));
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, &out_dir));
                    build_outputs.push(ctx.global(root, &out_dir));
                    server_command = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else {
                        vec!["node".into(), format!("{out_dir}/server/entry.mjs")]
                    };
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("SvelteKit") => {
                let out_dir = sveltekit_out_dir(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "vite", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if framework_is_static {
                    static_root = Some(ctx.global(root, &out_dir));
                    build_outputs.push(ctx.global(root, &out_dir));
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, &out_dir));
                    build_outputs.push(ctx.global(root, &out_dir));
                    server_command = vec!["node".into(), out_dir];
                    runtime_kind = RuntimeKind::Server;
                }
                // SvelteKit always writes the `.svelte-kit` workspace (server
                // and client bundles under `.svelte-kit/output`, generated
                // config). Adapters that do not emit the `build/` directory
                // (for example adapter-vercel writes `.vercel/output` and the
                // upstream `vite preview` serves `.svelte-kit/output`) still
                // need their generated trees cached as build outputs; missing
                // candidates are ignored by the stage cache.
                for candidate in [".svelte-kit", ".vercel", ".output"] {
                    let path = ctx.global(root, candidate);
                    if !build_outputs.contains(&path) {
                        build_outputs.push(path);
                    }
                }
                cache_build = true;
            }
            Some("Remix") => {
                let build_dir = remix_build_directory(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "remix", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                let vite_based = ctx.first_existing(root, VITE_CONFIG_FILES).is_some();
                if framework_is_static {
                    // Remix SPA mode (ssr: false) emits only the client build;
                    // there is no server bundle to start or include.
                    let static_dir = if vite_based {
                        format!("{build_dir}/client")
                    } else {
                        build_dir.clone()
                    };
                    let path = ctx.global(root, &static_dir);
                    framework_includes.push(path.clone());
                    build_outputs.push(path.clone());
                    static_root = Some(path);
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, &build_dir));
                    // Remix v1 writes the server build to `build/` and browser
                    // assets to `public/build` (configurable through
                    // `assetsBuildDirectory`). Vite-based Remix v2 writes
                    // `build/client` and `build/server`. Declare the actual output
                    // roots without nesting one cache path inside another, which
                    // would make the cache archive contain duplicate entries.
                    if vite_based {
                        for output in [format!("{build_dir}/client"), format!("{build_dir}/server")]
                        {
                            let path = ctx.global(root, &output);
                            if !build_outputs.contains(&path) {
                                build_outputs.push(path);
                            }
                        }
                    } else {
                        build_outputs.push(ctx.global(root, &build_dir));
                        let assets_dir = remix_assets_build_directory(ctx, root);
                        let assets_path = ctx.global(root, &assets_dir);
                        let assets_dir = assets_dir.trim_start_matches("./");
                        if assets_dir != build_dir
                            && !assets_dir.starts_with(&format!("{build_dir}/"))
                            && !build_outputs.contains(&assets_path)
                        {
                            build_outputs.push(assets_path.clone());
                            if !framework_includes.contains(&assets_path) {
                                framework_includes.push(assets_path);
                            }
                        }
                    }
                    server_command = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else {
                        vec![
                            "npx".into(),
                            "remix-serve".into(),
                            format!("./{build_dir}/server/index.js"),
                        ]
                    };
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("React Router") => {
                let build_dir = react_router_build_directory(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "react-router", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if framework_is_static {
                    // React Router SPA mode (ssr: false) writes only build/client.
                    let path = ctx.global(root, &format!("{build_dir}/client"));
                    framework_includes.push(path.clone());
                    build_outputs.push(path.clone());
                    static_root = Some(path);
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, &build_dir));
                    // React Router framework mode emits the client bundle and the
                    // server bundle under `build/` (build/client, build/server).
                    for output in [format!("{build_dir}/client"), format!("{build_dir}/server")] {
                        let path = ctx.global(root, &output);
                        if !build_outputs.contains(&path) {
                            build_outputs.push(path);
                        }
                    }
                    server_command = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else {
                        vec![
                            "npx".into(),
                            "react-router-serve".into(),
                            format!("./{build_dir}/server/index.js"),
                        ]
                    };
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("SolidStart") => {
                let out_root = solidstart_output_dir(ctx, root);
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), "vinxi", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if framework_is_static {
                    let path = ctx.global(root, &format!("{out_root}/public"));
                    framework_includes.push(path.clone());
                    build_outputs.push(path.clone());
                    static_root = Some(path);
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, &out_root));
                    build_outputs.push(ctx.global(root, &out_root));
                    server_command = if scripts.contains_key("start") {
                        pm_run_runtime_argv(pm, "start")
                    } else if let Some(name) = ["serve", "preview"].iter().find(|name| {
                        scripts
                            .get(**name)
                            .is_some_and(|script| script_node_entry(script).is_some())
                    }) {
                        pm_run_runtime_argv(pm, name)
                    } else {
                        vec!["node".into(), format!("{out_root}/server/index.mjs")]
                    };
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some(
                name @ ("Vite" | "Qwik" | "Gatsby" | "Ember" | "Eleventy" | "Angular" | "Vue"
                | "Svelte"),
            ) => {
                let default_tool = match name {
                    "Vite" => "vite",
                    "Gatsby" => "gatsby",
                    "Ember" => "ember",
                    "Eleventy" => "eleventy",
                    "Angular" => "ng",
                    "Vue" | "Svelte" => "vite",
                    _ => "qwik",
                };
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, pm_provision.as_ref(), "build")
                } else if name == "Angular" {
                    vec!["npx".into(), "ng".into(), "build".into()]
                } else {
                    pm_exec_argv(pm, pm_provision.as_ref(), default_tool, &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                let supports_server_mode =
                    matches!(name, "Vite" | "Vue" | "Svelte" | "Qwik" | "Angular");
                if supports_server_mode && !framework_is_static {
                    let out_dirs =
                        framework_server_output_dirs(ctx, root, &package, name, &scripts);
                    for out in &out_dirs {
                        let path = ctx.global(root, out);
                        if !build_outputs.contains(&path) {
                            build_outputs.push(path);
                        }
                    }
                    runtime_kind = RuntimeKind::Server;
                    server_command = match name {
                        "Vite" | "Vue" | "Svelte" => {
                            vite_server_command(ctx, root, &package, &scripts, pm, entry.as_deref())
                        }
                        "Qwik" => qwik_server_command(ctx, root, &scripts, pm),
                        "Angular" => angular_server_command(ctx, root, &scripts, pm),
                        _ => Vec::new(),
                    };
                    if matches!(name, "Vite" | "Vue" | "Svelte") {
                        // Custom SSR server entry points and project files must
                        // travel with the runtime; include the workspace root
                        // (with caches excluded) like a generic Node server.
                        framework_includes.push(global_root.clone());
                    } else if name == "Angular" {
                        framework_includes.push(ctx.global(root, &angular_include_dir(ctx, root)));
                    } else {
                        for out in &out_dirs {
                            let path = ctx.global(root, out);
                            if !framework_includes.contains(&path) {
                                framework_includes.push(path);
                            }
                        }
                    }
                } else {
                    let out = framework_static_output_dir(ctx, root, &package, name, &scripts);
                    let path = ctx.global(root, &out);
                    static_root = Some(path.clone());
                    build_outputs.push(path);
                    runtime_kind = RuntimeKind::StaticSite;
                }
                cache_build = true;
            }
            _ => {
                if let Some(script) = scripts.get("build") {
                    let build_argv = pm_run_argv(pm, pm_provision.as_ref(), "build");
                    let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                    build_commands.push(CommandDraft::argv(refs));
                    let runs_source_entry = !workspace_wide
                        && entry
                            .as_deref()
                            .is_some_and(|entry| script_runs_source_entry(script, entry));
                    if !runs_source_entry {
                        for candidate in ["dist", "build", "out", "public"] {
                            let path = ctx.global(root, candidate);
                            build_outputs.push(path.clone());
                        }
                    }
                    if workspace_wide {
                        // A workspace root build (for example `turbo run
                        // build`) writes into each member instead of the
                        // root dist/. Declare those generated trees as build
                        // outputs so warm cache hits restore them and the
                        // runtime artifact stays complete.
                        for member in &workspace_members {
                            for candidate in [
                                ".next",
                                ".output",
                                ".nitro",
                                ".tanstack",
                                ".turbo",
                                "node_modules/.nitro",
                                "dist",
                                "build",
                                "out",
                                ".cache",
                            ] {
                                let path = ctx.global(root, &format!("{member}/{candidate}"));
                                if !build_outputs.contains(&path) {
                                    build_outputs.push(path);
                                }
                            }
                            for generated in ["next-env.d.ts", "expo-env.d.ts"] {
                                let path = ctx.global(root, &format!("{member}/{generated}"));
                                if !build_outputs.contains(&path) {
                                    build_outputs.push(path);
                                }
                            }
                        }
                        for candidate in [
                            ".next",
                            ".output",
                            ".nitro",
                            ".tanstack",
                            ".turbo",
                            "node_modules/.nitro",
                            ".cache",
                        ] {
                            let path = ctx.global(root, candidate);
                            if !build_outputs.contains(&path) {
                                build_outputs.push(path);
                            }
                        }
                    }
                    cache_build = true;
                } else if language == "TypeScript"
                    && (pkg_has_dep(&package, &["typescript"])
                        || ctx.exists_on_disk(root, "node_modules/typescript"))
                {
                    let argv = if ctx.has(root, "tsconfig.json") {
                        pm_exec_argv(pm, pm_provision.as_ref(), "tsc", &["-p", "tsconfig.json"])
                    } else {
                        let ts_sources = ctx
                            .files_with_extensions(root, &["ts", "tsx", "mts", "cts"])
                            .into_iter()
                            .filter(|f| !f.ends_with(".d.ts"))
                            .collect::<Vec<_>>();
                        let mut args: Vec<String> = ts_sources;
                        args.extend(
                            [
                                "--outDir",
                                "dist",
                                "--module",
                                "commonjs",
                                "--target",
                                "es2022",
                                "--esModuleInterop",
                            ]
                            .iter()
                            .map(|s| s.to_string()),
                        );
                        let mut argv = pm_exec_argv(pm, pm_provision.as_ref(), "tsc", &[]);
                        argv.extend(args);
                        argv
                    };
                    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                    build_commands.push(CommandDraft::argv(refs));
                    let out_dir = ts_compile_output.0.clone();
                    if out_dir != "." {
                        build_outputs.push(ctx.global(root, &out_dir));
                        cache_build = true;
                    } else {
                        cache_build = false;
                    }
                } else {
                    // Plain JavaScript needs no compilation; still emit an explicit, auditable stage.
                    build_commands.push(CommandDraft::argv(["true"]));
                    cache_build = false;
                }
            }
        }

        // Runtime command and artifact layout.
        if runtime_kind == RuntimeKind::StaticSite {
            let static_dir = static_root.clone().unwrap_or_else(|| global_root.clone());
            runtime_workdir = static_dir.clone();
            if framework.is_none() {
                artifact.include = vec![global_root.clone()];
                artifact.exclude = exclude_generic.clone();
            } else {
                artifact.include = vec![static_dir.clone()];
                if framework == Some("SvelteKit") {
                    exclude_generic.clear();
                }
                artifact.exclude = Vec::new();
            }
            artifact.auto_discover = false;
            plan.runtime = runtime_draft(RuntimeKind::StaticSite, &[], &runtime_workdir);
        } else {
            let (command, final_kind) = if !server_command.is_empty() {
                (server_command, RuntimeKind::Server)
            } else if scripts.contains_key("start") {
                (pm_run_runtime_argv(pm, "start"), RuntimeKind::Server)
            } else if let Some(entry) =
                built_package_entry(ctx, root, &package, &scripts, &build_outputs)
            {
                (vec!["node".into(), entry], runtime_kind)
            } else if runtime_kind == RuntimeKind::Library && entry.is_none() {
                (Vec::new(), RuntimeKind::Library)
            } else if let Some(entry) = &entry {
                let entry = entry.clone();
                if language == "TypeScript"
                    && build_commands
                        .iter()
                        .any(|c| c.argv.iter().any(|a| a == "tsc"))
                {
                    let (out_dir, root_dir) = ts_compile_output;
                    let rel_ts = root_dir
                        .as_deref()
                        .and_then(|rd| entry.strip_prefix(&format!("{rd}/")))
                        .unwrap_or(&entry);
                    let js_rel = rel_ts
                        .trim_end_matches(".tsx")
                        .trim_end_matches(".ts")
                        .trim_end_matches(".mts")
                        .trim_end_matches(".cts")
                        .to_string()
                        + ".js";
                    let out_path = if out_dir == "." {
                        js_rel
                    } else {
                        format!("{out_dir}/{js_rel}")
                    };
                    (vec!["node".into(), out_path], runtime_kind)
                } else if language == "TypeScript" {
                    // Node >=22.18 strips types natively; no compiler dependency needed for simple TS.
                    (vec!["node".into(), entry], runtime_kind)
                } else {
                    (vec!["node".into(), entry], runtime_kind)
                }
            } else {
                (pm_run_runtime_argv(pm, "start"), RuntimeKind::Server)
            };
            let final_kind = if matches!(final_kind, RuntimeKind::Unknown) {
                RuntimeKind::Server
            } else {
                final_kind
            };
            runtime_kind = final_kind;
            let cmd_refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(final_kind, &cmd_refs, &runtime_workdir);
            if matches!(
                final_kind,
                RuntimeKind::Server | RuntimeKind::Api | RuntimeKind::WebSocket
            ) {
                // Advertise the default TCP port in the runtime contract and
                // Dockerfile EXPOSE; a lingopack.toml [start] port overrides it.
                plan.runtime.port = Some(3000);
                plan.runtime.required_env.push(env_optional(
                    "PORT",
                    Some("3000"),
                    "TCP port the application should listen on",
                ));
            }
            if pm == "pnpm" {
                // The runtime image/workspace already contains installed
                // dependencies; pnpm 11 otherwise runs an install-status
                // check that rewrites the virtual store or aborts when the
                // artifact path differs from the build workspace.
                plan.runtime.required_env.push(env_optional(
                    "pnpm_config_verify_deps_before_run",
                    Some("false"),
                    "Skip pnpm's runtime dependency-status check; dependencies are already installed",
                ));
            }
            if framework.is_some() {
                // Framework builds emit only their runtime files plus package metadata/dependencies.
                artifact.include = framework_includes.clone();
                artifact.include.push(ctx.global(root, "package.json"));
                if !next_static {
                    artifact.include.push(ctx.global(root, "public"));
                }
                for cfg in [
                    "next.config.js",
                    "next.config.mjs",
                    "next.config.ts",
                    "next.config.cjs",
                    "nuxt.config.ts",
                    "nuxt.config.js",
                    "svelte.config.js",
                    "package-lock.json",
                    "pnpm-lock.yaml",
                    "yarn.lock",
                    ".yarnrc.yml",
                    ".pnp.cjs",
                    ".pnp.loader.mjs",
                ] {
                    if ctx.has(root, cfg) {
                        artifact.include.push(ctx.global(root, cfg));
                    }
                }
                if resolved_pm.name == "yarn" && resolved_pm.yarn_berry {
                    artifact.include.push(ctx.global(root, ".pnp.cjs"));
                    artifact.include.push(ctx.global(root, ".pnp.loader.mjs"));
                    artifact.include.push(ctx.global(root, ".yarnrc.yml"));
                    artifact.include.push(ctx.global(root, ".yarn"));
                }
                if has_install_output && !yarn_pnp {
                    artifact.include.push(ctx.global(root, "node_modules"));
                }
                artifact.include.retain(|p| {
                    ctx.exists_on_disk(root, p.strip_prefix(&format!("{root}/")).unwrap_or(p))
                        || p == &ctx.global(root, "package.json")
                        || p.ends_with("/node_modules")
                        || p == "node_modules"
                        || build_outputs.contains(p)
                        || framework_includes.contains(p)
                        || (resolved_pm.name == "yarn"
                            && resolved_pm.yarn_berry
                            && (p.ends_with("/.pnp.cjs")
                                || p.ends_with("/.pnp.loader.mjs")
                                || p.ends_with("/.yarnrc.yml")
                                || p.ends_with("/.yarn")))
                });
                artifact.exclude = vec![
                    ctx.global(root, ".lingopack"),
                    ctx.global(root, "lingopack-output"),
                    ctx.global(root, ".next/cache"),
                    ctx.global(root, "node_modules/.cache"),
                    ctx.global(root, "node_modules/.vite"),
                    ctx.global(root, "node_modules/.modules.yaml"),
                    ctx.global(root, "node_modules/.pnpm-workspace-state-v1.json"),
                    ctx.global(root, ".turbo"),
                    ctx.global(root, ".parcel-cache"),
                    ctx.global(root, ".astro"),
                    ctx.global(root, ".svelte-kit"),
                    ctx.global(root, ".nuxt"),
                    ctx.global(root, ".angular"),
                    ctx.global(root, ".nx"),
                ];
                artifact
                    .exclude
                    .extend(workspace_artifact_excludes.iter().cloned());
            } else {
                artifact.include = vec![global_root.clone()];
                // Dependency directories are pruned from generic payloads as
                // "heavy", so explicitly include node_modules for runnable
                // Node apps; otherwise the artifact cannot require() packages.
                if !yarn_pnp
                    && (install_needed
                        || detection
                            .metadata
                            .get("has_install_output")
                            .map(String::as_str)
                            == Some("true")
                        || ctx.exists_on_disk(root, "node_modules"))
                {
                    artifact.include.push(ctx.global(root, "node_modules"));
                }
                artifact.exclude = std::mem::take(&mut exclude_generic);
            }
        }
        if generated_pnpm_workspace {
            let workspace_file = ctx.global(root, "pnpm-workspace.yaml");
            if !artifact.exclude.contains(&workspace_file) {
                artifact.exclude.push(workspace_file);
            }
        }
        plan.runtime_kind = runtime_kind;
        let first_artifact_include = artifact.include.first().cloned();
        plan.artifact = artifact;
        plan.artifact.exclude.retain(|p| !p.is_empty());

        // Finalize stage: prune development dependencies for npm when
        // production dependencies exist and application code does not import a
        // devDependency at runtime (for example a seed that boots with the
        // server). Pruning such a module would break the runtime artifact.
        let mut has_finalize = false;
        if install_needed
            && pm == "npm"
            && pkg_has_runtime_deps(&package)
            && !dev_dependencies_imported_by_application(ctx, root, &package)
        {
            let node_modules = ctx.global(root, "node_modules");
            let stage = build_stage(
                "finalize",
                "Prune development dependencies from the runtime artifact",
                &["npm", "prune", "--omit=dev", "--no-audit", "--no-fund"],
                root,
            )
            .after("build")
            .outputs(&[node_modules.as_str()])
            .cache_paths(&[node_modules.as_str()]);
            plan.stages.push(stage);
            plan.cache_paths.push(node_modules);
            has_finalize = true;
        }

        let input = ctx.global(root, ".");
        let no_op_build = !build_commands.is_empty()
            && build_commands
                .iter()
                .all(|c| c.argv.len() == 1 && c.argv[0] == "true");
        if let Some(provision) = pm_provision.as_ref() {
            build_commands = build_commands
                .drain(..)
                .map(|command| with_provisioned_pm_path(command, provision))
                .collect();
        }
        let mut build_stage_draft = StageDraft::new("build", StageKind::Build, build_commands)
            .with_desc("Build the Node.js application");
        build_stage_draft.working_directory = root.into();
        build_stage_draft.inputs = vec![input];
        build_stage_draft
            .environment
            .insert("CI".into(), "true".into());
        if ctx.has(root, "nx.json") {
            // Nx's daemon keeps a background process and socket alive; each
            // build stage runs one command to completion in a sandbox.
            build_stage_draft
                .environment
                .insert("NX_DAEMON".into(), "false".into());
        }
        apply_node_network_defaults(&mut build_stage_draft, pm);
        if framework == Some("Nuxt") {
            build_stage_draft
                .environment
                .insert("NUXT_TELEMETRY_DISABLED".into(), "1".into());
        }
        for dep in &build_deps {
            build_stage_draft = build_stage_draft.after(dep);
        }
        if cache_build {
            build_stage_draft.outputs = build_outputs.clone();
            build_stage_draft.cache.paths = build_outputs.clone();
            build_stage_draft.cache.enabled = true;
            // Framework/build-tool caches that survive source edits. Next's
            // filesystem build cache lives in `.next/cache`; the other
            // conventional JS tool cache directories are declared for every
            // framework build (missing paths are simply skipped).
            let mut incremental = vec![
                ctx.global(root, "node_modules/.cache"),
                ctx.global(root, "node_modules/.vite"),
                ctx.global(root, ".turbo"),
                ctx.global(root, ".parcel-cache"),
                ctx.global(root, ".astro"),
                ctx.global(root, ".svelte-kit"),
                ctx.global(root, ".nuxt"),
                ctx.global(root, ".angular/cache"),
                ctx.global(root, ".nx/cache"),
                ctx.global(root, "tsconfig.tsbuildinfo"),
            ];
            if framework == Some("Next.js") {
                // The compiled `.next` output itself remains owned by the
                // full stage cache; only the filesystem build cache is
                // preserved across source edits.
                incremental.push(ctx.global(root, ".next/cache"));
            }
            // Workspace member build-tool caches survive source edits just
            // like their root counterparts; Next apps nested in a workspace
            // also keep their `.next/cache` across source-only edits.
            for member in &workspace_members {
                for candidate in [
                    ".turbo",
                    ".next/cache",
                    "node_modules/.cache",
                    "node_modules/.vite",
                ] {
                    incremental.push(ctx.global(root, &format!("{member}/{candidate}")));
                }
            }
            incremental.sort();
            incremental.dedup();
            build_stage_draft.cache.incremental_paths = incremental;
            plan.cache_paths.extend(build_outputs.clone());
        } else if no_op_build {
            // Plain JS/TS needs no compilation; cache the successful no-op
            // validation result so warm builds can skip the stage entirely.
            build_stage_draft.cache.enabled = true;
        } else {
            build_stage_draft.cache.enabled = false;
        }
        // Insert build before the finalize stage (finalize was pushed early).
        if has_finalize {
            let finalize = plan.stages.pop().expect("finalize exists");
            plan.stages.push(build_stage_draft);
            plan.stages.push(finalize);
        } else {
            plan.stages.push(build_stage_draft);
        }
        plan.output_directory = first_artifact_include;
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

fn bun_install_argv(ctx: &RepoContext, root: &str) -> Vec<String> {
    if ctx.has(root, "bun.lock") || ctx.has(root, "bun.lockb") {
        vec!["bun".into(), "install".into(), "--frozen-lockfile".into()]
    } else {
        vec!["bun".into(), "install".into()]
    }
}

fn bun_framework_build_commands(
    ctx: &RepoContext,
    root: &str,
    scripts: &BTreeMap<String, String>,
    framework: &str,
    framework_is_static: bool,
) -> Vec<Vec<String>> {
    if framework == "Nuxt" && framework_is_static {
        let builds_generate = scripts
            .get("build")
            .is_some_and(|script| script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate"));
        let has_generate = scripts
            .get("generate")
            .is_some_and(|script| script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate"));
        if builds_generate {
            return vec![pm_run_argv("bun", None, "build")];
        }
        if has_generate {
            return vec![pm_run_argv("bun", None, "generate")];
        }
        return vec![vec!["bunx".into(), "nuxt".into(), "generate".into()]];
    }
    if scripts.contains_key("build") {
        let mut commands = vec![pm_run_argv("bun", None, "build")];
        if framework == "Next.js" && framework_is_static {
            let build_exports = scripts
                .get("build")
                .is_some_and(|script| script_invokes_subcommand(script, &["next"], "export"));
            let export_script = scripts
                .get("export")
                .filter(|script| script_invokes_subcommand(script, &["next"], "export"));
            if !next_config_exports_static(ctx, root) && !build_exports && export_script.is_some() {
                commands.push(pm_run_argv("bun", None, "export"));
            }
        }
        return commands;
    }
    let tool = framework_tool_name(framework);
    let subcommand = if framework == "Nuxt" && framework_is_static {
        "generate"
    } else {
        "build"
    };
    vec![vec!["bunx".into(), tool.into(), subcommand.into()]]
}

fn bun_framework_server_command(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    framework: &str,
    scripts: &BTreeMap<String, String>,
    pm: &str,
    entry: Option<&str>,
) -> Vec<String> {
    fn with_bun(mut argv: Vec<String>) -> Vec<String> {
        if argv.first().is_some_and(|argument| argument == "node") {
            argv[0] = "bun".into();
        }
        argv
    }
    match framework {
        "Next.js" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else {
                vec!["bunx".into(), "next".into(), "start".into()]
            }
        }
        "Nuxt" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else if nuxt_is_legacy(package) {
                vec!["bunx".into(), "nuxt".into(), "start".into()]
            } else {
                vec![
                    "bun".into(),
                    format!(
                        "{}/server/index.mjs",
                        nuxt_server_output_dir(ctx, root, package)
                    ),
                ]
            }
        }
        "Astro" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else {
                vec![
                    "bun".into(),
                    format!("{}/server/entry.mjs", astro_out_dir(ctx, root)),
                ]
            }
        }
        "SvelteKit" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else {
                vec!["bun".into(), sveltekit_out_dir(ctx, root)]
            }
        }
        "Remix" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else {
                vec![
                    "bunx".into(),
                    "remix-serve".into(),
                    format!("./{}/server/index.js", remix_build_directory(ctx, root)),
                ]
            }
        }
        "React Router" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else {
                vec![
                    "bunx".into(),
                    "react-router-serve".into(),
                    format!(
                        "./{}/server/index.js",
                        react_router_build_directory(ctx, root)
                    ),
                ]
            }
        }
        "SolidStart" => {
            if scripts.contains_key("start") {
                pm_run_runtime_argv(pm, "start")
            } else if let Some(name) = ["serve", "preview"].iter().find(|name| {
                scripts
                    .get(**name)
                    .is_some_and(|script| script_node_entry(script).is_some())
            }) {
                pm_run_runtime_argv(pm, name)
            } else {
                vec![
                    "bun".into(),
                    format!("{}/server/index.mjs", solidstart_output_dir(ctx, root)),
                ]
            }
        }
        "Vite" | "Vue" | "Svelte" => {
            with_bun(vite_server_command(ctx, root, package, scripts, pm, entry))
        }
        "Qwik" => with_bun(qwik_server_command(ctx, root, scripts, pm)),
        "Angular" => with_bun(angular_server_command(ctx, root, scripts, pm)),
        _ => Vec::new(),
    }
}

pub struct BunProvider;

impl Provider for BunProvider {
    fn id(&self) -> &'static str {
        "bun"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["JavaScript", "TypeScript", "Bun"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let package = ctx.package_json(root);
        let pm_declares_bun = package
            .as_ref()
            .and_then(|p| p.get("packageManager"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("bun@"));
        if !(ctx.has(root, "bun.lock")
            || ctx.has(root, "bun.lockb")
            || ctx.has(root, "bunfig.toml")
            || pm_declares_bun)
        {
            return Vec::new();
        }
        let package = package.unwrap_or(Value::Null);
        let ts_files = ctx.files_with_extensions(root, &["ts", "tsx", "mts", "cts"]);
        let ts_signal = ctx.has(root, "tsconfig.json") || !ts_files.is_empty();
        let language = if ts_signal {
            "TypeScript"
        } else {
            "JavaScript"
        };
        let framework = detect_framework(ctx, root, &package);
        let entry = source_entry(ctx, root, &package);
        let scripts = pkg_scripts(&package);
        let framework_mode =
            framework.map(|(name, _, _)| framework_build_mode(ctx, root, &package, name, &scripts));
        let (kind, framework_name) = match framework {
            Some((name, _, _)) => (
                if framework_mode.as_ref().is_some_and(|mode| mode.is_static()) {
                    RuntimeKind::StaticSite
                } else {
                    RuntimeKind::Server
                },
                Some(name),
            ),
            None if scripts.contains_key("start")
                || looks_like_server(ctx, root, entry.as_deref()) =>
            {
                (RuntimeKind::Server, None)
            }
            None if entry.is_none() => (RuntimeKind::Library, None),
            None => (RuntimeKind::Cli, None),
        };
        let mut detection = new_detection(
            "bun",
            language,
            "javascript",
            root,
            0.97,
            &["Bun lockfile/config"],
        );
        detection.evidence.push("package manager: bun".into());
        if let Some(frame) = framework_name {
            detection.framework = Some(frame.into());
            detection.evidence.push(format!("framework: {frame}"));
        }
        if let Some(mode) = &framework_mode {
            detection.evidence.push(format!(
                "framework build mode: {} ({})",
                if mode.is_static() { "static" } else { "server" },
                mode.reason
            ));
        }
        if let Some(entry) = &entry {
            detection.metadata.insert("entry".into(), entry.clone());
            detection.evidence.push(format!("entry candidate: {entry}"));
        }
        detection.kind = kind;
        detection.package_manager = Some("bun".into());
        detection.toolchains = vec!["bun".into()];
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let package = ctx.package_json(root).unwrap_or(Value::Null);
        let framework = detection.framework.as_deref();
        let scripts = pkg_scripts(&package);
        let entry = detection
            .metadata
            .get("entry")
            .cloned()
            .or_else(|| source_entry(ctx, root, &package));
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("bun", &["bun"], None)];
        plan.package_manager = Some("bun".into());
        plan.build_system = Some(framework.unwrap_or("bun").into());
        let global_root = ctx.global(root, ".");
        let mut deps: Vec<String> = Vec::new();
        let install_needed = pkg_has_any_deps(&package);
        if install_needed {
            let argv = bun_install_argv(ctx, root);
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let node_modules = ctx.global(root, "node_modules");
            let mut stage = install_stage("install", "Install dependencies with Bun", &refs, root)
                .outputs(&[node_modules.as_str()])
                .cache_paths(&[node_modules.as_str()]);
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "package.json",
                    "bun.lock",
                    "bun.lockb",
                    "bunfig.toml",
                    "package-lock.json",
                    "**/package.json",
                ],
            );
            if ctx.has(root, "bun.lock") || ctx.has(root, "bun.lockb") {
                stage.environment.insert(
                    "BUN_INSTALL_CACHE_DIR".into(),
                    "${WORKSPACE}/.lingopack/home/.bun/install/cache".into(),
                );
                stage = stage.package_store_paths("bun", &[".lingopack/home/.bun/install/cache"]);
            }
            plan.stages.push(stage);
            deps.push("install".into());
            plan.cache_paths.push(node_modules);
        }
        let mut kind = detection.kind;
        let mut runtime_workdir = global_root.clone();
        let mut artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: vec![
                ctx.global(root, ".lingopack"),
                ctx.global(root, "lingopack-output"),
                ctx.global(root, "node_modules/.cache"),
                ctx.global(root, "node_modules/.vite"),
                ctx.global(root, "node_modules/.modules.yaml"),
                ctx.global(root, "node_modules/.pnpm-workspace-state-v1.json"),
                ctx.global(root, ".turbo"),
                ctx.global(root, ".parcel-cache"),
                ctx.global(root, ".astro"),
                ctx.global(root, ".svelte-kit"),
                ctx.global(root, ".nuxt"),
                ctx.global(root, ".nx"),
            ],
            auto_discover: false,
        };
        if install_needed {
            // Generic artifact collection prunes heavy node_modules by
            // default; Bun runtime dependencies are required to run the
            // installed entrypoint, so opt them back in explicitly (matching
            // the Node and Deno providers).
            let node_modules = ctx.global(root, "node_modules");
            if !artifact.include.contains(&node_modules) {
                artifact.include.push(node_modules);
            }
        }
        let framework_mode =
            framework.map(|name| framework_build_mode(ctx, root, &package, name, &scripts));
        let framework_is_static = framework_mode.as_ref().is_some_and(|mode| mode.is_static());
        let mut build_outputs: Vec<String> = Vec::new();
        let mut build_commands: Vec<CommandDraft> = Vec::new();
        let mut noop_build = false;
        if let Some(name) = framework {
            for argv in bun_framework_build_commands(ctx, root, &scripts, name, framework_is_static)
            {
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
            }
            if framework_is_static {
                kind = RuntimeKind::StaticSite;
                let out = framework_static_output_dir(ctx, root, &package, name, &scripts);
                let path = ctx.global(root, &out);
                build_outputs.push(path.clone());
                runtime_workdir = path.clone();
                artifact.include = vec![path];
                artifact.exclude.clear();
            } else {
                kind = RuntimeKind::Server;
                for out in framework_server_output_dirs(ctx, root, &package, name, &scripts) {
                    let path = ctx.global(root, &out);
                    if !build_outputs.contains(&path) {
                        build_outputs.push(path);
                    }
                }
            }
        } else if scripts.contains_key("build") {
            for candidate in ["dist", "build", "out", "public", ".output", ".next"] {
                build_outputs.push(ctx.global(root, candidate));
            }
            let argv = pm_run_argv("bun", None, "build");
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            build_commands.push(CommandDraft::argv(refs));
        } else {
            build_commands.push(CommandDraft::argv(["true"]));
            noop_build = true;
        }
        let mut build_stage = StageDraft::new("build", StageKind::Build, build_commands)
            .with_desc("Build the Bun application")
            .in_dir(root)
            .env("CI", "true");
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        if !build_outputs.is_empty() {
            build_stage.outputs = build_outputs.clone();
            build_stage.cache.paths = build_outputs.clone();
            build_stage.cache.enabled = true;
            build_stage.cache.incremental_paths = vec![
                ctx.global(root, "node_modules/.cache"),
                ctx.global(root, "node_modules/.vite"),
                ctx.global(root, ".turbo"),
                ctx.global(root, ".parcel-cache"),
                ctx.global(root, ".astro"),
                ctx.global(root, ".svelte-kit"),
                ctx.global(root, ".nuxt"),
                ctx.global(root, ".angular/cache"),
                ctx.global(root, "tsconfig.tsbuildinfo"),
            ];
            plan.cache_paths.extend(build_outputs);
        } else if noop_build {
            // Plain Bun CLI without a build script: cache the successful
            // no-op validation result so warm builds skip the stage.
            build_stage.cache.enabled = true;
        } else {
            build_stage.cache.enabled = false;
        }
        plan.stages.push(build_stage);
        let runtime_command: Vec<String> = if kind == RuntimeKind::StaticSite {
            Vec::new()
        } else if let Some(name) = framework {
            let command = bun_framework_server_command(
                ctx,
                root,
                &package,
                name,
                &scripts,
                "bun",
                entry.as_deref(),
            );
            if command.is_empty() {
                if let Some(entry) = &entry {
                    kind = RuntimeKind::Server;
                    vec!["bun".into(), entry.clone()]
                } else {
                    Vec::new()
                }
            } else {
                kind = RuntimeKind::Server;
                command
            }
        } else if scripts.contains_key("start") {
            kind = RuntimeKind::Server;
            pm_run_argv("bun", None, "start")
        } else if let Some(entry) = &entry {
            vec!["bun".into(), entry.clone()]
        } else {
            Vec::new()
        };
        let cmd_refs: Vec<&str> = runtime_command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &cmd_refs, &runtime_workdir);
        if kind == RuntimeKind::Server {
            plan.runtime.required_env.push(env_optional(
                "PORT",
                Some("3000"),
                "TCP port the application should listen on",
            ));
        }
        plan.runtime_kind = kind;
        plan.artifact = artifact;
        plan.output_directory = plan.artifact.include.first().cloned();
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

fn deno_scripts(tasks: &BTreeMap<String, String>, package: &Value) -> BTreeMap<String, String> {
    let mut scripts = pkg_scripts(package);
    for (name, script) in tasks {
        scripts.insert(name.clone(), script.clone());
    }
    scripts
}

fn deno_framework_build_commands(
    ctx: &RepoContext,
    root: &str,
    tasks: &BTreeMap<String, String>,
    framework: &str,
    framework_is_static: bool,
) -> Vec<Vec<String>> {
    if framework == "Nuxt" && framework_is_static {
        let task_build_generates = tasks
            .get("build")
            .is_some_and(|script| script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate"));
        let task_generate = tasks
            .get("generate")
            .is_some_and(|script| script_invokes_subcommand(script, &["nuxt", "nuxi"], "generate"));
        if task_build_generates {
            return vec![vec!["deno".into(), "task".into(), "build".into()]];
        }
        if task_generate {
            return vec![vec!["deno".into(), "task".into(), "generate".into()]];
        }
        return vec![vec![
            "deno".into(),
            "run".into(),
            "-A".into(),
            "npm:nuxt".into(),
            "generate".into(),
        ]];
    }
    if tasks.contains_key("build") {
        let mut commands = vec![vec!["deno".into(), "task".into(), "build".into()]];
        if framework == "Next.js" && framework_is_static {
            let build_exports = tasks
                .get("build")
                .is_some_and(|script| script_invokes_subcommand(script, &["next"], "export"));
            let export_task = tasks
                .get("export")
                .filter(|script| script_invokes_subcommand(script, &["next"], "export"));
            if !next_config_exports_static(ctx, root) && !build_exports && export_task.is_some() {
                commands.push(vec!["deno".into(), "task".into(), "export".into()]);
            }
        }
        return commands;
    }
    let tool = framework_tool_name(framework);
    let subcommand = if framework == "Nuxt" && framework_is_static {
        "generate"
    } else {
        "build"
    };
    vec![vec![
        "deno".into(),
        "run".into(),
        "-A".into(),
        format!("npm:{tool}"),
        subcommand.into(),
    ]]
}

fn deno_run_argv(entry: impl Into<String>) -> Vec<String> {
    vec![
        "deno".into(),
        "run".into(),
        "--allow-env".into(),
        "--allow-net".into(),
        entry.into(),
    ]
}

fn deno_framework_server_command(
    ctx: &RepoContext,
    root: &str,
    package: &Value,
    framework: &str,
    scripts: &BTreeMap<String, String>,
) -> Vec<String> {
    match framework {
        "Next.js" => vec![
            "deno".into(),
            "run".into(),
            "-A".into(),
            "npm:next".into(),
            "start".into(),
        ],
        "Nuxt" => {
            if nuxt_is_legacy(package) {
                vec![
                    "deno".into(),
                    "run".into(),
                    "-A".into(),
                    "npm:nuxt".into(),
                    "start".into(),
                ]
            } else {
                deno_run_argv(format!(
                    "{}/server/index.mjs",
                    nuxt_server_output_dir(ctx, root, package)
                ))
            }
        }
        "Astro" => deno_run_argv(format!("{}/server/entry.mjs", astro_out_dir(ctx, root))),
        "SvelteKit" => deno_run_argv(format!("{}/index.js", sveltekit_out_dir(ctx, root))),
        "Remix" => deno_run_argv(format!(
            "{}/server/index.js",
            remix_build_directory(ctx, root)
        )),
        "React Router" => deno_run_argv(format!(
            "{}/server/index.js",
            react_router_build_directory(ctx, root)
        )),
        "SolidStart" => deno_run_argv(format!(
            "{}/server/index.mjs",
            solidstart_output_dir(ctx, root)
        )),
        "Qwik" => deno_run_argv(qwik_server_entry(ctx, root, scripts)),
        "Angular" => deno_run_argv(angular_ssr_entry(ctx, root)),
        _ => Vec::new(),
    }
}

pub struct DenoProvider;

impl Provider for DenoProvider {
    fn id(&self) -> &'static str {
        "deno"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["TypeScript", "JavaScript", "Deno"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let config_name = ctx.first_existing(root, &["deno.json", "deno.jsonc"]);
        let package = ctx.package_json(root).unwrap_or(Value::Null);
        let package_deno = package
            .get("packageManager")
            .and_then(Value::as_str)
            .is_some_and(|value| value.starts_with("deno@"));
        if config_name.is_none() && !ctx.has(root, "deno.lock") && !package_deno {
            return Vec::new();
        }
        let mut evidence = Vec::new();
        if let Some(config) = &config_name {
            evidence.push(format!("config: {config}"));
        }
        if ctx.has(root, "deno.lock") {
            evidence.push("deno.lock".into());
        }
        let tasks: BTreeMap<String, String> = config_name
            .as_ref()
            .and_then(|name| ctx.read_at(root, name))
            .and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(&t)).ok())
            .and_then(|v| v.get("tasks").and_then(Value::as_object).cloned())
            .map(|m| {
                m.into_iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let entry = ctx
            .first_existing(
                root,
                &[
                    "main.ts",
                    "main.js",
                    "src/main.ts",
                    "src/main.js",
                    "mod.ts",
                    "server.ts",
                    "src/server.ts",
                    "index.ts",
                    "index.js",
                    "app.ts",
                ],
            )
            .or_else(|| {
                ctx.files_with_extensions(root, &["ts", "js"])
                    .into_iter()
                    .next()
            });
        let framework = detect_framework(ctx, root, &package);
        let scripts = deno_scripts(&tasks, &package);
        let framework_mode =
            framework.map(|(name, _, _)| framework_build_mode(ctx, root, &package, name, &scripts));
        let mut detection = new_detection(
            "deno",
            if entry.as_deref().is_some_and(|e| e.ends_with(".js")) && !ctx.has(root, "deno.json") {
                "JavaScript"
            } else {
                "TypeScript"
            },
            "javascript",
            root,
            0.96,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        if tasks.contains_key("start") {
            detection.evidence.push("deno task: start".into());
            detection.kind = RuntimeKind::Server;
        } else if let Some(entry) = &entry {
            detection.evidence.push(format!("entry: {entry}"));
            detection.metadata.insert("entry".into(), entry.clone());
            detection.kind = if looks_like_server(ctx, root, Some(entry)) {
                RuntimeKind::Server
            } else {
                RuntimeKind::Cli
            };
        } else {
            detection.kind = RuntimeKind::Library;
        }
        if let Some(entry) = entry {
            detection.metadata.insert("entry".into(), entry);
        }
        if let Some((name, _, _)) = framework {
            detection.framework = Some(name.into());
            detection.evidence.push(format!("framework: {name}"));
            if let Some(mode) = &framework_mode {
                detection.evidence.push(format!(
                    "framework build mode: {} ({})",
                    if mode.is_static() { "static" } else { "server" },
                    mode.reason
                ));
                detection.kind = if mode.is_static() {
                    RuntimeKind::StaticSite
                } else {
                    RuntimeKind::Server
                };
            }
        }
        detection.package_manager = Some("deno".into());
        detection.toolchains = vec!["deno".into()];
        detection.build_system = Some(framework.map(|(name, _, _)| name).unwrap_or("deno").into());
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let config_name = ctx.first_existing(root, &["deno.json", "deno.jsonc"]);
        let tasks: BTreeMap<String, String> = config_name
            .as_ref()
            .and_then(|name| ctx.read_at(root, name))
            .and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(&t)).ok())
            .and_then(|v| v.get("tasks").and_then(Value::as_object).cloned())
            .map(|m| {
                m.into_iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let package = ctx.package_json(root).unwrap_or(Value::Null);
        let scripts = deno_scripts(&tasks, &package);
        let framework = detection.framework.as_deref();
        let framework_mode =
            framework.map(|name| framework_build_mode(ctx, root, &package, name, &scripts));
        let framework_is_static = framework_mode.as_ref().is_some_and(|mode| mode.is_static());
        let entry = detection.metadata.get("entry").cloned();
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("deno", &["deno"], None)];
        plan.package_manager = Some("deno".into());
        plan.build_system = Some(framework.unwrap_or("deno").into());
        let global_root = ctx.global(root, ".");
        let mut deps = Vec::new();
        let deno_cache = ".lingopack/home/.cache/deno";
        let deno_cache_abs = ctx.global(root, deno_cache);
        if ctx.has(root, "deno.lock") {
            let node_modules = ctx.global(root, "node_modules");
            let mut stage = install_stage(
                "install",
                "Install locked Deno dependencies",
                &["deno", "install", "--frozen"],
                root,
            )
            .outputs(&[node_modules.as_str(), deno_cache_abs.as_str()])
            .cache_paths(&[node_modules.as_str(), deno_cache_abs.as_str()])
            .incremental_cache_paths(&[deno_cache_abs.as_str()]);
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "deno.json",
                    "deno.jsonc",
                    "deno.lock",
                    "package.json",
                    "**/deno.json",
                    "**/deno.jsonc",
                ],
            );
            stage
                .environment
                .insert("DENO_DIR".into(), format!("${{WORKSPACE}}/{deno_cache}"));
            stage = stage.package_store_paths("deno", &[deno_cache]);
            plan.stages.push(stage);
            plan.cache_paths.push(node_modules);
            deps.push("install".into());
        }
        let build_commands: Vec<Vec<String>> = if let Some(name) = framework {
            deno_framework_build_commands(ctx, root, &tasks, name, framework_is_static)
        } else if tasks.contains_key("build") {
            vec![vec!["deno".into(), "task".into(), "build".into()]]
        } else if let Some(entry) = &entry {
            vec![vec!["deno".into(), "check".into(), entry.clone()]]
        } else {
            vec![vec!["deno".into(), "cache".into()]]
        };
        let commands: Vec<CommandDraft> = build_commands
            .iter()
            .map(|argv| {
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                CommandDraft::argv(refs)
            })
            .collect();
        let mut build_stage = StageDraft::new("build", StageKind::Build, commands)
            .with_desc("Check/build the Deno application")
            .in_dir(root);
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        build_stage.cache.enabled = true;
        build_stage.cache.incremental_paths = vec![deno_cache_abs.clone()];
        let mut build_outputs: Vec<String> = Vec::new();
        if let Some(name) = framework {
            let dirs = if framework_is_static {
                vec![framework_static_output_dir(
                    ctx, root, &package, name, &scripts,
                )]
            } else {
                framework_server_output_dirs(ctx, root, &package, name, &scripts)
            };
            for directory in dirs {
                let path = ctx.global(root, &directory);
                if !build_outputs.contains(&path) {
                    build_outputs.push(path);
                }
            }
        } else if tasks.contains_key("build") {
            for candidate in ["dist", "build", "out", "public", "_site"] {
                build_outputs.push(ctx.global(root, candidate));
            }
        }
        if !build_outputs.is_empty() {
            build_stage.outputs = build_outputs.clone();
            build_stage.cache.paths = build_outputs.clone();
        }
        build_stage
            .environment
            .insert("DENO_DIR".into(), format!("${{WORKSPACE}}/{deno_cache}"));
        if ctx.has(root, "deno.lock") {
            build_stage = build_stage.package_store_paths("deno", &[deno_cache]);
        }
        plan.stages.push(build_stage);
        plan.cache_paths.extend(build_outputs);
        let mut kind = detection.kind;
        let mut runtime_workdir = global_root.clone();
        let mut artifact_include = vec![global_root.clone()];
        let mut artifact_exclude = vec![
            ctx.global(root, ".lingopack"),
            ctx.global(root, "lingopack-output"),
        ];
        if let Some(name) = framework {
            if framework_is_static {
                kind = RuntimeKind::StaticSite;
                let out = framework_static_output_dir(ctx, root, &package, name, &scripts);
                let path = ctx.global(root, &out);
                runtime_workdir = path.clone();
                artifact_include = vec![path];
                artifact_exclude.clear();
            }
        }
        let runtime_command: Vec<String> = if kind == RuntimeKind::StaticSite {
            Vec::new()
        } else if tasks.contains_key("start") {
            vec!["deno".into(), "task".into(), "start".into()]
        } else if let Some(name) = framework {
            let command = deno_framework_server_command(ctx, root, &package, name, &scripts);
            if command.is_empty() {
                entry
                    .as_ref()
                    .map(|entry| deno_run_argv(entry.clone()))
                    .unwrap_or_default()
            } else {
                command
            }
        } else if let Some(entry) = &entry {
            deno_run_argv(entry.clone())
        } else {
            Vec::new()
        };
        let cmd_refs: Vec<&str> = runtime_command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &cmd_refs, &runtime_workdir);
        if matches!(kind, RuntimeKind::Server | RuntimeKind::Api) {
            plan.runtime.required_env.push(env_optional(
                "PORT",
                Some("8000"),
                "TCP port the application should listen on",
            ));
        }
        plan.runtime_kind = kind;
        plan.artifact = ArtifactDraft {
            include: artifact_include,
            exclude: artifact_exclude,
            auto_discover: false,
        };
        plan.output_directory = plan.artifact.include.first().cloned();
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

    /// Decompose a provisioned package-manager command wrapper into the PATH
    /// export script and the original argv it executes via `"$@"`.
    fn provisioned_pm_argv(command: &CommandDraft) -> (&str, &[String]) {
        assert!(command.shell.is_none(), "expected an argv wrapper");
        assert_eq!(command.argv[0], "/bin/sh");
        assert_eq!(command.argv[1], "-c");
        assert_eq!(command.argv[3], "sh");
        (&command.argv[2], &command.argv[4..])
    }

    #[test]
    fn next_plan_declares_incremental_caches_and_package_store() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"next-cache-test\",\"dependencies\":{\"next\":\"16.4.6\"},\"scripts\":{\"build\":\"next build\"}}\n",
        );
        write(dir.path(), "next.config.ts", "export default {};\n");
        write(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        write(
            dir.path(),
            "app/page.tsx",
            "export default function Page() { return null; }\n",
        );
        write(dir.path(), "tsconfig.json", "{}");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("node detection");
        assert_eq!(detection.framework.as_deref(), Some("Next.js"));
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();

        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(install.inputs.contains(&"package.json".to_string()));
        assert!(install.inputs.contains(&"pnpm-lock.yaml".to_string()));
        assert!(!install.inputs.iter().any(|p| p == "app/page.tsx"));
        let store = install.cache.package_store.get("node").unwrap();
        assert!(store.contains(&".lingopack/home/.cache/pnpm/store".to_string()));
        assert!(!store.iter().any(|p| p.contains("corepack")));
        assert!(install.environment.contains_key("pnpm_config_store_dir"));
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-package-manager")
            .expect("pnpm provisioning stage");
        assert!(provision.inputs.is_empty());
        assert_eq!(
            provision.outputs,
            vec![".lingopack/home/node-pm".to_string()]
        );
        assert!(provision
            .cache
            .paths
            .contains(&".lingopack/home/node-pm".to_string()));
        let provision_argv = &provision.commands[0].argv;
        assert_eq!(provision_argv[0], "npm");
        assert!(provision_argv.contains(&"pnpm@11.22.0".to_string()));
        assert!(provision_argv.contains(&"--ignore-scripts".to_string()));
        assert!(install
            .depends_on
            .contains(&"provision-package-manager".to_string()));
        // pnpm 11 refuses unapproved dependency build scripts, so the install
        // stage runs install, approves all pending builds, and installs again
        // through a single shell command invoking the provisioned JS entry.
        let install_shell = install.commands[0]
            .shell
            .as_deref()
            .expect("pnpm 11 install stage must use the approval shell");
        assert!(
            install_shell.contains(".lingopack/home/node-pm/lib/node_modules/pnpm/bin/pnpm.cjs")
        );
        assert!(install_shell.contains("approve-builds"));
        assert!(!install_shell.contains("corepack"));
        assert!(install_shell.contains(r#"export PATH="$PWD/.lingopack/home/node-pm/bin:$PATH""#));

        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let (build_script, build_argv) = provisioned_pm_argv(&build.commands[0]);
        assert!(build_script.contains(r#"export PATH="$PWD/.lingopack/home/node-pm/bin:$PATH""#));
        assert_eq!(build_argv[0], "node");
        assert!(build_argv[1].contains("pnpm.cjs"));
        assert!(build_argv
            .windows(2)
            .any(|window| window[0] == "run" && window[1] == "build"));
        assert_eq!(
            build.depends_on,
            vec![
                "provision-package-manager".to_string(),
                "install".to_string()
            ]
        );
        let incremental = &build.cache.incremental_paths;
        assert!(incremental.iter().any(|p| p == ".next/cache"));
        assert!(incremental.iter().any(|p| p == "node_modules/.cache"));
        assert!(plan.artifact.exclude.iter().any(|p| p == ".next/cache"));
        assert_eq!(plan.runtime.command, vec!["pnpm", "exec", "next", "start"]);
    }

    #[test]
    fn npm_lock_plan_declares_npm_cache_and_narrow_inputs() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"npm-cache-test\",\"dependencies\":{\"left-pad\":\"1.3.0\"},\"scripts\":{\"build\":\"true\"}}\n",
        );
        write(dir.path(), "package-lock.json", "{\"lockfileVersion\":3}\n");
        write(dir.path(), "index.js", "console.log('hi');\n");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.inputs, vec!["package-lock.json", "package.json"]);
        assert_eq!(
            install
                .environment
                .get("npm_config_cache")
                .map(String::as_str),
            Some("${WORKSPACE}/.lingopack/home/.npm")
        );
        assert!(install
            .cache
            .package_store
            .get("node")
            .unwrap()
            .contains(&".lingopack/home/.npm".to_string()));
        assert!(!plan
            .stages
            .iter()
            .any(|s| s.id == "provision-package-manager"));
        assert_eq!(install.commands[0].argv[0], "npm");
    }

    #[test]
    fn typescript_source_entry_build_has_no_output_cache_paths() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"typescript-cli","private":true,"scripts":{"build":"node main.ts"}}"#,
        );
        write(
            dir.path(),
            "main.ts",
            "interface Greeting { message: string }\nconst greeting: Greeting = { message: 'hi' };\nconsole.log(greeting.message);\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("node detection");
        assert_eq!(detection.language, "TypeScript");
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build.cache.enabled);
        assert!(build.cache.paths.is_empty(), "{:?}", build.cache.paths);
        assert!(build.outputs.is_empty(), "{:?}", build.outputs);
        assert_eq!(
            plan.runtime.command,
            vec!["node".to_string(), "main.ts".to_string()]
        );
        assert!(plan.artifact.include.iter().any(|p| p == "."));
    }

    #[test]
    fn package_manager_versions_are_exact_and_provisioned() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"pinned-pnpm\",\"packageManager\":\"pnpm@12.31.0\",\"scripts\":{\"build\":\"node -e \\\"console.log(1)\\\"\"}}",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.package_manager.as_deref(), Some("pnpm"));
        assert_eq!(
            detection
                .metadata
                .get("package_manager_version")
                .map(String::as_str),
            Some("12.31.0")
        );
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-package-manager")
            .unwrap();
        assert!(provision.commands[0]
            .argv
            .contains(&"pnpm@12.31.0".to_string()));
        assert!(plan.toolchains[0].executables.contains(&"npm".to_string()));
        assert!(!plan.toolchains[0].executables.contains(&"pnpm".to_string()));
    }

    #[test]
    fn pnpm_turbo_root_postinstall_sees_provisioned_pnpm_on_path() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"t3-root","private":true,"packageManager":"pnpm@10.19.0","scripts":{"build":"turbo run build","postinstall":"pnpm lint:ws"},"devDependencies":{"turbo":"2.5.9"}}"#,
        );
        write(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        write(
            dir.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - 'apps/*'\n  - 'packages/*'\n",
        );
        write(
            dir.path(),
            "apps/nextjs/package.json",
            r#"{"name":"@acme/nextjs","scripts":{"build":"next build","start":"next start"}}"#,
        );
        write(
            dir.path(),
            "packages/ui/package.json",
            r#"{"name":"@acme/ui","scripts":{"build":"tsc"}}"#,
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.package_manager.as_deref(), Some("pnpm"));
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let (install_script, install_argv) = provisioned_pm_argv(&install.commands[0]);
        assert!(
            install_script.starts_with("export PATH=\"$PWD/.lingopack/home/node-pm/bin:$PATH\"\n")
        );
        assert_eq!(install_argv[0], "node");
        assert!(install_argv[1].contains("pnpm.cjs"));
        assert!(install_argv
            .windows(2)
            .any(|window| window[0] == "install" && window[1] == "--frozen-lockfile"));
        assert!(!install_script.contains("approve-builds"));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let (build_script, build_argv) = provisioned_pm_argv(&build.commands[0]);
        assert!(
            build_script.starts_with("export PATH=\"$PWD/.lingopack/home/node-pm/bin:$PATH\"\n")
        );
        assert_eq!(build_argv[0], "node");
        assert!(build_argv[1].contains("pnpm.cjs"));
        assert!(build_argv
            .windows(2)
            .any(|window| window[0] == "run" && window[1] == "build"));
        assert!(!build_script.contains("corepack"));
    }

    #[test]
    fn pnpm_workspace_member_node_modules_and_turbo_outputs_are_cached() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"t3-root","private":true,"packageManager":"pnpm@10.19.0","scripts":{"build":"turbo run build"},"devDependencies":{"turbo":"2.5.9"}}"#,
        );
        write(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        write(
            dir.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - 'apps/*'\n  - \"packages/*\"\n",
        );
        write(
            dir.path(),
            "apps/nextjs/package.json",
            r#"{"name":"@acme/nextjs","scripts":{"build":"next build","start":"next start"}}"#,
        );
        write(
            dir.path(),
            "apps/tanstack-start/package.json",
            r#"{"name":"@acme/tanstack-start","scripts":{"build":"vite build"}}"#,
        );
        write(
            dir.path(),
            "packages/ui/package.json",
            r#"{"name":"@acme/ui","scripts":{"build":"tsc"}}"#,
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(
            detection.metadata.get("workspace_wide").map(String::as_str),
            Some("true")
        );
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        for path in [
            "node_modules",
            "apps/nextjs/node_modules",
            "apps/tanstack-start/node_modules",
            "packages/ui/node_modules",
        ] {
            assert!(
                install.outputs.iter().any(|p| p == path),
                "install outputs missing {path}: {:?}",
                install.outputs
            );
            assert!(
                install.cache.paths.iter().any(|p| p == path),
                "install cache paths missing {path}: {:?}",
                install.cache.paths
            );
            assert!(
                plan.cache_paths.iter().any(|p| p == path),
                "plan cache paths missing {path}: {:?}",
                plan.cache_paths
            );
        }
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        for path in [
            "apps/nextjs/.turbo",
            "apps/tanstack-start/.turbo",
            "apps/tanstack-start/.nitro",
            "apps/tanstack-start/node_modules/.nitro",
            "apps/tanstack-start/.output",
            "apps/tanstack-start/.tanstack",
        ] {
            assert!(
                build.outputs.iter().any(|p| p == path),
                "build outputs missing {path}: {:?}",
                build.outputs
            );
            assert!(
                build.cache.paths.iter().any(|p| p == path),
                "build cache paths missing {path}: {:?}",
                build.cache.paths
            );
            assert!(
                plan.cache_paths.iter().any(|p| p == path),
                "plan cache paths missing {path}: {:?}",
                plan.cache_paths
            );
        }
        for path in [
            "apps/nextjs/.turbo",
            "apps/tanstack-start/.turbo",
            "apps/tanstack-start/node_modules/.cache",
            "apps/nextjs/.next/cache",
        ] {
            assert!(
                build.cache.incremental_paths.iter().any(|p| p == path),
                "incremental cache missing {path}: {:?}",
                build.cache.incremental_paths
            );
        }
        // The generic workspace artifact keeps the whole tree plus both root
        // and member node_modules, but drops per-member build-tool caches and
        // turborepo logs so warm and cold artifacts match.
        assert!(plan.artifact.include.iter().any(|p| p == "."));
        assert!(plan.artifact.include.iter().any(|p| p == "node_modules"));
        for excluded in [
            "apps/nextjs/.turbo",
            "apps/tanstack-start/.turbo",
            "apps/nextjs/.next/cache",
            "apps/tanstack-start/node_modules/.cache",
        ] {
            assert!(
                plan.artifact.exclude.iter().any(|p| p == excluded),
                "artifact exclude missing {excluded}: {:?}",
                plan.artifact.exclude
            );
        }
        assert!(!plan
            .artifact
            .exclude
            .iter()
            .any(|p| p == "apps/nextjs/node_modules"));
        assert!(!plan
            .artifact
            .exclude
            .iter()
            .any(|p| p == "apps/tanstack-start/node_modules/.nitro"));
    }

    #[test]
    fn package_json_workspaces_member_node_modules_are_cached() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"npm-workspace-root","private":true,"workspaces":["apps/*"],"dependencies":{"left-pad":"1.3.0"},"scripts":{"build":"npm run build --workspaces"}}"#,
            ),
            ("package-lock.json", "{\"lockfileVersion\":3}\n"),
            (
                "apps/web/package.json",
                r#"{"name":"web","scripts":{"build":"vite build"}}"#,
            ),
        ]);
        assert_eq!(
            detection.metadata.get("workspace_wide").map(String::as_str),
            Some("true")
        );
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(
            install.outputs.iter().any(|p| p == "apps/web/node_modules"),
            "{:?}",
            install.outputs
        );
        assert!(install
            .cache
            .paths
            .iter()
            .any(|p| p == "apps/web/node_modules"));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        for path in ["apps/web/.turbo", "apps/web/.nitro"] {
            assert!(
                build.outputs.iter().any(|p| p == path),
                "build outputs missing {path}: {:?}",
                build.outputs
            );
            assert!(build.cache.paths.iter().any(|p| p == path));
        }
    }

    #[test]
    fn single_package_plan_has_no_workspace_member_cache_paths() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"single-package","dependencies":{"left-pad":"1.3.0"},"scripts":{"build":"node build.js"}}"#,
            ),
            ("package-lock.json", "{\"lockfileVersion\":3}\n"),
        ]);
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.outputs, vec!["node_modules".to_string()]);
        assert_eq!(install.cache.paths, vec!["node_modules".to_string()]);
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(!build.outputs.iter().any(|p| p.ends_with(".turbo")));
        assert!(!build.outputs.iter().any(|p| p.ends_with(".nitro")));
        assert!(!plan.artifact.exclude.iter().any(|p| p.contains("apps/")));
    }

    #[test]
    fn provisioned_pm_path_is_relative_to_a_subdirectory_stage() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "frontend/package.json",
            r#"{"name":"subdir-pnpm","packageManager":"pnpm@10.19.0","dependencies":{"picocolors":"1.1.1"},"scripts":{"build":"node build.js"}}"#,
        );
        write(
            dir.path(),
            "frontend/pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider
            .detect(&ctx, "frontend")
            .into_iter()
            .next()
            .unwrap();
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert_eq!(install.working_directory, "frontend");
        let (install_script, _) = provisioned_pm_argv(&install.commands[0]);
        assert!(
            install_script.contains("export PATH=\"$PWD/../.lingopack/home/node-pm/bin:$PATH\"")
        );
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let (build_script, _) = provisioned_pm_argv(&build.commands[0]);
        assert!(build_script.contains("export PATH=\"$PWD/../.lingopack/home/node-pm/bin:$PATH\""));
    }

    #[test]
    fn yarn_classic_and_berry_select_direct_distributions() {
        let classic = tempfile::tempdir().unwrap();
        write(
            classic.path(),
            "package.json",
            "{\"name\":\"yarn-classic\",\"packageManager\":\"yarn@1.22.22\",\"dependencies\":{\"picocolors\":\"1.1.1\"},\"scripts\":{\"start\":\"node index.js\",\"build\":\"node -e \\\"console.log(1)\\\"\"}}",
        );
        write(classic.path(), "yarn.lock", "# yarn lockfile v1\n");
        let files = collect_test_files(classic.path());
        let ctx = RepoContext {
            root: classic.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = NodeProvider.plan(&ctx, &d).unwrap();
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-package-manager")
            .unwrap();
        assert!(provision.commands[0]
            .argv
            .contains(&"yarn@1.22.22".to_string()));
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let (install_script, install_argv) = provisioned_pm_argv(&install.commands[0]);
        assert!(install_argv
            .iter()
            .any(|arg| arg.contains("lib/node_modules/yarn/bin/yarn.js")));
        assert!(install_argv.iter().any(|arg| arg == "--frozen-lockfile"));
        assert!(install_script.contains(r#"export PATH="$PWD/.lingopack/home/node-pm/bin:$PATH""#));
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let (build_script, build_argv) = provisioned_pm_argv(&build.commands[0]);
        assert!(build_argv
            .iter()
            .any(|arg| arg.contains("lib/node_modules/yarn/bin/yarn.js")));
        assert!(build_script.contains(r#"export PATH="$PWD/.lingopack/home/node-pm/bin:$PATH""#));

        let berry = tempfile::tempdir().unwrap();
        write(
            berry.path(),
            "package.json",
            "{\"name\":\"yarn-berry\",\"packageManager\":\"yarn@4.19.0+sha512.deadbeef\",\"dependencies\":{\"picocolors\":\"1.1.1\"},\"scripts\":{\"start\":\"node index.js\",\"build\":\"node -e \\\"console.log(1)\\\"\"}}",
        );
        write(berry.path(), "yarn.lock", "__metadata:\n  version: 8\n");
        write(berry.path(), ".yarnrc.yml", "nodeLinker: node-modules\n");
        let files = collect_test_files(berry.path());
        let ctx = RepoContext {
            root: berry.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = NodeProvider.plan(&ctx, &d).unwrap();
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-package-manager")
            .unwrap();
        assert!(provision.commands[0]
            .argv
            .contains(&"@yarnpkg/cli-dist@4.19.0".to_string()));
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        let (install_script, install_argv) = provisioned_pm_argv(&install.commands[0]);
        assert!(install_argv
            .iter()
            .any(|arg| arg.contains("@yarnpkg/cli-dist/bin/yarn.js")));
        assert!(install_argv.iter().any(|arg| arg == "--immutable"));
        assert!(install_script.contains(r#"export PATH="$PWD/.lingopack/home/node-pm/bin:$PATH""#));
        assert!(plan.artifact.include.iter().any(|p| p == "."));
        assert!(!plan
            .artifact
            .exclude
            .iter()
            .any(|p| p.ends_with(".pnp.cjs")));
    }

    #[test]
    fn conflicting_lockfiles_and_unpublished_yarn6_fail_closed() {
        let conflict = tempfile::tempdir().unwrap();
        write(conflict.path(), "package.json", "{\"name\":\"conflict\"}\n");
        write(conflict.path(), "package-lock.json", "{}");
        write(
            conflict.path(),
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n",
        );
        let files = collect_test_files(conflict.path());
        let ctx = RepoContext {
            root: conflict.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let error = NodeProvider.plan(&ctx, &d).unwrap_err().to_string();
        assert!(error.contains("multiple Node lockfiles"), "{error}");

        let declared_conflict = tempfile::tempdir().unwrap();
        write(
            declared_conflict.path(),
            "package.json",
            "{\"name\":\"declared-conflict\",\"packageManager\":\"pnpm@11.22.0\"}\n",
        );
        write(
            declared_conflict.path(),
            "yarn.lock",
            "# yarn lockfile v1\n",
        );
        let files = collect_test_files(declared_conflict.path());
        let ctx = RepoContext {
            root: declared_conflict.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let error = NodeProvider.plan(&ctx, &d).unwrap_err().to_string();
        assert!(error.contains("conflicting lockfile"), "{error}");

        let yarn6 = tempfile::tempdir().unwrap();
        write(
            yarn6.path(),
            "package.json",
            "{\"name\":\"yarn6\",\"packageManager\":\"yarn@6.0.0\"}\n",
        );
        let files = collect_test_files(yarn6.path());
        let ctx = RepoContext {
            root: yarn6.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let error = NodeProvider.plan(&ctx, &d).unwrap_err().to_string();
        assert!(error.contains("not published"), "{error}");
    }

    #[test]
    fn dev_engines_and_nonexact_versions_fall_back_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"dev-engines\",\"devEngines\":{\"packageManager\":{\"name\":\"pnpm\",\"version\":\"^11.0.0\"}}}\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let d = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(d.package_manager.as_deref(), Some("pnpm"));
        assert_eq!(
            d.metadata
                .get("package_manager_fallback")
                .map(String::as_str),
            Some("true")
        );
        let plan = NodeProvider.plan(&ctx, &d).unwrap();
        assert!(plan
            .stages
            .iter()
            .find(|s| s.id == "provision-package-manager")
            .unwrap()
            .commands[0]
            .argv
            .contains(&format!("pnpm@{DEFAULT_PNPM_VERSION}")));
    }

    #[test]
    fn server_frameworks_with_vite_devdependency_are_not_vite_static_sites() {
        for (dep, marker) in [
            ("@nestjs/core", "NestFactory.create(AppModule);"),
            ("express", "const app = express();"),
            ("fastify", "const app = fastify();"),
            ("hono", "const app = new Hono();"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let package = format!(
                r#"{{"name":"server-app","dependencies":{{"{dep}":"1.0.0"}},"devDependencies":{{"vite":"8.2.2","typescript":"6.0.3"}},"scripts":{{"start":"node server.js"}}}}"#
            );
            write(dir.path(), "package.json", &package);
            write(dir.path(), "tsconfig.json", "{}");
            write(dir.path(), "src/main.ts", marker);
            let files = collect_test_files(dir.path());
            let ctx = RepoContext {
                root: dir.path(),
                files: &files,
            };
            let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
            assert_ne!(detection.framework.as_deref(), Some("Vite"), "{dep}");
            assert_eq!(detection.kind, RuntimeKind::Server, "{dep}");
            assert!(
                detection
                    .evidence
                    .iter()
                    .any(|line| line.contains("server framework dependency")),
                "{dep}: {:?}",
                detection.evidence
            );
            let plan = NodeProvider.plan(&ctx, &detection).unwrap();
            assert_eq!(plan.runtime_kind, RuntimeKind::Server, "{dep}");
            let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
            assert!(
                !build
                    .commands
                    .iter()
                    .any(|c| c.argv.iter().any(|a| a.contains("vite"))),
                "{dep}: {:?}",
                build.commands
            );
        }
    }

    #[test]
    fn nestjs_vite_devdependency_uses_typescript_fallback_not_vite() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"nestjs-realworld","dependencies":{"@nestjs/core":"^12.0.0","@nestjs/common":"^12.0.0","@nestjs/platform-express":"^12.0.0"},"devDependencies":{"vite":"^8.2.2","vitest":"^5.0.0","typescript":"6.0.3"},"scripts":{"start":"nest start","start:prod":"node dist/main"},"main":"index.js"}"#,
        );
        write(dir.path(), "index.js", "require('./src/main');\n");
        write(
            dir.path(),
            "tsconfig.json",
            r#"{"compilerOptions":{"rootDir":"./src","outDir":"./dist"},"include":["src/**/*"]}"#,
        );
        write(
            dir.path(),
            "vitest.config.ts",
            "export default { test: { include: ['src/**/*.spec.ts'] } };\n",
        );
        write(
            dir.path(),
            "src/main.ts",
            "import { NestFactory } from '@nestjs/core';\nconst app = await NestFactory.create(AppModule);\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework, None);
        assert_eq!(detection.kind, RuntimeKind::Server);
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let argv = &build.commands[0].argv;
        assert!(argv.iter().any(|a| a == "tsc"), "{argv:?}");
        assert!(argv.iter().any(|a| a == "tsconfig.json"), "{argv:?}");
        assert!(!argv.iter().any(|a| a.contains("vite")), "{argv:?}");
        assert!(build.cache.enabled);
        assert!(
            build.outputs.iter().any(|p| p == "dist"),
            "{:?}",
            build.outputs
        );
        assert!(
            plan.artifact.include.iter().any(|p| p == "."),
            "{:?}",
            plan.artifact.include
        );
        assert_eq!(
            plan.runtime.command,
            vec!["npm".to_string(), "run".to_string(), "start".to_string()]
        );
    }

    #[test]
    fn vite_config_or_build_script_still_selects_vite_static_site() {
        let by_script = tempfile::tempdir().unwrap();
        write(
            by_script.path(),
            "package.json",
            r#"{"name":"vite-site","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"tsc -b && vite build"}}"#,
        );
        write(by_script.path(), "index.html", "<div id=\"root\"></div>");
        let files = collect_test_files(by_script.path());
        let ctx = RepoContext {
            root: by_script.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework.as_deref(), Some("Vite"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);

        let by_config = tempfile::tempdir().unwrap();
        write(
            by_config.path(),
            "package.json",
            r#"{"name":"vite-config-site","devDependencies":{"vite":"5.4.11"}}"#,
        );
        write(by_config.path(), "vite.config.ts", "export default {};\n");
        let files = collect_test_files(by_config.path());
        let ctx = RepoContext {
            root: by_config.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework.as_deref(), Some("Vite"));

        let tooling_only = tempfile::tempdir().unwrap();
        write(
            tooling_only.path(),
            "package.json",
            r#"{"name":"tooling-vite","devDependencies":{"vite":"5.4.11"},"scripts":{"start":"node server.js"}}"#,
        );
        write(
            tooling_only.path(),
            "server.js",
            "require('http').createServer();",
        );
        let files = collect_test_files(tooling_only.path());
        let ctx = RepoContext {
            root: tooling_only.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework, None);
        assert_eq!(detection.kind, RuntimeKind::Server);
    }

    #[test]
    fn remix_build_outputs_include_public_build_client_assets() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"indie-stack","dependencies":{"@remix-run/node":"*","@remix-run/react":"*","@remix-run/serve":"*"},"devDependencies":{"@remix-run/dev":"*","typescript":"^5.7.2"},"scripts":{"build":"remix build","start":"remix-serve ./build/index.js"}}"#,
        );
        write(dir.path(), "remix.config.js", "export default {};\n");
        write(dir.path(), "public/favicon.ico", "icon");
        write(
            dir.path(),
            "app/root.tsx",
            "export default function App() { return null; }\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework.as_deref(), Some("Remix"));
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        for expected in ["build", "public/build"] {
            assert!(
                build.outputs.iter().any(|p| p == expected),
                "{expected}: {:?}",
                build.outputs
            );
            assert!(
                build.cache.paths.iter().any(|p| p == expected),
                "{expected}: {:?}",
                build.cache.paths
            );
        }
        assert!(!build.outputs.iter().any(|p| p == "build/client"));
        assert!(!build.cache.paths.iter().any(|p| p == "build/client"));
        assert!(plan.cache_paths.iter().any(|p| p == "public/build"));
        assert!(plan.artifact.include.iter().any(|p| p == "public/build"));
        assert!(plan.artifact.include.iter().any(|p| p == "public"));
        assert!(!plan.artifact.exclude.iter().any(|p| p == "public/build"));
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);

        let custom = tempfile::tempdir().unwrap();
        write(
            custom.path(),
            "package.json",
            r#"{"name":"custom-remix","dependencies":{"@remix-run/node":"*","@remix-run/react":"*"},"scripts":{"build":"remix build","start":"remix-serve ./build/index.js"}}"#,
        );
        write(
            custom.path(),
            "remix.config.js",
            "export default { assetsBuildDirectory: \"./public/assets\" };\n",
        );
        write(custom.path(), "public/favicon.ico", "icon");
        let files = collect_test_files(custom.path());
        let ctx = RepoContext {
            root: custom.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build.outputs.iter().any(|p| p == "public/assets"));
        assert!(plan.artifact.include.iter().any(|p| p == "public/assets"));

        let vite_based = tempfile::tempdir().unwrap();
        write(
            vite_based.path(),
            "package.json",
            r#"{"name":"vite-remix","dependencies":{"@remix-run/node":"*","@remix-run/react":"*"},"devDependencies":{"@remix-run/dev":"*","vite":"5.4.11"},"scripts":{"build":"remix vite:build","start":"remix-serve ./build/server/index.js"}}"#,
        );
        write(vite_based.path(), "vite.config.ts", "export default {};\n");
        write(
            vite_based.path(),
            "app/root.tsx",
            "export default function App() { return null; }\n",
        );
        let files = collect_test_files(vite_based.path());
        let ctx = RepoContext {
            root: vite_based.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework.as_deref(), Some("Remix"));
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        for expected in ["build/client", "build/server"] {
            assert!(
                build.outputs.iter().any(|p| p == expected),
                "{expected}: {:?}",
                build.outputs
            );
            assert!(build.cache.paths.iter().any(|p| p == expected));
        }
        assert!(!build.outputs.iter().any(|p| p == "build"));
        assert!(plan.artifact.include.iter().any(|p| p == "build"));
    }

    #[test]
    fn react_router_framework_plan_caches_client_and_server_builds() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"rr-app","dependencies":{"@react-router/node":"7.0.0","@react-router/serve":"7.0.0","react-router":"7.0.0"},"devDependencies":{"@react-router/dev":"7.0.0","vite":"5.4.11","typescript":"^5.7.2"},"scripts":{"build":"react-router build","start":"react-router-serve ./build/server/index.js"}}"#,
        );
        write(
            dir.path(),
            "app/routes/home.tsx",
            "export default function Home() { return null; }\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert_eq!(detection.framework.as_deref(), Some("React Router"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        for expected in ["build/client", "build/server"] {
            assert!(
                build.outputs.iter().any(|p| p == expected),
                "{expected}: {:?}",
                build.outputs
            );
            assert!(build.cache.paths.iter().any(|p| p == expected));
        }
        assert!(!build.outputs.iter().any(|p| p == "build"));
        assert!(plan.artifact.include.iter().any(|p| p == "build"));
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
    }

    fn node_plan(files: &[(&str, &str)]) -> (Detection, ProviderPlan) {
        let dir = tempfile::tempdir().unwrap();
        for (path, content) in files {
            write(dir.path(), path, content);
        }
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = NodeProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("node detection");
        let plan = NodeProvider.plan(&ctx, &detection).unwrap();
        (detection, plan)
    }

    fn bun_plan(files: &[(&str, &str)]) -> (Detection, ProviderPlan) {
        let dir = tempfile::tempdir().unwrap();
        for (path, content) in files {
            write(dir.path(), path, content);
        }
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = BunProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("bun detection");
        let plan = BunProvider.plan(&ctx, &detection).unwrap();
        (detection, plan)
    }

    fn deno_plan(files: &[(&str, &str)]) -> (Detection, ProviderPlan) {
        let dir = tempfile::tempdir().unwrap();
        for (path, content) in files {
            write(dir.path(), path, content);
        }
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = DenoProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("deno detection");
        let plan = DenoProvider.plan(&ctx, &detection).unwrap();
        (detection, plan)
    }

    fn build_stage(plan: &ProviderPlan) -> &StageDraft {
        plan.stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap()
    }

    #[test]
    fn next_static_export_builds_out_without_server_runtime() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"next-static","dependencies":{"next":"16.4.6"},"scripts":{"build":"next build","start":"next start"}}"#,
            ),
            (
                "app/page.tsx",
                "export default function Page() { return null; }\n",
            ),
            ("next.config.mjs", "export default { output: 'export' };\n"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Next.js"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert!(detection
            .evidence
            .iter()
            .any(|line| line.contains("framework build mode: static")));
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["out".to_string()]);
        let build = build_stage(&plan);
        assert!(build.outputs.contains(&"out".to_string()));
        assert!(build.cache.enabled);
    }

    #[test]
    fn next_server_default_non_export_and_commented_config_stay_server() {
        for config in [
            "export default {};\n",
            "export default { output: 'standalone' };\n",
            "// output: 'export'\nexport default { output: 'standalone' };\n",
        ] {
            let (detection, plan) = node_plan(&[
                (
                    "package.json",
                    r#"{"name":"next-server","dependencies":{"next":"16.4.6"},"scripts":{"build":"next build","start":"next start"}}"#,
                ),
                ("next.config.mjs", config),
            ]);
            assert_eq!(detection.kind, RuntimeKind::Server, "{config}");
            assert_eq!(plan.runtime_kind, RuntimeKind::Server, "{config}");
            assert_eq!(
                plan.runtime.command,
                vec!["npm", "run", "start"],
                "{config}"
            );
            assert!(
                plan.artifact.include.iter().any(|path| path == ".next"),
                "{config}: {:?}",
                plan.artifact.include
            );
        }
    }

    #[test]
    fn next_legacy_export_script_runs_export_after_build() {
        let (detection, plan) = node_plan(&[(
            "package.json",
            r#"{"name":"next-legacy","dependencies":{"next":"12.3.4"},"scripts":{"build":"next build","export":"next export","start":"next start"}}"#,
        )]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        let build = build_stage(&plan);
        assert_eq!(build.commands.len(), 2);
        assert_eq!(build.commands[0].argv, vec!["npm", "run", "build"]);
        assert_eq!(build.commands[1].argv, vec!["npm", "run", "export"]);
        assert!(build.outputs.contains(&"out".to_string()));
    }

    #[test]
    fn vite_defaults_static_and_server_signals_switch_to_server() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"vite-static","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build"}}"#,
            ),
            ("index.html", "<div id=\"root\"></div>"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Vite"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);

        // A preview start script serves the static dist output, not a server entry.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"vite-preview","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build","start":"vite preview --host 0.0.0.0"}}"#,
            ),
            ("index.html", "<div id=\"root\"></div>"),
        ]);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"vite-ssr","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build","start":"node server.js"}}"#,
            ),
            (
                "server.js",
                "import { createServer } from 'node:http';\ncreateServer(() => {}).listen(3000);\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Vite"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "start"]);
        assert!(plan.artifact.include.iter().any(|path| path == "."));
        assert!(plan
            .artifact
            .include
            .iter()
            .any(|path| path == "node_modules"));
    }

    #[test]
    fn vite_server_entry_alone_switches_to_server() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"vite-ssr-entry","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "server.ts",
                "import { createServer } from 'node:http';\ncreateServer(() => {}).listen(3000);\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["node", "server.ts"]);
        assert!(plan.artifact.include.iter().any(|path| path == "."));
    }

    #[test]
    fn nuxt_ssr_false_and_static_preset_generate_public_output() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"nuxt-static","dependencies":{"nuxt":"3.15.0"},"scripts":{"build":"nuxt build","generate":"nuxt generate"}}"#,
            ),
            (
                "nuxt.config.ts",
                "export default defineNuxtConfig({ ssr: false });\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Nuxt"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec![".output/public".to_string()]);
        let build = build_stage(&plan);
        assert_eq!(build.commands[0].argv, vec!["npm", "run", "generate"]);
        assert!(build.outputs.contains(&".output/public".to_string()));

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"nuxt-preset","dependencies":{"nuxt":"3.15.0"},"scripts":{"build":"nuxt build"}}"#,
            ),
            (
                "nuxt.config.ts",
                "export default defineNuxtConfig({ nitro: { preset: 'static' } });\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        let build = build_stage(&plan);
        assert_eq!(
            build.commands[0].argv,
            vec!["npm", "exec", "--", "nuxt", "generate"]
        );

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"nuxt-server","dependencies":{"nuxt":"3.15.0"},"scripts":{"build":"nuxt build","generate":"nuxt generate"}}"#,
            ),
            (
                "nuxt.config.ts",
                "// ssr: false\nexport default defineNuxtConfig({});\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec!["node", ".output/server/index.mjs"]
        );
    }

    #[test]
    fn sveltekit_adapter_static_is_static_and_other_adapters_stay_server() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"sk-static","dependencies":{"@sveltejs/kit":"2.0.0"},"devDependencies":{"@sveltejs/adapter-static":"3.0.0"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "svelte.config.js",
                "import adapter from '@sveltejs/adapter-static';\nexport default { kit: { adapter: adapter() } };\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("SvelteKit"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["build".to_string()]);
        assert!(build_stage(&plan).outputs.contains(&"build".to_string()));

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"sk-server","dependencies":{"@sveltejs/kit":"2.0.0"},"devDependencies":{"@sveltejs/adapter-node":"5.0.0"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "svelte.config.js",
                "import adapter from '@sveltejs/adapter-node';\nexport default { kit: { adapter: adapter() } };\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["node", "build"]);

        let (detection, _) = node_plan(&[
            (
                "package.json",
                r#"{"name":"sk-comment","dependencies":{"@sveltejs/kit":"2.0.0"},"devDependencies":{"@sveltejs/adapter-static":"3.0.0","@sveltejs/adapter-node":"5.0.0"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "svelte.config.js",
                "// import adapter from '@sveltejs/adapter-static';\nimport adapter from '@sveltejs/adapter-node';\nexport default { kit: { adapter: adapter() } };\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
    }

    #[test]
    fn astro_output_server_plans_server_runtime_and_static_remains_default() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-static","dependencies":{"astro":"5.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            ("astro.config.mjs", "export default defineConfig({});\n"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Astro"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-server","dependencies":{"astro":"5.0.0","@astrojs/node":"9.0.0"},"scripts":{"build":"astro build","start":"node ./dist/server/entry.mjs"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ output: 'server' });\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "start"]);
        assert!(plan.artifact.include.iter().any(|path| path == "dist"));

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-server-no-start","dependencies":{"astro":"5.0.0","@astrojs/node":"9.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ output: \"server\" });\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["node", "dist/server/entry.mjs"]);

        let (detection, _) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-comment","dependencies":{"astro":"5.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "// output: 'server'\nexport default defineConfig({ output: 'static' });\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
    }

    #[test]
    fn remix_spa_mode_builds_client_only_without_server() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"remix-spa","dependencies":{"@remix-run/node":"*","@remix-run/react":"*"},"devDependencies":{"@remix-run/dev":"*","vite":"5.4.11"},"scripts":{"build":"remix vite:build","start":"remix-serve ./build/server/index.js"}}"#,
            ),
            (
                "vite.config.ts",
                "import { vitePlugin as remix } from '@remix-run/dev';\nexport default { plugins: [remix({ ssr: false })] };\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Remix"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["build/client".to_string()]);
        let build = build_stage(&plan);
        assert!(build.outputs.contains(&"build/client".to_string()));
        assert!(!build.outputs.contains(&"build/server".to_string()));
        assert!(build.cache.paths.contains(&"build/client".to_string()));
    }

    #[test]
    fn react_router_spa_mode_builds_client_only() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"rr-spa","dependencies":{"@react-router/node":"7.0.0","react-router":"7.0.0"},"devDependencies":{"@react-router/dev":"7.0.0","vite":"5.4.11"},"scripts":{"build":"react-router build","start":"react-router-serve ./build/server/index.js"}}"#,
            ),
            ("react-router.config.ts", "export default { ssr: false };\n"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("React Router"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["build/client".to_string()]);
        let build = build_stage(&plan);
        assert!(build.outputs.contains(&"build/client".to_string()));
        assert!(!build.outputs.contains(&"build/server".to_string()));
    }

    #[test]
    fn solidstart_spa_mode_plans_public_assets_without_server() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"solid-spa","dependencies":{"@solidjs/start":"1.0.0","solid-js":"1.9.0"},"scripts":{"build":"vinxi build","start":"node .output/server/index.mjs"}}"#,
            ),
            (
                "app.config.ts",
                "import { defineConfig } from '@solidjs/start/config';\nexport default defineConfig({ ssr: false });\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("SolidStart"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec![".output/public".to_string()]);
        assert!(build_stage(&plan)
            .outputs
            .contains(&".output/public".to_string()));
    }

    #[test]
    fn angular_ssr_configuration_selects_server_runtime() {
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-ssr","dependencies":{"@angular/core":"20.0.0","@angular/ssr":"20.0.0"},"scripts":{"build":"ng build","serve:ssr:app":"node dist/app/server/server.mjs"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":"dist/app","outputMode":"server"}}}}}}"#,
            ),
            ("server.ts", "export default {};\n"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Angular"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "serve:ssr:app"]);
        assert!(plan.artifact.include.iter().any(|path| path == "dist"));

        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-ssr-entry","dependencies":{"@angular/core":"20.0.0","@angular/ssr":"20.0.0"},"scripts":{"build":"ng build"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":"dist/app","outputMode":"server"}}}}}}"#,
            ),
            ("server.ts", "export default {};\n"),
        ]);
        assert_eq!(
            plan.runtime.command,
            vec!["node", "dist/app/server/server.mjs"]
        );

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-static","dependencies":{"@angular/core":"20.0.0"},"scripts":{"build":"ng build","start":"ng serve"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":"dist/app"}}}}}}"#,
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
    }

    #[test]
    fn qwik_node_adapter_switches_to_server_but_default_stays_static() {
        let (detection, plan) = node_plan(&[(
            "package.json",
            r#"{"name":"qwik-static","devDependencies":{"@builder.io/qwik":"1.0.0"},"scripts":{"build":"qwik build","start":"vite --open --mode ssr"}}"#,
        )]);
        assert_eq!(detection.framework.as_deref(), Some("Qwik"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);

        let (detection, plan) = node_plan(&[(
            "package.json",
            r#"{"name":"qwik-node","devDependencies":{"@builder.io/qwik":"1.0.0"},"scripts":{"build":"qwik build","build.server":"vite build -c adapters/node/vite.config.ts","serve":"node dist/server/entry.mjs"}}"#,
        )]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "serve"]);
    }

    #[test]
    fn bun_uses_framework_build_mode_and_shared_output_layouts() {
        // Next.js is a server framework by default, but output: export makes it
        // static; the old Bun heuristic would have kept it as a server.
        let (detection, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-next-static","dependencies":{"next":"16.4.6"},"scripts":{"build":"next build","start":"next start"}}"#,
            ),
            ("next.config.mjs", "export default { output: 'export' };\n"),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Next.js"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert!(detection
            .evidence
            .iter()
            .any(|line| line.contains("framework build mode: static")));
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["out".to_string()]);
        let build = build_stage(&plan);
        assert_eq!(build.commands[0].argv, vec!["bun", "run", "build"]);
        assert!(build.outputs.contains(&"out".to_string()));

        // Astro defaults to static, but output: server must use the server runtime.
        let (detection, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-astro-server","dependencies":{"astro":"5.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ output: 'server' });\n",
            ),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Astro"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["bun", "dist/server/entry.mjs"]);
        assert!(build_stage(&plan).outputs.contains(&"dist".to_string()));

        // A Vite SSR start script switches the mode through the shared resolver.
        let (detection, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-vite-server","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build","start":"node server.js"}}"#,
            ),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Vite"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["bun", "run", "start"]);

        // Remix SPA mode produces only the client bundle.
        let (detection, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-remix-spa","dependencies":{"@remix-run/node":"*","@remix-run/react":"*"},"devDependencies":{"@remix-run/dev":"*","vite":"5.4.11"},"scripts":{"build":"remix vite:build","start":"remix-serve ./build/server/index.js"}}"#,
            ),
            (
                "vite.config.ts",
                "import { vitePlugin as remix } from '@remix-run/dev';\nexport default { plugins: [remix({ ssr: false })] };\n",
            ),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.artifact.include, vec!["build/client".to_string()]);
        assert!(build_stage(&plan)
            .outputs
            .contains(&"build/client".to_string()));
    }

    #[test]
    fn deno_uses_framework_build_mode_and_shared_output_layouts() {
        let (detection, plan) = deno_plan(&[
            (
                "package.json",
                r#"{"name":"deno-next-static","dependencies":{"next":"16.4.6"}}"#,
            ),
            (
                "deno.json",
                r#"{"tasks":{"build":"deno run -A npm:next build","start":"deno run -A npm:next start"}}"#,
            ),
            ("next.config.mjs", "export default { output: 'export' };\n"),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Next.js"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert!(detection
            .evidence
            .iter()
            .any(|line| line.contains("framework build mode: static")));
        assert_eq!(plan.runtime_kind, RuntimeKind::StaticSite);
        assert!(plan.runtime.command.is_empty());
        assert_eq!(plan.artifact.include, vec!["out".to_string()]);
        assert_eq!(
            build_stage(&plan).commands[0].argv,
            vec!["deno", "task", "build"]
        );
        assert!(build_stage(&plan).outputs.contains(&"out".to_string()));

        let (detection, plan) = deno_plan(&[
            (
                "package.json",
                r#"{"name":"deno-astro-server","dependencies":{"astro":"5.0.0"}}"#,
            ),
            (
                "deno.json",
                r#"{"tasks":{"build":"deno run -A npm:astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ output: 'server' });\n",
            ),
        ]);
        assert_eq!(detection.framework.as_deref(), Some("Astro"));
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec![
                "deno",
                "run",
                "--allow-env",
                "--allow-net",
                "dist/server/entry.mjs"
            ]
        );
        assert!(build_stage(&plan).outputs.contains(&"dist".to_string()));
    }

    #[test]
    fn nuxt_legacy_static_uses_dist_and_modern_uses_output_public() {
        let nuxt2 = [
            (
                "package.json",
                r#"{"name":"nuxt2-static","dependencies":{"nuxt":"^2.15.8"},"scripts":{"build":"nuxt build","generate":"nuxt generate"}}"#,
            ),
            ("nuxt.config.js", "export default { ssr: false };\n"),
        ];
        let (detection, plan) = node_plan(&nuxt2);
        assert_eq!(detection.framework.as_deref(), Some("Nuxt"));
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);
        let build = build_stage(&plan);
        assert_eq!(build.commands[0].argv, vec!["npm", "run", "generate"]);
        assert!(build.outputs.contains(&"dist".to_string()));
        assert!(!build.outputs.contains(&".output/public".to_string()));

        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"nuxt2-target-static","dependencies":{"nuxt":"2.17.3"},"scripts":{"build":"nuxt build"}}"#,
            ),
            ("nuxt.config.ts", "export default { target: 'static' };\n"),
        ]);
        assert_eq!(detection.kind, RuntimeKind::StaticSite);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);

        for version in ["^3.15.0", "^4.0.0"] {
            let package = format!(
                r#"{{"name":"nuxt-modern","dependencies":{{"nuxt":"{version}"}},"scripts":{{"build":"nuxt build","generate":"nuxt generate"}}}}"#
            );
            let (detection, plan) = node_plan(&[
                ("package.json", package.as_str()),
                ("nuxt.config.ts", "export default { ssr: false };\n"),
            ]);
            assert_eq!(detection.kind, RuntimeKind::StaticSite, "{version}");
            assert_eq!(
                plan.artifact.include,
                vec![".output/public".to_string()],
                "{version}"
            );
        }

        let (_, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-nuxt2","dependencies":{"nuxt":"^2.15.8"},"scripts":{"build":"nuxt build","generate":"nuxt generate"}}"#,
            ),
            ("nuxt.config.js", "export default { ssr: false };\n"),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);
        assert_eq!(
            build_stage(&plan).commands[0].argv,
            vec!["bun", "run", "generate"]
        );

        let (_, plan) = deno_plan(&[
            (
                "package.json",
                r#"{"name":"deno-nuxt2","dependencies":{"nuxt":"^2.15.8"}}"#,
            ),
            (
                "deno.json",
                r#"{"tasks":{"build":"deno run -A npm:nuxt build","generate":"deno run -A npm:nuxt generate"}}"#,
            ),
            ("nuxt.config.js", "export default { ssr: false };\n"),
        ]);
        assert_eq!(plan.artifact.include, vec!["dist".to_string()]);
        assert_eq!(
            build_stage(&plan).commands[0].argv,
            vec!["deno", "task", "generate"]
        );
    }

    #[test]
    fn custom_framework_output_dirs_are_parsed() {
        // Vite build.outDir
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"vite-custom","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build"}}"#,
            ),
            ("index.html", "<div id=\"root\"></div>"),
            (
                "vite.config.ts",
                "export default { build: { outDir: 'site' } };\n",
            ),
        ]);
        assert_eq!(plan.artifact.include, vec!["site".to_string()]);
        assert!(build_stage(&plan).outputs.contains(&"site".to_string()));

        // Next distDir
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"next-custom-dist","dependencies":{"next":"16.4.6"},"scripts":{"build":"next build","start":"next start"}}"#,
            ),
            (
                "next.config.mjs",
                "export default { distDir: 'next-build' };\n",
            ),
        ]);
        assert!(plan
            .artifact
            .include
            .iter()
            .any(|path| path == "next-build"));
        assert!(build_stage(&plan)
            .outputs
            .contains(&"next-build".to_string()));

        // SvelteKit kit.outDir for static and server adapters.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"sk-custom-static","dependencies":{"@sveltejs/kit":"2.0.0"},"devDependencies":{"@sveltejs/adapter-static":"3.0.0"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "svelte.config.js",
                "import adapter from '@sveltejs/adapter-static';\nexport default { kit: { adapter: adapter(), outDir: 'public-build' } };\n",
            ),
        ]);
        assert_eq!(plan.artifact.include, vec!["public-build".to_string()]);
        assert!(build_stage(&plan)
            .outputs
            .contains(&"public-build".to_string()));

        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"sk-custom-server","dependencies":{"@sveltejs/kit":"2.0.0"},"devDependencies":{"@sveltejs/adapter-node":"5.0.0"},"scripts":{"build":"vite build"}}"#,
            ),
            (
                "svelte.config.js",
                "import adapter from '@sveltejs/adapter-node';\nexport default { kit: { adapter: adapter(), outDir: 'server-build' } };\n",
            ),
        ]);
        assert_eq!(plan.runtime.command, vec!["node", "server-build"]);
        assert!(plan
            .artifact
            .include
            .iter()
            .any(|path| path == "server-build"));

        // Astro outDir applies to both static and server layouts.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-custom","dependencies":{"astro":"5.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ outDir: 'site' });\n",
            ),
        ]);
        assert_eq!(plan.artifact.include, vec!["site".to_string()]);

        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"astro-custom-server","dependencies":{"astro":"5.0.0"},"scripts":{"build":"astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ output: 'server', outDir: 'site' });\n",
            ),
        ]);
        assert_eq!(plan.runtime.command, vec!["node", "site/server/entry.mjs"]);
        assert!(plan.artifact.include.iter().any(|path| path == "site"));

        // Angular outputPath and React Router buildDirectory.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-custom","dependencies":{"@angular/core":"20.0.0"},"scripts":{"build":"ng build"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":"build/app"}}}}}}"#,
            ),
        ]);
        assert_eq!(plan.artifact.include, vec!["build/app".to_string()]);
        assert!(build_stage(&plan)
            .outputs
            .contains(&"build/app".to_string()));

        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"rr-custom","dependencies":{"@react-router/node":"7.0.0","react-router":"7.0.0"},"devDependencies":{"@react-router/dev":"7.0.0","vite":"5.4.11"},"scripts":{"build":"react-router build","start":"react-router-serve ./build/server/index.js"}}"#,
            ),
            (
                "react-router.config.ts",
                "export default { ssr: false, buildDirectory: 'distribution' };\n",
            ),
        ]);
        assert_eq!(
            plan.artifact.include,
            vec!["distribution/client".to_string()]
        );
        assert!(build_stage(&plan)
            .outputs
            .contains(&"distribution/client".to_string()));

        // The same config parsing applies to the Bun and Deno providers.
        let (_, plan) = bun_plan(&[
            (
                "package.json",
                r#"{"name":"bun-vite-custom","devDependencies":{"vite":"5.4.11"},"scripts":{"build":"vite build"}}"#,
            ),
            ("index.html", "<div id=\"root\"></div>"),
            (
                "vite.config.ts",
                "export default { build: { outDir: 'site' } };\n",
            ),
            ("bun.lock", "{}"),
        ]);
        assert_eq!(plan.artifact.include, vec!["site".to_string()]);
        assert!(build_stage(&plan).outputs.contains(&"site".to_string()));

        let (_, plan) = deno_plan(&[
            (
                "package.json",
                r#"{"name":"deno-astro-custom","dependencies":{"astro":"5.0.0"}}"#,
            ),
            (
                "deno.json",
                r#"{"tasks":{"build":"deno run -A npm:astro build"}}"#,
            ),
            (
                "astro.config.mjs",
                "export default defineConfig({ outDir: 'site' });\n",
            ),
        ]);
        assert_eq!(plan.artifact.include, vec!["site".to_string()]);
        assert!(build_stage(&plan).outputs.contains(&"site".to_string()));
    }

    #[test]
    fn qwik_solidstart_and_angular_server_entry_conventions() {
        // Qwik: an explicit node entry in the serve script switches to server
        // mode and uses the configured vite outDir even when the path is not
        // the conventional `dist/server` path.
        let (detection, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"qwik-custom-entry","devDependencies":{"@builder.io/qwik":"1.0.0"},"scripts":{"build":"qwik build","serve":"node build/entry.mjs"}}"#,
            ),
            (
                "vite.config.ts",
                "export default { build: { outDir: 'build' } };\n",
            ),
        ]);
        assert_eq!(detection.kind, RuntimeKind::Server);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "serve"]);
        assert!(plan.artifact.include.iter().any(|path| path == "build"));
        assert!(build_stage(&plan).outputs.contains(&"build".to_string()));

        // Qwik Express adapter fallback entry.
        let (_, plan) = node_plan(&[(
            "package.json",
            r#"{"name":"qwik-express","devDependencies":{"@builder.io/qwik":"1.0.0"},"scripts":{"build":"qwik build","build.server":"vite build -c adapters/express/vite.config.ts"}}"#,
        )]);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec!["node", "dist/server/entry.express.mjs"]
        );

        // SolidStart: outDir in app.config.ts applies to the fallback server entry.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"solid-custom","dependencies":{"@solidjs/start":"1.0.0","solid-js":"1.9.0"},"scripts":{"build":"vinxi build"}}"#,
            ),
            (
                "app.config.ts",
                "import { defineConfig } from '@solidjs/start/config';\nexport default defineConfig({ outDir: 'build-output' });\n",
            ),
        ]);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec!["node", "build-output/server/index.mjs"]
        );
        assert!(plan
            .artifact
            .include
            .iter()
            .any(|path| path == "build-output"));
        assert!(build_stage(&plan)
            .outputs
            .contains(&"build-output".to_string()));

        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"solid-serve","dependencies":{"@solidjs/start":"1.0.0","solid-js":"1.9.0"},"scripts":{"build":"vinxi build","serve":"node build-output/server/index.mjs"}}"#,
            ),
            (
                "app.config.ts",
                "import { defineConfig } from '@solidjs/start/config';\nexport default defineConfig({ outDir: 'build-output' });\n",
            ),
        ]);
        assert_eq!(plan.runtime.command, vec!["npm", "run", "serve"]);

        // Angular: outputPath object with a custom server subdirectory.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-custom-ssr","dependencies":{"@angular/core":"20.0.0","@angular/ssr":"20.0.0"},"scripts":{"build":"ng build"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":{"base":"build/app","browser":"browser","server":"ssr"},"outputMode":"server"}}}}}}"#,
            ),
            ("server.ts", "export default {};\n"),
        ]);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec!["node", "build/app/ssr/server.mjs"]
        );
        assert!(plan.artifact.include.iter().any(|path| path == "build/app"));

        // Angular: a dedicated server target names the SSR output path.
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"angular-server-target","dependencies":{"@angular/core":"20.0.0","@angular/ssr":"20.0.0"},"scripts":{"build":"ng build"}}"#,
            ),
            (
                "angular.json",
                r#"{"projects":{"app":{"architect":{"build":{"options":{"outputPath":"dist/app","outputMode":"server"}},"server":{"builder":"@angular-devkit/build-angular:server","options":{"outputPath":"dist/app/server","main":"server.ts"}}}}}}"#,
            ),
            ("server.ts", "export default {};\n"),
        ]);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert_eq!(
            plan.runtime.command,
            vec!["node", "dist/app/server/server.mjs"]
        );
    }

    #[test]
    fn source_imports_module_matches_import_forms_only() {
        assert!(source_imports_module(
            "const { faker } = require('@faker-js/faker')\n",
            "@faker-js/faker"
        ));
        assert!(source_imports_module(
            "import locale from \"@faker-js/faker/locale/en\";\n",
            "@faker-js/faker"
        ));
        assert!(!source_imports_module(
            "console.log('@faker-js/faker')\n",
            "@faker-js/faker"
        ));
        assert!(!source_imports_module(
            "const mock = require('@faker-js/faker-mock');\n",
            "@faker-js/faker"
        ));
    }

    #[test]
    fn npm_prune_is_skipped_when_runtime_source_imports_a_dev_dependency() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"fastify-seeded","main":"index.js","dependencies":{"fastify":"^4.10.2","knex":"^2.3.0","sqlite3":"^5.1.2"},"devDependencies":{"@faker-js/faker":"^7.6.0","vite":"^5.0.0"},"scripts":{"start":"node ."}}"#,
            ),
            ("package-lock.json", r#"{"lockfileVersion":3}"#),
            (
                "index.js",
                "const fastify = require('fastify');\nfastify().listen({ port: 5000 });\n",
            ),
            (
                "knex/seeds/users.js",
                "const { faker } = require('@faker-js/faker');\nexports.seed = async () => faker.internet.email();\n",
            ),
            ("vite.config.js", "import { defineConfig } from 'vite';\nexport default defineConfig({});\n"),
        ]);
        assert_eq!(plan.runtime_kind, RuntimeKind::Server);
        assert!(
            !plan.stages.iter().any(|s| s.id == "finalize"),
            "runtime imports a devDependency, so npm prune must be skipped: {:?}",
            plan.stages.iter().map(|s| s.id.clone()).collect::<Vec<_>>()
        );
        assert!(plan.artifact.include.iter().any(|p| p == "node_modules"));
    }

    #[test]
    fn npm_prune_still_runs_when_dev_dependency_is_only_used_by_tests() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"fastify-tested","main":"index.js","dependencies":{"fastify":"^4.10.2"},"devDependencies":{"@faker-js/faker":"^7.6.0"},"scripts":{"start":"node ."}}"#,
            ),
            ("package-lock.json", r#"{"lockfileVersion":3}"#),
            (
                "index.js",
                "const fastify = require('fastify');\nfastify().listen({ port: 5000 });\n",
            ),
            (
                "test/users.test.js",
                "const { faker } = require('@faker-js/faker');\ntest('x', () => faker.internet.email());\n",
            ),
        ]);
        let finalize = plan
            .stages
            .iter()
            .find(|s| s.id == "finalize")
            .expect("devDependencies only used by tests can be pruned");
        assert!(finalize
            .commands
            .iter()
            .any(|c| c.argv.iter().any(|a| a == "--omit=dev")));
    }

    #[test]
    fn built_package_bin_is_used_as_runtime_entry() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"hono-cli","type":"module","bin":"./dist/cli.cjs","dependencies":{"hono":"^4.11.1","@hono/node-server":"^1.19.7"},"devDependencies":{"tsup":"^8.5.1"},"scripts":{"build":"tsup"}}"#,
            ),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            (
                "tsup.config.ts",
                "export default { entry: ['src/cli.ts'] };\n",
            ),
            (
                "src/cli.ts",
                "import { serve } from '@hono/node-server';\nserve({ fetch: () => new Response('ok') });\n",
            ),
            (
                "src/db/migrations/0000.sql",
                "create table t(id int);\n",
            ),
        ]);
        assert_eq!(plan.runtime.command, vec!["node", "dist/cli.cjs"]);
        // The source tree (migrations read at runtime) must stay in the artifact.
        assert!(plan.artifact.include.iter().any(|p| p == "."));
    }

    #[test]
    fn pnpm_install_state_files_are_excluded_from_artifacts() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"pnpm-app","dependencies":{"fastify":"^4.10.2"},"scripts":{"start":"node server.js"}}"#,
            ),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            (
                "server.js",
                "const fastify = require('fastify');\nfastify().listen({ port: 3000 });\n",
            ),
        ]);
        for excluded in [
            "node_modules/.modules.yaml",
            "node_modules/.pnpm-workspace-state-v1.json",
        ] {
            assert!(
                plan.artifact.exclude.iter().any(|p| p == excluded),
                "expected {excluded} in {:?}",
                plan.artifact.exclude
            );
        }
    }

    #[test]
    fn generated_pnpm_workspace_state_is_excluded_from_artifacts() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"hono-app","dependencies":{"hono":"^4.11.1"},"scripts":{"start":"node server.js"}}"#,
            ),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            ("server.js", "console.log('ok');\n"),
        ]);
        assert!(
            plan.artifact
                .exclude
                .iter()
                .any(|p| p == "pnpm-workspace.yaml"),
            "expected generated pnpm workspace state to be excluded: {:?}",
            plan.artifact.exclude
        );
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(!install.inputs.iter().any(|p| p == "pnpm-workspace.yaml"));
    }

    #[test]
    fn source_pnpm_workspace_file_is_kept_in_artifacts() {
        let (_, plan) = node_plan(&[
            (
                "package.json",
                r#"{"name":"hono-app","dependencies":{"hono":"^4.11.1"},"scripts":{"start":"node server.js"}}"#,
            ),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            ("pnpm-workspace.yaml", "packages:\n  - .\n"),
            ("server.js", "console.log('ok');\n"),
        ]);
        assert!(
            !plan
                .artifact
                .exclude
                .iter()
                .any(|p| p == "pnpm-workspace.yaml"),
            "a project-owned pnpm-workspace.yaml must not be excluded: {:?}",
            plan.artifact.exclude
        );
        assert!(plan.artifact.include.iter().any(|p| p == "."));
        let install = plan.stages.iter().find(|s| s.id == "install").unwrap();
        assert!(install.inputs.contains(&"pnpm-workspace.yaml".to_string()));
    }
}
