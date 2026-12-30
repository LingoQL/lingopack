use std::collections::BTreeMap;

use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::Result;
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
        ] {
            stage
                .environment
                .entry(format!("{prefix}{key}"))
                .or_insert_with(|| value.to_string());
        }
    }
}

fn package_manager(ctx: &RepoContext, root: &str, package: &Value) -> (&'static str, String) {
    if let Some(declared) = package.get("packageManager").and_then(Value::as_str) {
        if declared.starts_with("pnpm@") {
            return ("pnpm", format!("packageManager field: {declared}"));
        }
        if declared.starts_with("yarn@") {
            return ("yarn", format!("packageManager field: {declared}"));
        }
        if declared.starts_with("npm@") {
            return ("npm", format!("packageManager field: {declared}"));
        }
    }
    if ctx.has(root, "pnpm-lock.yaml") {
        return ("pnpm", "pnpm-lock.yaml".into());
    }
    if ctx.has(root, "yarn.lock") {
        return ("yarn", "yarn.lock".into());
    }
    if ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json") {
        return ("npm", "package-lock.json".into());
    }
    ("npm", "default".into())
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
    if has("next")
        || has_file(&[
            "next.config.js",
            "next.config.mjs",
            "next.config.ts",
            "next.config.cjs",
        ])
    {
        return Some(("Next.js", "server", "next"));
    }
    if has("nuxt") || has_file(&["nuxt.config.ts", "nuxt.config.js", "nuxt.config.mjs"]) {
        return Some(("Nuxt", "server", "nuxt"));
    }
    if has("@sveltejs/kit") || has_file(&["svelte.config.js", "svelte.config.ts"]) {
        return Some(("SvelteKit", "server", "sveltekit"));
    }
    if has("astro") || has_file(&["astro.config.mjs", "astro.config.ts", "astro.config.js"]) {
        return Some(("Astro", "static", "astro"));
    }
    if has("@remix-run/react")
        || has("@remix-run/node")
        || has("@remix-run/dev")
        || has_file(&["remix.config.js", "remix.config.ts"])
    {
        return Some(("Remix", "server", "remix"));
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
    if has("vite") || has_file(&["vite.config.ts", "vite.config.js", "vite.config.mjs"]) {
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

fn static_output_dir(framework: &str) -> &'static str {
    match framework {
        "Vite" | "Astro" | "Qwik" | "Ember" | "Angular" => "dist",
        "Gatsby" => "public",
        "Eleventy" => "_site",
        "SvelteKit" => "build",
        _ => "dist",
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
        "new Koa(",
        "Bun.serve(",
        "Deno.serve(",
        "http.listen(",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn is_static_framework(framework: Option<&str>) -> bool {
    matches!(
        framework,
        Some("Vite")
            | Some("Astro")
            | Some("Qwik")
            | Some("Gatsby")
            | Some("Ember")
            | Some("Eleventy")
            | Some("Angular")
            | Some("Vue")
            | Some("Svelte")
    )
}

fn next_exports_static(ctx: &RepoContext, root: &str) -> bool {
    for name in [
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "next.config.cjs",
    ] {
        if let Some(text) = ctx.read_at(root, name) {
            if text.contains("output") && text.contains("export") {
                return true;
            }
        }
    }
    false
}

fn sveltekit_adapter(ctx: &RepoContext, root: &str) -> &'static str {
    for name in ["svelte.config.js", "svelte.config.ts"] {
        if let Some(text) = ctx.read_at(root, name) {
            if text.contains("adapter-static") {
                return "static";
            }
            if text.contains("adapter-node") {
                return "node";
            }
        }
    }
    "node"
}

fn node_install_argv(pm: &str, ctx: &RepoContext, root: &str) -> Vec<String> {
    match pm {
        "pnpm" => {
            if ctx.has(root, "pnpm-lock.yaml") {
                vec![
                    "corepack".into(),
                    "pnpm".into(),
                    "install".into(),
                    "--frozen-lockfile".into(),
                ]
            } else {
                vec!["corepack".into(), "pnpm".into(), "install".into()]
            }
        }
        "yarn" => {
            if ctx.has(root, ".yarnrc.yml") {
                vec![
                    "corepack".into(),
                    "yarn".into(),
                    "install".into(),
                    "--immutable".into(),
                ]
            } else if ctx.has(root, "yarn.lock") {
                vec![
                    "corepack".into(),
                    "yarn".into(),
                    "install".into(),
                    "--frozen-lockfile".into(),
                ]
            } else {
                vec!["corepack".into(), "yarn".into(), "install".into()]
            }
        }
        _ => {
            if ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json") {
                vec![
                    "npm".into(),
                    "ci".into(),
                    "--no-audit".into(),
                    "--no-fund".into(),
                ]
            } else {
                vec![
                    "npm".into(),
                    "install".into(),
                    "--no-audit".into(),
                    "--no-fund".into(),
                ]
            }
        }
    }
}

fn pm_run_argv(pm: &str, script: &str) -> Vec<String> {
    node_pm_command(pm, "run")
        .into_iter()
        .chain(std::iter::once(script.to_string()))
        .collect()
}
fn pm_exec_argv(pm: &str, tool: &str, args: &[&str]) -> Vec<String> {
    node_pm_command(pm, "exec")
        .into_iter()
        .chain(std::iter::once(tool.to_string()))
        .chain(args.iter().map(|s| s.to_string()))
        .collect()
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
        let (pm, pm_evidence) = package_manager(ctx, root, &package);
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
        let static_export = framework.is_some_and(|(name, _, _)| name == "Next.js")
            && next_exports_static(ctx, root);
        let (kind, framework_name) = match framework {
            Some((name, "static", _)) => (RuntimeKind::StaticSite, Some(name)),
            Some(("Next.js", _, _)) if static_export => (RuntimeKind::StaticSite, Some("Next.js")),
            Some((name, _, _)) => (RuntimeKind::Server, Some(name)),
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
        if let Some(frame) = framework_name {
            detection.evidence.push(format!("framework: {frame}"));
            detection.framework = Some(frame.to_string());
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
        let workspace_wide = package.get("workspaces").is_some_and(|w| {
            w.as_array().is_some_and(|a| !a.is_empty())
                || w.as_object().is_some_and(|o| !o.is_empty())
        }) || ctx.has(root, "pnpm-workspace.yaml");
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
        let pm = detection.package_manager.as_deref().unwrap_or("npm");
        let framework = detection.framework.as_deref();
        let language = detection.language.as_str();
        let scripts = pkg_scripts(&package);
        let mut plan = base_plan(detection);
        plan.runtime_kind = detection.kind;
        plan.toolchains = vec![toolchain("node", &["node", pm], None)];
        plan.package_manager = Some(pm.into());
        plan.build_system = Some(framework.unwrap_or("node").into());

        // Host node_modules is excluded from the isolated source snapshot, so
        // declared dependencies always come from a fresh, policy-controlled
        // install stage instead of trusting a pre-existing host tree.
        let install_needed = pkg_has_any_deps(&package);
        let mut build_deps: Vec<String> = Vec::new();
        if install_needed {
            let argv = node_install_argv(pm, ctx, root);
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let node_modules = ctx.global(root, "node_modules");
            let mut stage = install_stage(
                "install",
                &format!("Install dependencies with {pm}"),
                &argv_refs,
                root,
            )
            .outputs(&[node_modules.as_str()])
            .cache_paths(&[node_modules.as_str()]);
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
            // Keep the Corepack package-manager download in the cacheable
            // install output. Runtime container images copy this directory so
            // `corepack pnpm run start` works as non-root and offline; without
            // it a warm cache-hit build has no Corepack cache in the workspace.
            if matches!(pm, "pnpm" | "yarn") {
                let corepack_cache = ".lingopack/home/.cache/node/corepack";
                stage = stage.cache_paths(&[node_modules.as_str(), corepack_cache]);
                plan.cache_paths.push(corepack_cache.into());
            }
            // Shared package-manager download caches. Only declare them when
            // the corresponding lockfile pins the dependency graph so a cache
            // from an unrelated resolution cannot be seeded into this build.
            let npm_lockfile =
                ctx.has(root, "package-lock.json") || ctx.has(root, "npm-shrinkwrap.json");
            let pnpm_lockfile = ctx.has(root, "pnpm-lock.yaml");
            let yarn_lockfile = ctx.has(root, "yarn.lock");
            let mut package_store_paths: Vec<&str> = Vec::new();
            if npm_lockfile {
                stage.environment.insert(
                    "npm_config_cache".into(),
                    "${WORKSPACE}/.lingopack/home/.npm".into(),
                );
                package_store_paths.push(".lingopack/home/.npm");
            }
            if pnpm_lockfile {
                let pnpm_store = "${WORKSPACE}/.lingopack/home/.cache/pnpm/store";
                stage
                    .environment
                    .insert("npm_config_store_dir".into(), pnpm_store.into());
                stage
                    .environment
                    .insert("pnpm_config_store_dir".into(), pnpm_store.into());
                package_store_paths.push(".lingopack/home/.cache/pnpm/store");
            }
            if yarn_lockfile {
                stage.environment.insert(
                    "YARN_CACHE_FOLDER".into(),
                    "${WORKSPACE}/.lingopack/home/.cache/yarn".into(),
                );
                package_store_paths.push(".lingopack/home/.cache/yarn");
            }
            if matches!(pm, "pnpm" | "yarn") && (npm_lockfile || pnpm_lockfile || yarn_lockfile) {
                package_store_paths.push(".lingopack/home/.cache/node/corepack");
            }
            if !package_store_paths.is_empty() {
                stage = stage.package_store_paths("node", &package_store_paths);
            }
            apply_node_network_defaults(&mut stage, pm);
            plan.stages.push(stage);
            plan.cache_paths.push(node_modules);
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
        let mut exclude_generic = vec![
            ctx.global(root, ".lingopack"),
            ctx.global(root, "lingopack-output"),
            ctx.global(root, "node_modules/.cache"),
            ctx.global(root, "node_modules/.vite"),
            ctx.global(root, ".turbo"),
            ctx.global(root, ".parcel-cache"),
            ctx.global(root, ".astro"),
            ctx.global(root, ".svelte-kit"),
            ctx.global(root, ".nuxt"),
        ];

        let has_install_output = install_needed || ctx.exists_on_disk(root, "node_modules");
        let mut framework_includes: Vec<String> = Vec::new();
        match framework {
            Some("Next.js") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "next", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if next_exports_static(ctx, root) {
                    runtime_kind = RuntimeKind::StaticSite;
                    static_root = Some(ctx.global(root, "out"));
                    framework_includes.push(ctx.global(root, "out"));
                    build_outputs.push(ctx.global(root, "out"));
                } else {
                    framework_includes.push(ctx.global(root, ".next"));
                    build_outputs.push(ctx.global(root, ".next"));
                    let start_argv = if scripts.contains_key("start") {
                        pm_run_argv(pm, "start")
                    } else {
                        pm_exec_argv(pm, "next", &["start"])
                    };
                    server_command = start_argv;
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("Nuxt") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "nuxt", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                framework_includes.push(ctx.global(root, ".output"));
                build_outputs.push(ctx.global(root, ".output"));
                server_command = vec!["node".into(), ".output/server/index.mjs".into()];
                runtime_kind = RuntimeKind::Server;
                cache_build = true;
            }
            Some("Astro") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "astro", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                static_root = Some(ctx.global(root, "dist"));
                build_outputs.push(ctx.global(root, "dist"));
                cache_build = true;
            }
            Some("SvelteKit") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "vite", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                if sveltekit_adapter(ctx, root) == "static" {
                    static_root = Some(ctx.global(root, "build"));
                    build_outputs.push(ctx.global(root, "build"));
                    runtime_kind = RuntimeKind::StaticSite;
                } else {
                    framework_includes.push(ctx.global(root, "build"));
                    build_outputs.push(ctx.global(root, "build"));
                    server_command = vec!["node".into(), "build".into()];
                    runtime_kind = RuntimeKind::Server;
                }
                cache_build = true;
            }
            Some("Remix") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "remix", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                framework_includes.push(ctx.global(root, "build"));
                build_outputs.push(ctx.global(root, "build"));
                server_command = if scripts.contains_key("start") {
                    pm_run_argv(pm, "start")
                } else {
                    vec![
                        "npx".into(),
                        "remix-serve".into(),
                        "./build/server/index.js".into(),
                    ]
                };
                runtime_kind = RuntimeKind::Server;
                cache_build = true;
            }
            Some("SolidStart") => {
                let build_argv = if scripts.contains_key("build") {
                    pm_run_argv(pm, "build")
                } else {
                    pm_exec_argv(pm, "vinxi", &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                framework_includes.push(ctx.global(root, ".output"));
                build_outputs.push(ctx.global(root, ".output"));
                server_command = if scripts.contains_key("start") {
                    pm_run_argv(pm, "start")
                } else {
                    vec!["node".into(), ".output/server/index.mjs".into()]
                };
                runtime_kind = RuntimeKind::Server;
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
                    pm_run_argv(pm, "build")
                } else if name == "Angular" {
                    vec!["npx".into(), "ng".into(), "build".into()]
                } else {
                    pm_exec_argv(pm, default_tool, &["build"])
                };
                let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                build_commands.push(CommandDraft::argv(refs));
                let out = static_output_dir(name);
                static_root = Some(ctx.global(root, out));
                build_outputs.push(ctx.global(root, out));
                cache_build = true;
                runtime_kind = RuntimeKind::StaticSite;
            }
            _ => {
                if let Some(script) = scripts.get("build") {
                    let _ = script;
                    let build_argv = pm_run_argv(pm, "build");
                    let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
                    build_commands.push(CommandDraft::argv(refs));
                    for candidate in ["dist", "build", "out", "public"] {
                        let path = ctx.global(root, candidate);
                        build_outputs.push(path.clone());
                    }
                    cache_build = true;
                } else if language == "TypeScript"
                    && (pkg_has_dep(&package, &["typescript"])
                        || ctx.exists_on_disk(root, "node_modules/typescript"))
                {
                    let argv = if ctx.has(root, "tsconfig.json") {
                        pm_exec_argv(pm, "tsc", &["-p", "tsconfig.json"])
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
                        let mut argv = pm_exec_argv(pm, "tsc", &[]);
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
                (pm_run_argv(pm, "start"), RuntimeKind::Server)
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
                (pm_run_argv(pm, "start"), RuntimeKind::Server)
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
            if framework.is_some() {
                // Framework builds emit only their runtime files plus package metadata/dependencies.
                artifact.include = framework_includes.clone();
                artifact.include.push(ctx.global(root, "package.json"));
                if !matches!(framework, Some("Next.js")) || !next_exports_static(ctx, root) {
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
                ] {
                    if ctx.has(root, cfg) {
                        artifact.include.push(ctx.global(root, cfg));
                    }
                }
                if has_install_output {
                    artifact.include.push(ctx.global(root, "node_modules"));
                }
                artifact.include.retain(|p| {
                    ctx.exists_on_disk(root, p.strip_prefix(&format!("{root}/")).unwrap_or(p))
                        || p == &ctx.global(root, "package.json")
                        || p.ends_with("/node_modules")
                        || p == "node_modules"
                        || build_outputs.contains(p)
                        || framework_includes.contains(p)
                });
                artifact.exclude = vec![
                    ctx.global(root, ".next/cache"),
                    ctx.global(root, "node_modules/.cache"),
                    ctx.global(root, "node_modules/.vite"),
                    ctx.global(root, ".turbo"),
                    ctx.global(root, ".parcel-cache"),
                    ctx.global(root, ".astro"),
                    ctx.global(root, ".svelte-kit"),
                    ctx.global(root, ".nuxt"),
                ];
            } else {
                artifact.include = vec![global_root.clone()];
                // Dependency directories are pruned from generic payloads as
                // "heavy", so explicitly include node_modules for runnable
                // Node apps; otherwise the artifact cannot require() packages.
                if install_needed
                    || detection
                        .metadata
                        .get("has_install_output")
                        .map(String::as_str)
                        == Some("true")
                    || ctx.exists_on_disk(root, "node_modules")
                {
                    artifact.include.push(ctx.global(root, "node_modules"));
                }
                artifact.exclude = std::mem::take(&mut exclude_generic);
            }
        }
        plan.runtime_kind = runtime_kind;
        let first_artifact_include = artifact.include.first().cloned();
        plan.artifact = artifact;
        plan.artifact.exclude.retain(|p| !p.is_empty());

        // Finalize stage: prune development dependencies for npm when production dependencies exist.
        let mut has_finalize = false;
        if install_needed && pm == "npm" && pkg_has_runtime_deps(&package) {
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
        let mut build_stage_draft = StageDraft::new("build", StageKind::Build, build_commands)
            .with_desc("Build the Node.js application");
        build_stage_draft.working_directory = root.into();
        build_stage_draft.inputs = vec![input];
        build_stage_draft
            .environment
            .insert("CI".into(), "true".into());
        apply_node_network_defaults(&mut build_stage_draft, pm);
        if matches!(pm, "pnpm" | "yarn") {
            build_stage_draft
                .environment
                .insert("COREPACK_ENABLE_DOWNLOAD_PROMPT".into(), "0".into());
            // Corepack may need to fetch the package manager on first use.
            build_stage_draft = build_stage_draft.with_network(StageNetwork::Registries);
        }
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
            ];
            if framework == Some("Next.js") {
                // The compiled `.next` output itself remains owned by the
                // full stage cache; only the filesystem build cache is
                // preserved across source edits.
                incremental.push(ctx.global(root, ".next/cache"));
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
        let (kind, framework_name) = match framework {
            Some((name, "static", _)) => (RuntimeKind::StaticSite, Some(name)),
            Some((name, _, _)) => (RuntimeKind::Server, Some(name)),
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
                ctx.global(root, ".turbo"),
                ctx.global(root, ".parcel-cache"),
                ctx.global(root, ".astro"),
                ctx.global(root, ".svelte-kit"),
                ctx.global(root, ".nuxt"),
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
        let mut build_outputs: Vec<String> = Vec::new();
        let build_argv: Vec<String> =
            if let Some(static_name) = framework.filter(|f| is_static_framework(Some(f))) {
                kind = RuntimeKind::StaticSite;
                let out = match static_name {
                    "Gatsby" => "public",
                    "Eleventy" => "_site",
                    "Astro" | "Vite" | "Qwik" | "Ember" | "Angular" | "Vue" | "Svelte" => "dist",
                    _ => "dist",
                };
                let path = ctx.global(root, out);
                build_outputs.push(path.clone());
                runtime_workdir = path.clone();
                artifact.include = vec![path];
                artifact.exclude.clear();
                if scripts.contains_key("build") {
                    pm_run_argv("bun", "build")
                } else {
                    vec!["bunx".into(), "vite".into(), "build".into()]
                }
            } else if scripts.contains_key("build") {
                pm_run_argv("bun", "build")
            } else {
                vec!["true".into()]
            };
        let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
        let mut build_stage =
            StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(refs)])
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
            ];
            plan.cache_paths.extend(build_outputs);
        } else {
            build_stage.cache.enabled = false;
        }
        plan.stages.push(build_stage);
        let runtime_command: Vec<String> = if kind == RuntimeKind::StaticSite {
            Vec::new()
        } else if scripts.contains_key("start") {
            kind = RuntimeKind::Server;
            pm_run_argv("bun", "start")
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
        let package_deno = ctx
            .package_json(root)
            .and_then(|p| {
                p.get("packageManager")
                    .and_then(Value::as_str)
                    .map(|s| s.starts_with("deno@"))
            })
            .unwrap_or(false);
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
        detection.package_manager = Some("deno".into());
        detection.toolchains = vec!["deno".into()];
        detection.build_system = Some("deno".into());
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
        let entry = detection.metadata.get("entry").cloned();
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("deno", &["deno"], None)];
        plan.package_manager = Some("deno".into());
        plan.build_system = Some("deno".into());
        let global_root = ctx.global(root, ".");
        let mut deps = Vec::new();
        let deno_cache = ".lingopack/home/.cache/deno";
        if ctx.has(root, "deno.lock") {
            let node_modules = ctx.global(root, "node_modules");
            let mut stage = install_stage(
                "install",
                "Install locked Deno dependencies",
                &["deno", "install", "--frozen"],
                root,
            )
            .outputs(&[node_modules.as_str()])
            .cache_paths(&[node_modules.as_str()]);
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
        let build_argv: Vec<String> = if tasks.contains_key("build") {
            vec!["deno".into(), "task".into(), "build".into()]
        } else if let Some(entry) = &entry {
            vec!["deno".into(), "check".into(), entry.clone()]
        } else {
            vec!["deno".into(), "cache".into()]
        };
        let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
        let mut build_stage =
            StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(refs)])
                .with_desc("Check/build the Deno application")
                .in_dir(root);
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        build_stage.cache.enabled = false;
        build_stage
            .environment
            .insert("DENO_DIR".into(), format!("${{WORKSPACE}}/{deno_cache}"));
        if ctx.has(root, "deno.lock") {
            build_stage = build_stage.package_store_paths("deno", &[deno_cache]);
        }
        plan.stages.push(build_stage);
        let kind = detection.kind;
        let runtime_command: Vec<String> = if kind == RuntimeKind::StaticSite {
            Vec::new()
        } else if tasks.contains_key("start") {
            vec!["deno".into(), "task".into(), "start".into()]
        } else if let Some(entry) = &entry {
            vec![
                "deno".into(),
                "run".into(),
                "--allow-env".into(),
                "--allow-net".into(),
                entry.clone(),
            ]
        } else {
            Vec::new()
        };
        let cmd_refs: Vec<&str> = runtime_command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &cmd_refs, &global_root);
        if matches!(kind, RuntimeKind::Server | RuntimeKind::Api) {
            plan.runtime.required_env.push(env_optional(
                "PORT",
                Some("8000"),
                "TCP port the application should listen on",
            ));
        }
        plan.runtime_kind = kind;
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
        assert!(store.contains(&".lingopack/home/.cache/node/corepack".to_string()));
        assert!(install.environment.contains_key("pnpm_config_store_dir"));

        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let incremental = &build.cache.incremental_paths;
        assert!(incremental.iter().any(|p| p == ".next/cache"));
        assert!(incremental.iter().any(|p| p == "node_modules/.cache"));
        assert!(plan.artifact.exclude.iter().any(|p| p == ".next/cache"));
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
    }
}
