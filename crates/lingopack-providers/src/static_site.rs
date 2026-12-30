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

pub struct StaticProvider;

impl Provider for StaticProvider {
    fn id(&self) -> &'static str {
        "static"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["HTML", "CSS", "JavaScript", "Staticfile", "Hugo", "Jekyll"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let primary = [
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
            "Package.swift",
            "build.zig",
            "pubspec.yaml",
            "shard.yml",
            "build.sbt",
            "deno.json",
            "deno.jsonc",
        ];
        if primary.iter().any(|m| ctx.has(root, m)) {
            return Vec::new();
        }
        let files = ctx.rel_files(root);
        let has_layouts = files.iter().any(|f| {
            f.starts_with("layouts/") || f.starts_with("content/") || f.starts_with("themes/")
        });
        let hugo_config = ctx.first_existing(
            root,
            &[
                "hugo.toml",
                "hugo.yaml",
                "hugo.yml",
                "config.toml",
                "config.yaml",
            ],
        );
        if let Some(config) = &hugo_config {
            if has_layouts
                || files
                    .iter()
                    .any(|f| f == "config/_default/hugo.toml" || f.starts_with("content/"))
            {
                let mut detection = new_detection(
                    "static",
                    "Hugo",
                    "static",
                    root,
                    0.94,
                    &[
                        &format!("config: {config}"),
                        "Hugo layouts/content/theme directories present",
                    ],
                );
                detection.framework = Some("Hugo".into());
                detection.build_system = Some("hugo".into());
                detection.kind = RuntimeKind::StaticSite;
                detection.toolchains = vec!["hugo".into()];
                detection.metadata.insert("mode".into(), "hugo".into());
                detection.metadata.insert("config".into(), config.clone());
                detection
                    .metadata
                    .insert("static_root".into(), ".lingopack/out".into());
                return vec![detection];
            }
        }
        let jekyll_config = ctx.has(root, "_config.yml") || ctx.has(root, "_config.yaml");
        let gemfile_mentions_jekyll = ctx
            .read_at(root, "Gemfile")
            .is_some_and(|t| t.contains("jekyll"));
        let jekyll_content = files.iter().any(|f| {
            f.starts_with("_posts/") || f.starts_with("_layouts/") || f.starts_with("_includes/")
        });
        if jekyll_config && (gemfile_mentions_jekyll || jekyll_content) {
            let mut detection = new_detection(
                "static",
                "Jekyll",
                "static",
                root,
                0.94,
                &["Jekyll _config.yml with site content/Gemfile evidence"],
            );
            detection.framework = Some("Jekyll".into());
            detection.build_system = Some("jekyll".into());
            detection.kind = RuntimeKind::StaticSite;
            detection.toolchains = vec!["ruby".into()];
            detection.metadata.insert("mode".into(), "jekyll".into());
            detection
                .metadata
                .insert("static_root".into(), ".lingopack/out".into());
            if gemfile_mentions_jekyll {
                detection
                    .metadata
                    .insert("has_gemfile".into(), "true".into());
            }
            return vec![detection];
        }
        let has_staticfile = ctx.has(root, "Staticfile");
        let has_root_index = ctx.has(root, "index.html");
        let has_public_index = ctx.has(root, "public/index.html");
        let has_dist_index = ctx.has(root, "dist/index.html");
        if has_staticfile || has_root_index || has_public_index || has_dist_index {
            let static_root = if has_public_index {
                "public"
            } else if has_root_index {
                "."
            } else if has_dist_index {
                "dist"
            } else {
                "."
            };
            let mut evidence = Vec::new();
            if has_staticfile {
                evidence.push("Staticfile".to_string());
            }
            if has_root_index {
                evidence.push("index.html at project root".to_string());
            }
            if has_public_index {
                evidence.push("public/index.html".to_string());
            }
            if has_dist_index {
                evidence.push("dist/index.html".to_string());
            }
            let language = if has_staticfile { "Staticfile" } else { "HTML" };
            let mut detection = new_detection(
                "static",
                language,
                "static",
                root,
                0.93,
                &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            detection.kind = RuntimeKind::StaticSite;
            detection.metadata.insert("mode".into(), "html".into());
            detection
                .metadata
                .insert("static_root".into(), static_root.into());
            detection.framework = has_staticfile.then(|| "Staticfile".into());
            return vec![detection];
        }
        // CSS/JavaScript-only static assets are treated as a static site when no other ecosystem owns the directory.
        let css = ctx.files_with_extensions(root, &["css"]);
        let js = ctx.files_with_extensions(root, &["js", "mjs"]);
        if !css.is_empty() || !js.is_empty() {
            let mut evidence = Vec::new();
            if !css.is_empty() {
                evidence.push(format!("{} CSS file(s)", css.len()));
            }
            if !js.is_empty() {
                evidence.push(format!("{} JavaScript file(s)", js.len()));
            }
            let mut detection = new_detection(
                "static",
                if css.is_empty() { "JavaScript" } else { "CSS" },
                "static",
                root,
                0.68,
                &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            detection.kind = RuntimeKind::StaticSite;
            detection.metadata.insert("mode".into(), "html".into());
            detection.metadata.insert("static_root".into(), ".".into());
            return vec![detection];
        }
        Vec::new()
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mode = detection
            .metadata
            .get("mode")
            .map(String::as_str)
            .unwrap_or("html");
        let static_root_rel = detection
            .metadata
            .get("static_root")
            .cloned()
            .unwrap_or_else(|| ".".into());
        let mut plan = base_plan(detection);
        plan.runtime_kind = RuntimeKind::StaticSite;
        if mode == "hugo" {
            plan.toolchains = vec![toolchain("hugo", &["hugo"], None)];
            plan.build_system = Some("hugo".into());
            let out_rel = ".lingopack/out";
            let out = ctx.global(root, out_rel);
            let cache = ctx.global(root, ".lingopack/hugo-cache");
            let modcache = ctx.global(root, ".lingopack/hugo-modcache");
            let mut build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv([
                    "hugo",
                    "--minify",
                    "--destination",
                    out_rel,
                ])],
            )
            .with_desc("Generate the static Hugo site")
            .in_dir(root)
            .outputs(&[out.as_str()])
            .cache_paths(&[out.as_str(), cache.as_str()])
            .incremental_cache_paths(&[cache.as_str()])
            .env("HUGO_CACHEDIR", &format!("${{WORKSPACE}}/{cache}"));
            let config_path = detection
                .metadata
                .get("config")
                .cloned()
                .unwrap_or_else(|| "hugo.toml".into());
            let hugo_config = ctx.read_at(root, &config_path).unwrap_or_default()
                + &ctx.read_at(root, "config.toml").unwrap_or_default()
                + &ctx
                    .read_at(root, "config/_default/hugo.toml")
                    .unwrap_or_default();
            if hugo_config.contains("[module") || hugo_config.contains("module.") {
                build = build
                    .with_network(lingopack_core::model::StageNetwork::Registries)
                    .outputs(&[out.as_str(), cache.as_str(), modcache.as_str()])
                    .cache_paths(&[out.as_str(), cache.as_str(), modcache.as_str()])
                    .incremental_cache_paths(&[cache.as_str(), modcache.as_str()])
                    .env("GOMODCACHE", &format!("${{WORKSPACE}}/{modcache}"))
                    .package_store_paths("go", &[modcache.as_str()]);
                plan.cache_paths.push(modcache);
            }
            build.inputs = vec![global_root.clone()];
            plan.stages.push(build);
            plan.cache_paths.push(out.clone());
            plan.cache_paths.push(cache);
            plan.artifact = ArtifactDraft {
                include: vec![out.clone()],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::StaticSite, &[], &out);
            plan.output_directory = Some(out);
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        if mode == "jekyll" {
            let has_gemfile = detection.metadata.contains_key("has_gemfile");
            let out = ctx.global(root, ".lingopack/out");
            let mut deps = Vec::new();
            if has_gemfile {
                plan.toolchains = vec![toolchain("ruby", &["ruby", "bundle", "jekyll"], None)];
                let bundle_dir = ctx.global(root, ".lingopack/bundle");
                let bundle_cache = ctx.global(root, ".lingopack/bundler-cache");
                let mut install = StageDraft::new(
                    "install",
                    StageKind::Install,
                    vec![CommandDraft::argv(["bundle", "install", "--deployment"])],
                )
                .with_desc("Install Jekyll gems into the workspace")
                .in_dir(root)
                .with_network(lingopack_core::model::StageNetwork::Registries)
                .outputs(&[bundle_dir.as_str(), bundle_cache.as_str()])
                .cache_paths(&[bundle_dir.as_str(), bundle_cache.as_str()])
                .env("BUNDLE_PATH", &format!("${{WORKSPACE}}/{bundle_dir}"))
                .env(
                    "BUNDLE_USER_CACHE",
                    &format!("${{WORKSPACE}}/{bundle_cache}"),
                )
                .env("BUNDLE_JOBS", "4")
                .env("BUNDLE_FROZEN", "true");
                install.inputs = manifest_inputs(
                    ctx,
                    root,
                    &["Gemfile", "Gemfile.lock", "_config.yml", "_config.yaml"],
                );
                install = install.package_store_paths("bundler", &[bundle_cache.as_str()]);
                plan.stages.push(install);
                plan.cache_paths.push(bundle_dir);
                plan.cache_paths.push(bundle_cache);
                deps.push("install".into());
            } else {
                plan.toolchains = vec![toolchain("jekyll", &["jekyll"], None)];
            }
            let jekyll = if has_gemfile { "bundle" } else { "jekyll" };
            let argv: Vec<&str> = if has_gemfile {
                vec!["bundle", "exec", "jekyll", "build", "-d", ".lingopack/out"]
            } else {
                vec!["jekyll", "build", "-d", ".lingopack/out"]
            };
            let mut build =
                StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(argv)])
                    .with_desc("Generate the static Jekyll site")
                    .in_dir(root)
                    .outputs(&[out.as_str()])
                    .cache_paths(&[out.as_str()])
                    .incremental_cache_paths(&[ctx.global(root, ".jekyll-cache").as_str()]);
            if has_gemfile {
                build = build.env(
                    "BUNDLE_PATH",
                    &format!("${{WORKSPACE}}/{}", ctx.global(root, ".lingopack/bundle")),
                );
            }
            build.inputs = vec![global_root.clone()];
            build.depends_on = deps;
            let _ = jekyll;
            plan.stages.push(build);
            plan.cache_paths.push(out.clone());
            plan.artifact = ArtifactDraft {
                include: vec![out.clone()],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::StaticSite, &[], &out);
            plan.output_directory = Some(out);
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        let build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(["true"])],
        )
        .with_desc("Static application: no compilation step required")
        .in_dir(root);
        let mut build = build;
        build.inputs = vec![global_root.clone()];
        plan.stages.push(build);
        let runtime_dir = ctx.global(root, &static_root_rel);
        let mut artifact = ArtifactDraft {
            include: vec![runtime_dir.clone()],
            exclude: Vec::new(),
            auto_discover: false,
        };
        if static_root_rel == "." {
            artifact.exclude = vec![
                ctx.global(root, ".lingopack"),
                ctx.global(root, "lingopack-output"),
                ctx.global(root, "node_modules"),
                ctx.global(root, "target"),
                ctx.global(root, "lingopack.toml"),
                root_glob(root, "**/__pycache__"),
            ];
            artifact.exclude.retain(|p| !p.is_empty());
        }
        plan.artifact = artifact;
        plan.runtime = runtime_draft(RuntimeKind::StaticSite, &[], &runtime_dir);
        plan.output_directory = Some(runtime_dir);
        Ok(plan)
    }
}
