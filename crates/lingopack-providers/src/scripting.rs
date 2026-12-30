use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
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

pub struct RubyProvider;

impl Provider for RubyProvider {
    fn id(&self) -> &'static str {
        "ruby"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Ruby"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let gemfile = ctx.has(root, "Gemfile");
        let gemspec = ctx.rel_files(root).iter().any(|f| f.ends_with(".gemspec"));
        let has_rack = ctx.has(root, "config.ru");
        let files = ctx.files_with_extensions(root, &["rb", "rake"]);
        if !gemfile && !gemspec && !has_rack && files.is_empty() {
            return Vec::new();
        }
        let other = [
            "package.json",
            "Cargo.toml",
            "go.mod",
            "pyproject.toml",
            "requirements.txt",
            "pom.xml",
            "build.gradle",
            "composer.json",
            "mix.exs",
            "gleam.toml",
            "Package.swift",
            "build.zig",
            "pubspec.yaml",
            "shard.yml",
        ];
        if !gemfile && !has_rack && !gemspec && other.iter().any(|m| ctx.has(root, m)) {
            return Vec::new();
        }
        let gemfile_text = ctx.read_at(root, "Gemfile").unwrap_or_default();
        let mut evidence = Vec::new();
        if gemfile {
            evidence.push("Gemfile".to_string());
        }
        if ctx.has(root, "Gemfile.lock") {
            evidence.push("Gemfile.lock".into());
        }
        if has_rack {
            evidence.push("config.ru".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Ruby source file(s)", files.len()));
        }
        let rails = gemfile_text
            .lines()
            .any(|l| l.trim_start().starts_with("gem ") && l.contains("rails"))
            || ctx.has(root, "config/application.rb");
        let sinatra = gemfile_text.contains("sinatra")
            || files
                .iter()
                .filter_map(|f| ctx.read_at(root, f))
                .any(|t| t.contains("Sinatra"));
        let entry = ctx
            .first_existing(
                root,
                &[
                    "config.ru",
                    "app.rb",
                    "main.rb",
                    "server.rb",
                    "src/app.rb",
                    "src/main.rb",
                ],
            )
            .or_else(|| {
                files
                    .iter()
                    .find(|f| f.ends_with(".rb") && !f.contains('/'))
                    .cloned()
            });
        let has_gem_decl = gemfile_text
            .lines()
            .map(str::trim)
            .any(|l| l.starts_with("gem ") || l.starts_with("gem("));
        let has_deps = gemfile && (ctx.has(root, "Gemfile.lock") || has_gem_decl);
        let kind = if rails
            || has_rack
            || sinatra
            || gemfile_text.contains("puma")
            || gemfile_text.contains("unicorn")
            || gemfile_text.contains("rack")
        {
            RuntimeKind::Server
        } else if entry.is_some() {
            RuntimeKind::Cli
        } else {
            RuntimeKind::Library
        };
        let mut detection = new_detection(
            "ruby",
            "Ruby",
            "ruby",
            root,
            if gemfile { 0.96 } else { 0.78 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = gemfile.then(|| "bundler".into());
        detection.build_system = Some(if gemfile { "bundler" } else { "ruby" }.into());
        detection.toolchains = vec!["ruby".into()];
        detection.kind = kind;
        detection.metadata.insert(
            "has_gemfile".into(),
            if gemfile {
                "true".into()
            } else {
                "false".into()
            },
        );
        detection.metadata.insert(
            "has_dependencies".into(),
            if has_deps {
                "true".into()
            } else {
                "false".into()
            },
        );
        if rails {
            detection.metadata.insert("rails".into(), "true".into());
        }
        if has_rack {
            detection.metadata.insert("rack".into(), "true".into());
        }
        if let Some(entry) = entry {
            detection.metadata.insert("entry".into(), entry);
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let has_gemfile = detection
            .metadata
            .get("has_gemfile")
            .is_some_and(|v| v == "true");
        let has_deps = detection
            .metadata
            .get("has_dependencies")
            .is_some_and(|v| v == "true");
        let entry = detection.metadata.get("entry").cloned();
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("ruby", &["ruby", "bundle"], None)];
        plan.package_manager = has_gemfile.then(|| "bundler".into());
        plan.build_system = Some(if has_gemfile { "bundler" } else { "ruby" }.into());
        let mut deps = Vec::new();
        if has_gemfile && has_deps {
            let bundle_dir = ctx.global(root, ".lingopack/bundle");
            let bundle_cache = ctx.global(root, ".lingopack/bundler-cache");
            let mut install = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv(["bundle", "install"])],
            )
            .with_desc("Install Ruby gems into the workspace")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[bundle_dir.as_str(), bundle_cache.as_str()])
            .cache_paths(&[bundle_dir.as_str(), bundle_cache.as_str()])
            .env("BUNDLE_PATH", &format!("${{WORKSPACE}}/{bundle_dir}"))
            .env(
                "BUNDLE_USER_CACHE",
                &format!("${{WORKSPACE}}/{bundle_cache}"),
            )
            .env("BUNDLE_JOBS", "4");
            install.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "Gemfile",
                    "Gemfile.lock",
                    ".bundle/config",
                    "*.gemspec",
                    "**/*.gemspec",
                ],
            );
            install = install.package_store_paths("bundler", &[bundle_cache.as_str()]);
            plan.stages.push(install);
            plan.cache_paths.push(bundle_dir);
            plan.cache_paths.push(bundle_cache);
            deps.push("install".into());
        }
        let check_target = entry.clone().unwrap_or_else(|| "config.ru".into());
        let mut build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(["ruby", "-c", check_target.as_str()])],
        )
        .with_desc("Validate Ruby syntax")
        .in_dir(root)
        .env(
            "BUNDLE_PATH",
            &format!("${{WORKSPACE}}/{}", ctx.global(root, ".lingopack/bundle")),
        );
        build.inputs = vec![global_root.clone()];
        build.depends_on = deps;
        plan.stages.push(build);
        let kind = detection.kind;
        let use_bundle = has_gemfile && has_deps;
        let mut runtime_command: Vec<String> = Vec::new();
        if kind == RuntimeKind::Library {
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
        } else if detection.metadata.contains_key("rails") {
            let script = if use_bundle {
                "exec bundle exec rails server -b 0.0.0.0 -p ${PORT:-3000}"
            } else {
                "exec rails server -b 0.0.0.0 -p ${PORT:-3000}"
            };
            runtime_command = vec!["/bin/sh".into(), "-c".into(), script.into()];
            plan.runtime = runtime_draft(
                RuntimeKind::Server,
                &runtime_command
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                &global_root,
            );
        } else if detection.metadata.contains_key("rack") {
            let script = if use_bundle {
                "exec bundle exec rackup -o 0.0.0.0 -p ${PORT:-3000}"
            } else {
                "exec rackup -o 0.0.0.0 -p ${PORT:-3000}"
            };
            runtime_command = vec!["/bin/sh".into(), "-c".into(), script.into()];
            plan.runtime = runtime_draft(
                RuntimeKind::Server,
                &runtime_command
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                &global_root,
            );
        } else if let Some(entry) = &entry {
            if use_bundle {
                runtime_command.extend(["bundle".into(), "exec".into()]);
            }
            runtime_command.extend(["ruby".into(), entry.clone()]);
            plan.runtime = runtime_draft(
                kind,
                &runtime_command
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                &global_root,
            );
        } else {
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
        }
        if matches!(kind, RuntimeKind::Server | RuntimeKind::Api) {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("3000"),
                    "TCP port the application should listen on",
                ));
        }
        if use_bundle {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "BUNDLE_PATH",
                    Some(".lingopack/bundle"),
                    "Bundled gem location",
                ));
        }
        plan.runtime_kind = kind;
        plan.artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: vec![
                ctx.global(root, ".lingopack/cache"),
                ctx.global(root, "lingopack-output"),
                root_glob(root, "**/__pycache__"),
            ],
            auto_discover: false,
        };
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct PhpProvider;

impl Provider for PhpProvider {
    fn id(&self) -> &'static str {
        "php"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["PHP"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let composer = ctx.has(root, "composer.json");
        let files = ctx.files_with_extensions(root, &["php"]);
        if !composer && files.is_empty() {
            return Vec::new();
        }
        let primary = [
            "package.json",
            "Cargo.toml",
            "go.mod",
            "pyproject.toml",
            "requirements.txt",
            "pom.xml",
            "build.gradle",
            "Gemfile",
            "mix.exs",
            "gleam.toml",
            "Package.swift",
            "build.zig",
            "pubspec.yaml",
            "shard.yml",
        ];
        if !composer && primary.iter().any(|m| ctx.has(root, m)) {
            return Vec::new();
        }
        let has_public = ctx.has(root, "public/index.php");
        let has_index = ctx.has(root, "index.php");
        let has_artisan = ctx.has(root, "artisan");
        let has_composer_deps = composer
            && ctx
                .read_json(root, "composer.json")
                .and_then(|v| {
                    v.get("require")
                        .and_then(|r| r.as_object())
                        .map(|o| !o.is_empty())
                })
                .unwrap_or(false);
        let has_deps = has_composer_deps || ctx.has(root, "composer.lock");
        let entry = if has_public {
            Some("public/index.php".to_string())
        } else if has_artisan {
            Some("artisan".to_string())
        } else if has_index {
            Some("index.php".to_string())
        } else {
            ctx.first_existing(
                root,
                &[
                    "main.php",
                    "app.php",
                    "cli.php",
                    "bin/app.php",
                    "src/main.php",
                ],
            )
            .or_else(|| files.iter().find(|f| !f.contains('/')).cloned())
        };
        let mut evidence = Vec::new();
        if composer {
            evidence.push("composer.json".into());
        }
        if has_public {
            evidence.push("public/index.php".into());
        } else if has_index {
            evidence.push("index.php".into());
        }
        if has_artisan {
            evidence.push("artisan".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} PHP source file(s)", files.len()));
        }
        let web = has_public || has_index || has_artisan;
        let kind = if has_artisan || has_public || has_index {
            RuntimeKind::Server
        } else if entry.is_some() {
            RuntimeKind::Cli
        } else {
            RuntimeKind::Library
        };
        let mut detection = new_detection(
            "php",
            "PHP",
            "php",
            root,
            if composer { 0.95 } else { 0.78 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = composer.then(|| "composer".into());
        detection.build_system = Some(if composer { "composer" } else { "php" }.into());
        detection.toolchains = vec!["php".into()];
        detection.kind = kind;
        detection.metadata.insert(
            "has_composer".into(),
            if composer {
                "true".into()
            } else {
                "false".into()
            },
        );
        detection.metadata.insert(
            "has_dependencies".into(),
            if has_deps {
                "true".into()
            } else {
                "false".into()
            },
        );
        detection.metadata.insert(
            "web".into(),
            if web { "true".into() } else { "false".into() },
        );
        if has_artisan {
            detection.metadata.insert("artisan".into(), "true".into());
        }
        if has_public {
            detection.metadata.insert("public".into(), "true".into());
        }
        if let Some(entry) = entry {
            detection.metadata.insert("entry".into(), entry);
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let composer = detection
            .metadata
            .get("has_composer")
            .is_some_and(|v| v == "true");
        let has_deps = detection
            .metadata
            .get("has_dependencies")
            .is_some_and(|v| v == "true");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("php", &["php"], None)];
        if composer {
            plan.toolchains
                .push(toolchain("composer", &["composer"], None));
        }
        plan.package_manager = composer.then(|| "composer".into());
        plan.build_system = Some(if composer { "composer" } else { "php" }.into());
        let mut deps = Vec::new();
        if composer && has_deps && !ctx.exists_on_disk(root, "vendor") {
            let vendor = ctx.global(root, "vendor");
            let cache = ctx.global(root, ".lingopack/composer-cache");
            let mut install = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv([
                    "composer",
                    "install",
                    "--no-dev",
                    "--no-interaction",
                    "--no-progress",
                    "--prefer-dist",
                    "--optimize-autoloader",
                ])],
            )
            .with_desc("Install PHP dependencies with Composer")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[vendor.as_str()])
            .cache_paths(&[vendor.as_str(), cache.as_str()])
            .env("COMPOSER_CACHE_DIR", &format!("${{WORKSPACE}}/{cache}"));
            install.inputs = manifest_inputs(
                ctx,
                root,
                &["composer.json", "composer.lock", "composer.phar"],
            );
            install = install.package_store_paths("composer", &[cache.as_str()]);
            plan.stages.push(install);
            plan.cache_paths.push(vendor);
            plan.cache_paths.push(cache);
            deps.push("install".into());
        }
        let jobs = PARALLEL_JOBS_SHELL;
        let script = format!(
            "set -eu; find . -name '*.php' -not -path './.lingopack/*' -not -path './vendor/*' -print0 | xargs -0 -n1 -P {jobs} php -l >/dev/null"
        );
        let mut build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
        )
        .with_desc("Lint PHP sources")
        .in_dir(root);
        build.inputs = vec![global_root.clone()];
        build.depends_on = deps;
        plan.stages.push(build);
        let kind = detection.kind;
        if kind == RuntimeKind::Library {
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
        } else if detection.metadata.contains_key("artisan") {
            let script = "exec php artisan serve --host=0.0.0.0 --port=${PORT:-8000}";
            plan.runtime = runtime_draft(
                RuntimeKind::Server,
                &["/bin/sh", "-c", script],
                &global_root,
            );
        } else if detection
            .metadata
            .get("public")
            .is_some_and(|v| v == "true")
        {
            let script = "exec php -S 0.0.0.0:${PORT:-8000} -t public";
            plan.runtime = runtime_draft(
                RuntimeKind::Server,
                &["/bin/sh", "-c", script],
                &global_root,
            );
        } else if let Some(entry) = detection.metadata.get("entry") {
            if matches!(entry.as_str(), "index.php" | "public/index.php") {
                let script = if detection
                    .metadata
                    .get("public")
                    .is_some_and(|v| v == "true")
                {
                    "exec php -S 0.0.0.0:${PORT:-8000} -t public"
                } else {
                    "exec php -S 0.0.0.0:${PORT:-8000} -t ."
                };
                plan.runtime = runtime_draft(
                    RuntimeKind::Server,
                    &["/bin/sh", "-c", script],
                    &global_root,
                );
            } else {
                plan.runtime =
                    runtime_draft(RuntimeKind::Cli, &["php", entry.as_str()], &global_root);
            }
        } else {
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
        }
        if matches!(plan.runtime.kind, RuntimeKind::Server | RuntimeKind::Api) {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("8000"),
                    "TCP port the PHP server should listen on",
                ));
        }
        plan.runtime_kind = plan.runtime.kind;
        let mut artifact_include = vec![global_root.clone()];
        if composer && has_deps {
            // `vendor` is installed by the explicit stage above and is part of
            // the runtime artifact; heavy-artifact pruning must not drop it.
            artifact_include.push(ctx.global(root, "vendor"));
        }
        plan.artifact = ArtifactDraft {
            include: artifact_include,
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
