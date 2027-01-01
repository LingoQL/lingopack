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

/// Ruby dependency install script.
///
/// Official Ruby images bundle whichever Bundler was current when they were
/// published. A project whose Gemfile.lock records a different `BUNDLED WITH`
/// version otherwise makes `bundle install` run its auto-switch path, which
/// needs the image's gem directory (read-only in the build sandbox) or network
/// retries outside the workspace. When the recorded version differs from the
/// image's, install that exact version into the workspace and use it. This is
/// deterministic, cached with the install stage, and needs only rubygems.org.
const RUBY_BUNDLE_INSTALL_SCRIPT: &str = r#"set -eu
locked_bundler=$(awk '/^BUNDLED WITH/{getline; gsub(/[[:space:]]/, ""); print; exit}' Gemfile.lock)
current_bundler=$(bundle -v 2>/dev/null | awk '{print $3}') || current_bundler=""
if [ -n "$locked_bundler" ] && [ "$locked_bundler" != "$current_bundler" ]; then
  export GEM_HOME="$PWD/.lingopack/tools/gems"
  export GEM_PATH="$GEM_HOME${GEM_PATH:+:$GEM_PATH}"
  export PATH="$GEM_HOME/bin:$PATH"
  gem install bundler -v "$locked_bundler" --no-document
fi
exec bundle install
"#;

fn ruby_bundle_install_script() -> &'static str {
    RUBY_BUNDLE_INSTALL_SCRIPT
}

/// Rails expects its runtime `tmp` directory to exist. The generated image
/// runs as uid 65532 and only artifact contents are chowned to that user, so a
/// missing `/app/tmp` cannot be created at boot (EACCES). Create the standard
/// Rails temp directories during the build, with deterministic marker files
/// so artifact collection includes them, and with ordinary 0755 permissions
/// (no world-writable directory and no root runtime are required). The image
/// copies the resulting entries owned by the runtime user.
const RUBY_RAILS_TMP_PREPARE_SCRIPT: &str = "umask 022 && mkdir -p tmp/cache tmp/pids tmp/storage && chmod 755 tmp tmp/cache tmp/pids tmp/storage && touch tmp/cache/.keep tmp/pids/.keep tmp/storage/.keep";

/// Non-deterministic native-extension build metadata under the provider-managed
/// bundle. `config.log`, `mkmf.log`, and `gem_make.out` record compiler
/// probes and `libtool` embeds build paths/timestamps; none is read at runtime.
const RUBY_EXTENSION_BUILD_EXCLUDES: &[&str] = &[
    ".lingopack/bundle/**/ext/**/config.log",
    ".lingopack/bundle/**/ext/**/libtool",
    ".lingopack/bundle/**/ext/**/mkmf.log",
    ".lingopack/bundle/**/ext/**/gem_make.out",
];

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
        let rails = detection.metadata.contains_key("rails");
        let entry = detection.metadata.get("entry").cloned();
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("ruby", &["ruby", "bundle"], None)];
        plan.package_manager = has_gemfile.then(|| "bundler".into());
        plan.build_system = Some(if has_gemfile { "bundler" } else { "ruby" }.into());
        let mut deps = Vec::new();
        if has_gemfile && has_deps {
            let bundle_dir = ctx.global(root, ".lingopack/bundle");
            let bundle_cache = ctx.global(root, ".lingopack/bundler-cache");
            let bundle_tools = ctx.global(root, ".lingopack/tools");
            let mut install = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv([
                    "/bin/sh",
                    "-c",
                    ruby_bundle_install_script(),
                ])],
            )
            .with_desc("Install Ruby gems into the workspace")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[
                bundle_dir.as_str(),
                bundle_cache.as_str(),
                bundle_tools.as_str(),
            ])
            .cache_paths(&[
                bundle_dir.as_str(),
                bundle_cache.as_str(),
                bundle_tools.as_str(),
            ])
            .env("BUNDLE_PATH", &format!("${{WORKSPACE}}/{bundle_dir}"))
            .env(
                "BUNDLE_USER_CACHE",
                &format!("${{WORKSPACE}}/{bundle_cache}"),
            )
            .env("BUNDLE_JOBS", "4");
            // ruby-magic 0.6.0 bundles libmagic through mini_portile, but its
            // download host (cdn.statically.io) now serves a 404 for the pinned
            // tarball. The default Ruby builder image (cimg/ruby:4.0-node) ships
            // libmagic-dev, so tell ruby-magic to compile against the system
            // library instead of going to the network for a dead archive.
            install = install.env("MAGIC_USE_SYSTEM_LIBRARIES", "1");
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
            plan.cache_paths.push(bundle_tools);
            deps.push("install".into());
        }
        let check_target = entry.clone().unwrap_or_else(|| "config.ru".into());
        let mut build_commands = vec![CommandDraft::argv(["ruby", "-c", check_target.as_str()])];
        if rails {
            build_commands.insert(0, CommandDraft::shell(RUBY_RAILS_TMP_PREPARE_SCRIPT));
        }
        let mut build = StageDraft::new("build", StageKind::Build, build_commands)
            .with_desc("Validate Ruby syntax")
            .in_dir(root)
            .env(
                "BUNDLE_PATH",
                &format!("${{WORKSPACE}}/{}", ctx.global(root, ".lingopack/bundle")),
            );
        build.inputs = vec![global_root.clone()];
        build.depends_on = deps;
        if rails {
            // A warm build skips an unchanged build stage. Declare the Rails
            // tmp tree as a stage output/cache path so a cache hit restores
            // the writable directory markers instead of omitting them from
            // the warm artifact.
            let tmp_dir = ctx.global(root, "tmp");
            build.outputs = vec![tmp_dir.clone()];
            build.cache.paths = vec![tmp_dir];
        }
        plan.stages.push(build);
        let kind = detection.kind;
        let use_bundle = has_gemfile && has_deps;
        let mut runtime_command: Vec<String> = Vec::new();
        if kind == RuntimeKind::Library {
            plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
        } else if rails {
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
            exclude: {
                let mut exclude = vec![
                    ctx.global(root, ".lingopack/cache"),
                    // BUNDLE_USER_CACHE is build-only: the installed gems live
                    // under .lingopack/bundle and runtime Bundler never reads
                    // this download/compact-index cache. Its compact_index
                    // metadata changes between otherwise identical builds.
                    ctx.global(root, ".lingopack/bundler-cache"),
                    ctx.global(root, "lingopack-output"),
                    root_glob(root, "**/__pycache__"),
                ];
                for pattern in RUBY_EXTENSION_BUILD_EXCLUDES {
                    exclude.push(root_glob(root, pattern));
                }
                exclude
            },
            auto_discover: false,
        };
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct PhpProvider;

/// Composer release provisioned inside the build workspace for PHP projects.
///
/// The default PHP builder image (`minidocks/php:8.6`, Alpine) ships the common
/// extensions Laravel applications require (curl, dom, fileinfo, gd, ldap,
/// mbstring, xml, zip). Composer is still pinned to a checksum-verified release
/// below so the build does not depend on whatever version the image happens to
/// bundle: the provider downloads this exact release with curl or wget and
/// verifies its SHA-256 before running it. Bump the version and checksum
/// together; the values must match
/// `getcomposer.org/download/<version>/composer.phar.sha256sum`.
const COMPOSER_VERSION: &str = "2.11.4";
const COMPOSER_SHA256: &str = "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de";
const COMPOSER_TOOLS_DIR: &str = ".lingopack/tools";

/// Minimal `unzip -qq <archive> -d <dir>` compatibility shim for PHP images
/// that have the Phar extension but neither ext-zip nor the `unzip` binary.
/// Composer invokes `unzip` for GitHub/Packagist dist archives; PharData reads
/// zip archives without any external command or extension. The shim is only
/// put on PATH when the image has no native zip support.
const COMPOSER_UNZIP_SHIM: &str = r#"#!/usr/bin/env php
<?php
// Minimal `unzip -qq <archive> -d <dir>` shim for PHP images that have the
// Phar extension but neither ext-zip nor the `unzip` binary. Composer only
// calls it as `unzip [-qq] archive -d destination`; list modes are supported
// for diagnostics but are not used for package installs.
$args = array_slice($argv, 1);
$archive = null;
$dest = null;
$list = false;
for ($i = 0; $i < count($args); $i++) {
    $arg = $args[$i];
    if ($arg === '-d') {
        $dest = $args[++$i] ?? null;
    } elseif ($arg === '-l' || $arg === '-Z' || $arg === '-v') {
        $list = true;
    } elseif ($arg !== '' && $arg[0] === '-') {
        continue;
    } elseif ($archive === null) {
        $archive = $arg;
    }
}
if ($archive === null || (!$list && $dest === null)) {
    fwrite(STDERR, "usage: unzip [-qq] <archive> -d <dir>\n");
    exit(2);
}
try {
    $phar = new PharData($archive);
    if ($list) {
        $prefix = 'phar://' . str_replace('\\', '/', realpath($archive) ?: $archive) . '/';
        foreach (new RecursiveIteratorIterator($phar) as $entry) {
            echo substr($entry->getPathname(), strlen($prefix)), "\n";
        }
        exit(0);
    }
    if (!is_dir($dest) && !@mkdir($dest, 0777, true) && !is_dir($dest)) {
        fwrite(STDERR, "unzip: cannot create $dest\n");
        exit(1);
    }
    $phar->extractTo($dest, null, true);
    exit(0);
} catch (Throwable $error) {
    fwrite(STDERR, 'unzip: ' . $error->getMessage() . "\n");
    exit(1);
}
"#;

/// Provisioning script run before the Composer install stage. It is
/// idempotent: a previously downloaded PHAR is reused only when its checksum
/// matches, and a checksum mismatch fails the stage instead of running it.
const COMPOSER_PROVISION_TEMPLATE: &str = r#"set -eu
tools='.lingopack/tools'
phar="$tools/composer.phar"
sha='__COMPOSER_SHA256__'
mkdir -p "$tools"
if [ ! -f "$phar" ] || ! printf '%s  %s\n' "$sha" "$phar" | sha256sum -c - >/dev/null 2>&1; then
  rm -f "$phar" "$phar.part"
  fetch_url() {
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --retry 3 --connect-timeout 20 -o "$phar.part" "$1" && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
      wget -q -O "$phar.part" "$1" && return 0
    fi
    return 1
  }
  if ! fetch_url 'https://github.com/composer/composer/releases/download/__COMPOSER_VERSION__/composer.phar'; then
    fetch_url 'https://getcomposer.org/download/__COMPOSER_VERSION__/composer.phar'
  fi
  printf '%s  %s\n' "$sha" "$phar.part" | sha256sum -c -
  mv "$phar.part" "$phar"
fi
# Dist archives need ext-zip or an unzip/7z executable. The default PHP image
# ships neither, so provide the small PharData-based shim alongside the PHAR.
cat > "$tools/unzip" <<'LINGOPACK_UNZIP_SHIM_EOF'
__COMPOSER_UNZIP_SHIM__
LINGOPACK_UNZIP_SHIM_EOF
chmod +x "$tools/unzip"
"#;

/// Composer install script.
///
/// The full lockfile is installed (no `--no-dev`), matching upstream
/// `composer install`. Symfony Demo's committed `.env` selects the `dev`
/// environment, so its own post-install scripts need the dev bundles; a
/// `--no-dev` install fails its `cache:clear` auto-script and cannot boot.
/// Projects that want production-only dependencies can still override
/// `build.install_command` in lingopack.toml.
const COMPOSER_INSTALL_TEMPLATE: &str = r#"set -eu
tools='.lingopack/tools'
phar="$tools/composer.phar"
if [ ! -f "$phar" ]; then
  echo "Composer PHAR was not provisioned at $phar" >&2
  exit 1
fi
if command -v unzip >/dev/null 2>&1 || php -r 'exit(class_exists("ZipArchive") ? 0 : 1);' >/dev/null 2>&1; then
  exec php "$phar" install --no-interaction --no-progress --prefer-dist --optimize-autoloader
fi
PATH="$PWD/$tools:$PATH" exec php "$phar" install --no-interaction --no-progress --prefer-dist --optimize-autoloader
"#;

fn composer_provision_script() -> String {
    COMPOSER_PROVISION_TEMPLATE
        .replace("__COMPOSER_VERSION__", COMPOSER_VERSION)
        .replace("__COMPOSER_SHA256__", COMPOSER_SHA256)
        .replace("__COMPOSER_UNZIP_SHIM__", COMPOSER_UNZIP_SHIM.trim_end())
}

fn composer_install_script() -> String {
    COMPOSER_INSTALL_TEMPLATE.to_string()
}

/// Files and directories that Symfony Flex's Composer auto-scripts generate
/// next to `vendor/` during `composer install` (`cache:clear`,
/// `assets:install`, `importmap:install`, `sass:build`). Symfony Demo, for
/// example, materializes `assets/vendor` (AssetMapper bundle assets),
/// `var/sass/*.output.css` plus the downloaded `var/dart-sass` compiler, and
/// the generated config reference/schema. They are outputs of the install
/// stage: declaring them as outputs and cache paths makes a warm cache hit
/// restore exactly the same files as a cold install instead of only `vendor/`.
const SYMFONY_COMPOSER_GENERATED_PATHS: &[&str] = &[
    ".env.local",
    "assets/vendor",
    "config/reference.php",
    "config/schema.json",
    "var/sass",
    "var/dart-sass",
];

/// Symfony Demo's committed `.env.local.demo` is renamed to `.env.local` by
/// its Composer auto-script. A cold install therefore leaves no
/// `.env.local.demo` behind, while a warm cache hit skips the install stage
/// and still has the committed file in the checkout. Declare it as a consumed
/// output (so the source-integrity check accepts the rename) and exclude it
/// from the artifact so cold and warm artifact trees are identical.
const SYMFONY_ENV_LOCAL_DEMO: &str = ".env.local.demo";

/// Node.js release provisioned for PHP frontend asset builds.
///
/// The default PHP builder image (`minidocks/php:8.6`, Alpine) ships the PHP
/// extensions Laravel needs (gd, zip, ldap, ...) but has no Node.js or npm.
/// The `assets` stage therefore provisions this exact Node.js release into
/// `.lingopack/tools/node` before running the project's frontend build,
/// instead of depending on whatever the builder image happens to contain.
/// The downloaded archive is verified against the release's SHA-256 before
/// extraction, and the provisioned directory is cached with the stage.
///
/// The official `linux-x64`/`linux-arm64` archives are published on
/// nodejs.org. For musl images, nodejs.org publishes `linux-x64-musl`, but
/// no `linux-arm64-musl`; that archive comes from the Node.js project's
/// unofficial-builds service and is pinned by SHA-256 here exactly like the
/// official archives. Bump the version and all four checksums together from
/// the release's SHASUMS256.txt files.
const NODE_VERSION: &str = "26.15.1";
const NODE_DIST_URL: &str = "https://nodejs.org/dist/v26.15.1";
const NODE_UNOFFICIAL_DIST_URL: &str =
    "https://unofficial-builds.nodejs.org/download/release/v26.15.1";
const NODE_SHA256_LINUX_X64: &str =
    "1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd";
const NODE_SHA256_LINUX_ARM64: &str =
    "445cbe20f8dd106dabd470c81bcb0f7758684dac81dc2b68dffcb8af6de927b5";
const NODE_SHA256_LINUX_X64_MUSL: &str =
    "c73d3bc92ade871b5d7a1f325deb7ea411503b3b7094b71833f7562a5b7bf0dd";
const NODE_SHA256_LINUX_ARM64_MUSL: &str =
    "27d40f7d5b93efedd7af56fc00ee1e4646ff0a33f6593d627c1c3b1ea6bfd28f";

/// Provisioning script for the pinned Node.js used by PHP frontend asset
/// builds. Idempotent: a verified Node.js of the pinned version already in
/// the workspace is reused; otherwise the matching archive for this machine's
/// architecture and libc is downloaded, checksum-verified and extracted.
const NODE_PROVISION_TEMPLATE: &str = r#"set -eu
tools='.lingopack/tools'
version='__NODE_VERSION__'
target="$tools/node"
if [ -x "$target/bin/node" ] && [ -x "$target/bin/npm" ] && [ "$("$target/bin/node" --version 2>/dev/null || true)" = "v$version" ]; then
  exit 0
fi
case "$(uname -s)" in
  Linux) ;;
  *) echo "PHP frontend asset builds require Linux; got $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch='x64' ;;
  aarch64|arm64) arch='arm64' ;;
  *) echo "no pinned Node.js build for machine $(uname -m)" >&2; exit 1 ;;
esac
libc='gnu'
if ls /lib/ld-musl-*.so.1 >/dev/null 2>&1 || ldd --version 2>&1 | grep -qi musl; then
  libc='musl'
fi
case "$arch/$libc" in
  x64/gnu)
    sha='__NODE_SHA256_LINUX_X64__'
    url='__NODE_DIST_URL__/node-v__NODE_VERSION__-linux-x64.tar.gz'
    ;;
  arm64/gnu)
    sha='__NODE_SHA256_LINUX_ARM64__'
    url='__NODE_DIST_URL__/node-v__NODE_VERSION__-linux-arm64.tar.gz'
    ;;
  x64/musl)
    sha='__NODE_SHA256_LINUX_X64_MUSL__'
    url='__NODE_DIST_URL__/node-v__NODE_VERSION__-linux-x64-musl.tar.gz'
    ;;
  arm64/musl)
    sha='__NODE_SHA256_LINUX_ARM64_MUSL__'
    url='__NODE_UNOFFICIAL_DIST_URL__/node-v__NODE_VERSION__-linux-arm64-musl.tar.gz'
    ;;
esac
archive="$tools/node.tar.gz.part"
rm -rf "$target" "$tools/node.part"
mkdir -p "$tools"
fetch_url() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 20 -o "$archive" "$1" && return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -q -O "$archive" "$1" && return 0
  fi
  return 1
}
if ! fetch_url "$url"; then
  echo "failed to download pinned Node.js archive: $url" >&2
  exit 1
fi
printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
mkdir -p "$tools/node.part"
tar -xzf "$archive" -C "$tools/node.part"
inner=$(find "$tools/node.part" -mindepth 1 -maxdepth 1 -type d -name 'node-v*' | head -n 1)
if [ -z "$inner" ] || [ ! -x "$inner/bin/node" ] || [ ! -x "$inner/bin/npm" ]; then
  echo "pinned Node.js archive did not contain bin/node and bin/npm" >&2
  exit 1
fi
mv "$inner" "$target"
rm -rf "$tools/node.part" "$archive"
export PATH="$target/bin:$PATH"
node --version
npm --version
"#;

fn node_provision_script() -> String {
    NODE_PROVISION_TEMPLATE
        .replace("__NODE_VERSION__", NODE_VERSION)
        .replace("__NODE_DIST_URL__", NODE_DIST_URL)
        .replace("__NODE_UNOFFICIAL_DIST_URL__", NODE_UNOFFICIAL_DIST_URL)
        .replace("__NODE_SHA256_LINUX_X64__", NODE_SHA256_LINUX_X64)
        .replace("__NODE_SHA256_LINUX_ARM64__", NODE_SHA256_LINUX_ARM64)
        .replace("__NODE_SHA256_LINUX_X64_MUSL__", NODE_SHA256_LINUX_X64_MUSL)
        .replace(
            "__NODE_SHA256_LINUX_ARM64_MUSL__",
            NODE_SHA256_LINUX_ARM64_MUSL,
        )
}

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
        // A PHP project may ship a Vite/Sass/esbuild front end. The provider
        // provisions a checksum-pinned Node.js and runs the project's own
        // build script as a dedicated stage, so this does not depend on the
        // PHP builder image shipping Node.js/npm. Prefer an explicit
        // `production` script (BookStack defines one) and otherwise use the
        // conventional `build` script.
        let frontend_script = ctx.read_json(root, "package.json").and_then(|package| {
            let scripts = package.get("scripts")?.as_object()?;
            ["production", "build"]
                .into_iter()
                .find(|name| scripts.get(*name).and_then(|s| s.as_str()).is_some())
                .map(str::to_string)
        });
        // Symfony boots its kernel during Composer's post-install scripts and
        // writes a dev container cache plus logs full of absolute workspace
        // paths and timestamps. That generated state is not part of the
        // application and makes otherwise identical builds differ, so the
        // provider excludes `var/cache` and `var/log` from the artifact.
        let symfony = ctx.has(root, "bin/console")
            || ctx.has(root, "symfony.lock")
            || ctx
                .read_json(root, "composer.json")
                .is_some_and(|v| v.pointer("/require/symfony/framework-bundle").is_some());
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
        if symfony {
            detection.metadata.insert("symfony".into(), "true".into());
        }
        if let Some(script) = &frontend_script {
            detection
                .metadata
                .insert("frontend_assets".into(), "true".into());
            detection
                .metadata
                .insert("frontend_script".into(), script.clone());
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
        let symfony = detection
            .metadata
            .get("symfony")
            .is_some_and(|v| v == "true");
        let mut plan = base_plan(detection);
        // PHP is the only system toolchain requirement: Composer is provisioned
        // as a checksum-pinned PHAR inside the workspace, so builder images and
        // hosts do not need a `composer` executable on PATH.
        plan.toolchains = vec![toolchain("php", &["php"], None)];
        plan.package_manager = composer.then(|| "composer".into());
        plan.build_system = Some(if composer { "composer" } else { "php" }.into());
        let mut deps = Vec::new();
        if composer && has_deps && !ctx.exists_on_disk(root, "vendor") {
            let vendor = ctx.global(root, "vendor");
            let cache = ctx.global(root, ".lingopack/composer-cache");
            let tools = ctx.global(root, COMPOSER_TOOLS_DIR);
            let provision_script = composer_provision_script();
            let mut provision = StageDraft::new(
                "provision-composer",
                StageKind::Install,
                vec![CommandDraft::argv([
                    "/bin/sh",
                    "-c",
                    provision_script.as_str(),
                ])],
            )
            .with_desc("Provision a checksum-pinned Composer PHAR")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[tools.as_str()])
            .cache_paths(&[tools.as_str()]);
            // The pinned version, checksum and commands fully define this
            // stage: source and manifest edits must not re-download Composer.
            provision.inputs.clear();
            plan.stages.push(provision);
            plan.cache_paths.push(tools);

            let install_script = composer_install_script();
            // Composer's post-autoload scripts (e.g. Laravel's
            // `@php artisan package:discover`) write package/service manifests
            // into bootstrap/cache. Those files are build outputs of the install
            // stage: if they are not covered by the stage cache, a warm cache hit
            // restores neither them nor vendor/autoload helpers, so the warm
            // artifact digest differs from the cold build. Declare the directory
            // as an install output/cache path only when the project has one.
            let mut install_outputs = vec![vendor.as_str()];
            let mut install_cache_paths = vec![vendor.as_str(), cache.as_str()];
            let bootstrap_cache = ctx.global(root, "bootstrap/cache");
            if ctx.exists_on_disk(root, "bootstrap/cache") {
                install_outputs.push(bootstrap_cache.as_str());
                install_cache_paths.push(bootstrap_cache.as_str());
            }
            // Symfony Flex's Composer auto-scripts generate files outside
            // vendor/: installed AssetMapper assets, compiled Sass output, the
            // downloaded Dart Sass compiler, the generated config
            // reference/schema and .env.local. They are install outputs, so a
            // warm install cache hit must restore them exactly like the cold
            // install that populated the cache.
            let mut symfony_generated: Vec<String> = Vec::new();
            let mut symfony_env_demo: Option<String> = None;
            if symfony {
                symfony_generated.extend(
                    SYMFONY_COMPOSER_GENERATED_PATHS
                        .iter()
                        .map(|path| ctx.global(root, path)),
                );
                for path in &symfony_generated {
                    install_outputs.push(path.as_str());
                    install_cache_paths.push(path.as_str());
                }
                // Composer renames the committed .env.local.demo to
                // .env.local. Declare the consumed source path as an output so
                // the source-integrity check accepts the removal.
                symfony_env_demo = Some(ctx.global(root, SYMFONY_ENV_LOCAL_DEMO));
            }
            if let Some(env_demo) = &symfony_env_demo {
                install_outputs.push(env_demo.as_str());
            }
            let mut install = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv([
                    "/bin/sh",
                    "-c",
                    install_script.as_str(),
                ])],
            )
            .with_desc("Install PHP dependencies with Composer")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&install_outputs)
            .cache_paths(&install_cache_paths)
            .env("COMPOSER_CACHE_DIR", &format!("${{WORKSPACE}}/{cache}"));
            install.inputs = manifest_inputs(
                ctx,
                root,
                &["composer.json", "composer.lock", "composer.phar"],
            );
            install = install.package_store_paths("composer", &[cache.as_str()]);
            install.depends_on.push("provision-composer".into());
            plan.stages.push(install);
            plan.cache_paths.push(vendor);
            plan.cache_paths.push(cache);
            deps.push("install".into());
        }
        let frontend_script = detection
            .metadata
            .get("frontend_script")
            .filter(|_| {
                detection
                    .metadata
                    .get("frontend_assets")
                    .is_some_and(|v| v == "true")
            })
            .cloned();
        if let Some(script_name) = frontend_script {
            let node_modules = ctx.global(root, "node_modules");
            let npm_cache = ctx.global(root, ".lingopack/npm-cache");
            let node_tools = ctx.global(root, ".lingopack/tools/node");
            // The default PHP image has the extensions Laravel needs but no
            // Node.js/npm. Provision a checksum-pinned Node.js into the
            // workspace so the asset build is independent of the image. The
            // provisioned directory is cached with the stage and excluded
            // from the runtime artifact with the rest of `.lingopack`.
            let node_script = node_provision_script();
            let mut provision_node = StageDraft::new(
                "provision-node",
                StageKind::Install,
                vec![CommandDraft::argv(["/bin/sh", "-c", node_script.as_str()])],
            )
            .with_desc("Provision a checksum-pinned Node.js for frontend asset builds")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[node_tools.as_str()])
            .cache_paths(&[node_tools.as_str()]);
            // The pinned version and checksums fully define this stage.
            provision_node.inputs.clear();
            // Run after Composer's provisioning stage when present so both
            // stages do not snapshot/write `.lingopack/tools` concurrently;
            // it can then overlap with the long Composer install stage.
            if plan.stages.iter().any(|s| s.id == "provision-composer") {
                provision_node.depends_on.push("provision-composer".into());
            }
            plan.stages.push(provision_node);
            plan.cache_paths.push(node_tools);
            deps.push("provision-node".into());
            // Common frontend output directories for PHP projects. Missing
            // paths are skipped by the cache writer; a project that emits
            // elsewhere still builds, it just is not cached.
            let asset_outputs: Vec<String> = [
                "public/build",
                "public/dist",
                "public/assets",
                "dist",
                "build",
                // esbuild-based Laravel asset builds (BookStack) write their
                // metafile at the repository root; caching it keeps warm
                // artifact digests equal to the cold build.
                "esbuild-meta.json",
            ]
            .iter()
            .map(|p| ctx.global(root, p))
            .collect();
            let mut stage_paths: Vec<&str> = vec![node_modules.as_str()];
            stage_paths.extend(asset_outputs.iter().map(String::as_str));
            let mut asset_script = String::from("set -eu\n");
            asset_script.push_str("export PATH=\"$PWD/.lingopack/tools/node/bin:$PATH\"\n");
            asset_script.push_str("node --version && npm --version\n");
            asset_script
                .push_str("if [ -f package-lock.json ]; then\n  npm ci --no-audit --no-fund\n");
            asset_script.push_str(
                "elif [ -f pnpm-lock.yaml ] && command -v pnpm >/dev/null 2>&1; then\n  pnpm install --frozen-lockfile\n",
            );
            asset_script.push_str(
                "elif [ -f yarn.lock ] && command -v yarn >/dev/null 2>&1; then\n  yarn install --frozen-lockfile\n",
            );
            asset_script.push_str("else\n  npm install --no-audit --no-fund\nfi\n");
            asset_script.push_str(&format!("npm run {script_name}\n"));
            let mut asset_inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "package.json",
                    "package-lock.json",
                    "pnpm-lock.yaml",
                    "yarn.lock",
                    "vite.config.*",
                    "vite.config.ts",
                    "vite.config.js",
                    "webpack.mix.js",
                    "postcss.config.*",
                    "tailwind.config.*",
                    "tsconfig.json",
                ],
            );
            // Sass/JS sources and Blade templates feed the bundle too.
            asset_inputs.push(global_root.clone());
            asset_inputs.sort();
            asset_inputs.dedup();
            let mut assets = StageDraft::new(
                "assets",
                StageKind::Build,
                vec![CommandDraft::argv(["/bin/sh", "-c", asset_script.as_str()])],
            )
            .with_desc("Install frontend dependencies and build assets")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&stage_paths)
            .cache_paths(&stage_paths)
            .env("CI", "true")
            .env("npm_config_cache", &format!("${{WORKSPACE}}/{npm_cache}"));
            assets.inputs = asset_inputs;
            assets.depends_on = deps.clone();
            plan.stages.push(assets);
            plan.cache_paths.push(node_modules.clone());
            for output in &asset_outputs {
                plan.cache_paths.push(output.clone());
            }
            plan.cache_paths.push(npm_cache);
            deps.push("assets".into());
        }
        let jobs = PARALLEL_JOBS_SHELL;
        // Blade templates (*.blade.php) are not valid standalone PHP and must
        // not be passed to `php -l`; every other PHP source is linted.
        let script = format!(
            "set -eu; find . -name '*.php' -not -name '*.blade.php' -not -path './.lingopack/*' -not -path './vendor/*' -not -path './node_modules/*' -print0 | xargs -0 -n1 -P {jobs} php -l >/dev/null"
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
        if symfony {
            plan.artifact.exclude.push(ctx.global(root, "var/cache"));
            plan.artifact.exclude.push(ctx.global(root, "var/log"));
            // A warm install cache hit skips the Composer script that renames
            // .env.local.demo -> .env.local, so the committed demo file would
            // otherwise linger in warm artifacts only. The runtime uses
            // .env.local, which the install cache restores; exclude the demo
            // file so cold and warm artifact trees are identical.
            plan.artifact
                .exclude
                .push(ctx.global(root, SYMFONY_ENV_LOCAL_DEMO));
            // The Dart Sass compiler under var/dart-sass is only needed by
            // sass:build at install time; the compiled CSS in var/sass is what
            // the application serves.
            plan.artifact
                .exclude
                .push(ctx.global(root, "var/dart-sass"));
        }
        if detection
            .metadata
            .get("frontend_assets")
            .is_some_and(|v| v == "true")
        {
            // Compiled assets are the runtime artifact; Node dependencies are
            // build-time only and would only bloat and destabilise its digest.
            plan.artifact.exclude.push(ctx.global(root, "node_modules"));
        }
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

    fn php_plan(files: &[(&str, &str)]) -> (tempfile::TempDir, ProviderPlan) {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            write(dir.path(), rel, content);
        }
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = PhpProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = PhpProvider.plan(&ctx, &detection).unwrap();
        (dir, plan)
    }

    #[test]
    fn php_composer_plan_provisions_checksum_pinned_composer() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"symfony/framework-bundle":"^8"}}"#,
            ),
            ("composer.lock", "{}"),
            ("public/index.php", "<?php echo 'hi';"),
            ("bootstrap/cache/.gitignore", ""),
        ]);
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-composer")
            .expect("composer provision stage");
        assert!(provision.inputs.is_empty());
        assert_eq!(provision.cache.paths, vec![".lingopack/tools".to_string()]);
        assert!(provision.outputs.contains(&".lingopack/tools".to_string()));
        let script = provision.commands[0].argv.join(" ");
        assert!(script.contains(COMPOSER_VERSION));
        assert!(script.contains(COMPOSER_SHA256));
        assert!(script.contains("sha256sum -c"));
        assert!(script.contains("command -v curl"));
        assert!(script.contains("command -v wget"));
        assert!(script.contains("PharData"));
        let install = plan
            .stages
            .iter()
            .find(|s| s.id == "install")
            .expect("composer install stage");
        assert!(install
            .depends_on
            .contains(&"provision-composer".to_string()));
        let install_script = install.commands[0].argv.join(" ");
        assert!(install_script.contains("install --no-interaction"));
        assert!(!install_script.contains("--no-dev"));
        assert!(install.outputs.contains(&"bootstrap/cache".to_string()));
        assert!(install.cache.paths.contains(&"bootstrap/cache".to_string()));
        assert!(install
            .cache
            .package_store
            .get("composer")
            .unwrap()
            .contains(&".lingopack/composer-cache".to_string()));
        // Composer is provisioned, not expected from the builder image.
        assert!(plan.toolchains.iter().all(|t| t.id != "composer"));
        // Tool downloads are excluded from the runtime artifact.
        assert!(plan.artifact.exclude.contains(&".lingopack".to_string()));
    }

    #[test]
    fn php_non_composer_plan_keeps_lint_only_build() {
        let (_dir, plan) = php_plan(&[("index.php", "<?php echo 'hi';")]);
        assert!(!plan.stages.iter().any(|s| s.id == "provision-composer"
            || s.id == "install"
            || s.id == "provision-node"));
        assert_eq!(plan.toolchains.len(), 1);
        assert_eq!(plan.toolchains[0].id, "php");
        let build = plan
            .stages
            .iter()
            .find(|s| s.id == "build")
            .expect("lint build stage");
        let script = build.commands[0].argv.join(" ");
        assert!(script.contains("-not -name '*.blade.php'"));
    }

    #[test]
    fn php_symfony_plan_excludes_generated_cache_and_logs() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"symfony/framework-bundle":"^8"}}"#,
            ),
            ("composer.lock", "{}"),
            ("bin/console", "#!/usr/bin/env php\n"),
            ("public/index.php", "<?php echo 'hi';"),
            ("var/cache/.gitignore", ""),
            ("var/log/.gitignore", ""),
        ]);
        assert!(plan.artifact.exclude.contains(&"var/cache".to_string()));
        assert!(plan.artifact.exclude.contains(&"var/log".to_string()));
    }

    #[test]
    fn php_symfony_install_cache_covers_composer_generated_outputs() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"symfony/framework-bundle":"^8"}}"#,
            ),
            ("composer.lock", "{}"),
            ("bin/console", "#!/usr/bin/env php\n"),
            ("public/index.php", "<?php echo 'hi';"),
            (".env.local.demo", "APP_SECRET=demo\n"),
            ("assets/app.js", "console.log('hi');\n"),
            ("var/cache/.gitignore", ""),
            ("var/log/.gitignore", ""),
        ]);
        let install = plan
            .stages
            .iter()
            .find(|s| s.id == "install")
            .expect("composer install stage");
        for generated in SYMFONY_COMPOSER_GENERATED_PATHS {
            assert!(
                install.outputs.contains(&generated.to_string()),
                "install outputs must declare Symfony generated path {generated}: {:?}",
                install.outputs
            );
            assert!(
                install.cache.paths.contains(&generated.to_string()),
                "install cache must restore Symfony generated path {generated}: {:?}",
                install.cache.paths
            );
        }
        // Composer renames the committed .env.local.demo to .env.local. The
        // consumed source path is an output so source-integrity checks accept
        // the rename, but it must not be restored from cache or reach the
        // artifact (a warm cache hit skips the rename).
        assert!(install
            .outputs
            .contains(&SYMFONY_ENV_LOCAL_DEMO.to_string()));
        assert!(!install
            .cache
            .paths
            .contains(&SYMFONY_ENV_LOCAL_DEMO.to_string()));
        assert!(plan
            .artifact
            .exclude
            .contains(&SYMFONY_ENV_LOCAL_DEMO.to_string()));
        // Build-only Dart Sass compiler is not part of the runtime artifact.
        assert!(plan.artifact.exclude.contains(&"var/dart-sass".to_string()));
        assert!(plan.artifact.exclude.contains(&"var/cache".to_string()));
        assert!(plan.artifact.exclude.contains(&"var/log".to_string()));
    }

    #[test]
    fn php_non_symfony_composer_plan_does_not_add_symfony_generated_paths() {
        let (_dir, plan) = php_plan(&[
            ("composer.json", r#"{"require":{"monolog/monolog":"^3"}}"#),
            ("composer.lock", "{}"),
            ("public/index.php", "<?php echo 'hi';"),
        ]);
        let install = plan
            .stages
            .iter()
            .find(|s| s.id == "install")
            .expect("composer install stage");
        assert_eq!(install.outputs, vec!["vendor".to_string()]);
        assert_eq!(
            install.cache.paths,
            vec![
                "vendor".to_string(),
                ".lingopack/composer-cache".to_string()
            ]
        );
        for generated in SYMFONY_COMPOSER_GENERATED_PATHS {
            assert!(!install.cache.paths.contains(&generated.to_string()));
        }
        assert!(!plan
            .artifact
            .exclude
            .contains(&SYMFONY_ENV_LOCAL_DEMO.to_string()));
        assert!(!plan.artifact.exclude.contains(&"var/dart-sass".to_string()));
    }

    #[test]
    fn composer_install_script_only_uses_shim_without_native_zip() {
        let script = composer_install_script();
        assert!(script.contains("command -v unzip"));
        assert!(script.contains(r#"class_exists("ZipArchive")"#));
        assert!(script.contains(r#"PATH="$PWD/$tools:$PATH" exec php"#));
    }

    #[test]
    fn php_laravel_plan_builds_frontend_assets_with_node() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"laravel/framework":"^13.0","ext-gd":"*"}}"#,
            ),
            ("composer.lock", "{}"),
            ("artisan", "#!/usr/bin/env php\n"),
            ("public/index.php", "<?php echo 'hi';"),
            (
                "package.json",
                r#"{"name":"bookstack","private":true,"scripts":{"build":"npm-run-all --parallel build:*:dev","production":"npm-run-all --parallel build:*:production"},"devDependencies":{"vite":"^6.0.0"}}"#,
            ),
            ("package-lock.json", r#"{"lockfileVersion":3}"#),
            ("public/dist/.gitkeep", ""),
        ]);
        let assets = plan
            .stages
            .iter()
            .find(|s| s.id == "assets")
            .expect("frontend asset build stage");
        let provision = plan
            .stages
            .iter()
            .find(|s| s.id == "provision-node")
            .expect("node provision stage");
        assert!(provision.inputs.is_empty());
        assert_eq!(
            provision.cache.paths,
            vec![".lingopack/tools/node".to_string()]
        );
        assert!(provision
            .outputs
            .contains(&".lingopack/tools/node".to_string()));
        assert!(provision
            .depends_on
            .contains(&"provision-composer".to_string()));
        let node_script = provision.commands[0].argv.join(" ");
        assert!(node_script.contains(NODE_VERSION), "{node_script}");
        assert!(node_script.contains(NODE_SHA256_LINUX_X64), "{node_script}");
        assert!(
            node_script.contains(NODE_SHA256_LINUX_ARM64),
            "{node_script}"
        );
        assert!(
            node_script.contains(NODE_SHA256_LINUX_X64_MUSL),
            "{node_script}"
        );
        assert!(
            node_script.contains(NODE_SHA256_LINUX_ARM64_MUSL),
            "{node_script}"
        );
        assert!(node_script.contains("sha256sum -c"), "{node_script}");
        assert!(node_script.contains("command -v curl"), "{node_script}");
        assert!(node_script.contains("command -v wget"), "{node_script}");
        assert!(node_script.contains("uname -m"), "{node_script}");
        assert!(node_script.contains("ld-musl"), "{node_script}");
        assert!(
            node_script.contains("export PATH=\"$target/bin:$PATH\""),
            "{node_script}"
        );
        assert!(
            node_script.contains("nodejs.org/dist/v26.15.1/node-v26.15.1-linux-x64.tar.gz"),
            "{node_script}"
        );
        assert!(
            node_script.contains("nodejs.org/dist/v26.15.1/node-v26.15.1-linux-arm64.tar.gz"),
            "{node_script}"
        );
        assert!(
            node_script.contains("nodejs.org/dist/v26.15.1/node-v26.15.1-linux-x64-musl.tar.gz"),
            "{node_script}"
        );
        assert!(
            node_script.contains(
                "unofficial-builds.nodejs.org/download/release/v26.15.1/node-v26.15.1-linux-arm64-musl.tar.gz"
            ),
            "{node_script}"
        );
        assert!(!node_script.contains("__NODE_"), "{node_script}");
        assert!(assets.depends_on.contains(&"install".to_string()));
        assert!(assets.depends_on.contains(&"provision-node".to_string()));
        assert_eq!(assets.network, StageNetwork::Registries);
        let script = assets.commands[0].argv.join(" ");
        assert!(
            script.contains("PATH=\"$PWD/.lingopack/tools/node/bin:$PATH\""),
            "{script}"
        );
        assert!(script.contains("npm ci --no-audit --no-fund"), "{script}");
        assert!(script.contains("npm run production"), "{script}");
        assert!(!script.contains("npm run build"), "{script}");
        assert!(assets.outputs.contains(&"node_modules".to_string()));
        assert!(assets.outputs.contains(&"public/dist".to_string()));
        assert!(assets.cache.paths.contains(&"public/dist".to_string()));
        assert!(assets
            .cache
            .paths
            .contains(&"esbuild-meta.json".to_string()));
        assert_eq!(
            assets.environment.get("CI").map(String::as_str),
            Some("true")
        );
        let build = plan
            .stages
            .iter()
            .find(|s| s.id == "build")
            .expect("php lint stage");
        assert!(build.depends_on.contains(&"assets".to_string()));
        let lint = build.commands[0].argv.join(" ");
        assert!(lint.contains("-not -path './node_modules/*'"), "{lint}");
        assert!(plan.artifact.exclude.contains(&"node_modules".to_string()));
    }

    #[test]
    fn php_plan_prefers_build_script_when_no_production_script_exists() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"laravel/framework":"^13.0"}}"#,
            ),
            ("composer.lock", "{}"),
            ("artisan", "#!/usr/bin/env php\n"),
            ("public/index.php", "<?php echo 'hi';"),
            (
                "package.json",
                r#"{"name":"vite-laravel","scripts":{"build":"vite build"},"devDependencies":{"vite":"^6.0.0"}}"#,
            ),
            ("vite.config.js", "export default {};\n"),
        ]);
        let assets = plan
            .stages
            .iter()
            .find(|s| s.id == "assets")
            .expect("frontend asset build stage");
        let script = assets.commands[0].argv.join(" ");
        assert!(script.contains("npm run build"), "{script}");
        assert!(
            script.contains("npm install --no-audit --no-fund"),
            "{script}"
        );
        assert!(!script.contains("npm run production"), "{script}");
        assert!(plan.artifact.exclude.contains(&"node_modules".to_string()));
    }

    #[test]
    fn php_plan_without_asset_scripts_skips_assets_stage() {
        let (_dir, plan) = php_plan(&[
            (
                "composer.json",
                r#"{"require":{"laravel/framework":"^13.0"}}"#,
            ),
            ("composer.lock", "{}"),
            ("artisan", "#!/usr/bin/env php\n"),
            ("public/index.php", "<?php echo 'hi';"),
            (
                "package.json",
                r#"{"name":"no-assets","scripts":{"lint":"eslint resources"}}"#,
            ),
        ]);
        assert!(!plan.stages.iter().any(|s| s.id == "assets"));
        assert!(!plan.stages.iter().any(|s| s.id == "provision-node"));
        assert!(!plan.artifact.exclude.contains(&"node_modules".to_string()));
    }

    #[test]
    fn ruby_plan_provisions_the_lockfile_bundler_version() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Gemfile",
            "source 'https://rubygems.org'\ngem 'rails'\n",
        );
        write(
            dir.path(),
            "Gemfile.lock",
            "GEM\n  specs:\n\nBUNDLED WITH\n   4.1.0\n",
        );
        write(dir.path(), "config.ru", "run ->(_) { [200, {}, []] }\n");
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = RubyProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = RubyProvider.plan(&ctx, &detection).unwrap();
        let install = plan
            .stages
            .iter()
            .find(|s| s.id == "install")
            .expect("ruby install stage");
        let argv = &install.commands[0].argv;
        assert_eq!(argv[0], "/bin/sh");
        let script = ruby_bundle_install_script();
        assert!(script.contains("BUNDLED WITH"));
        assert!(script.contains("gem install bundler -v"));
        assert!(script.contains("exec bundle install"));
        assert!(install.outputs.contains(&".lingopack/tools".to_string()));
        assert!(install
            .cache
            .paths
            .contains(&".lingopack/tools".to_string()));
        assert_eq!(
            install
                .environment
                .get("MAGIC_USE_SYSTEM_LIBRARIES")
                .map(String::as_str),
            Some("1"),
            "ruby-magic must compile against the image's libmagic-dev, not the dead cdn.statically.io archive"
        );
    }

    #[test]
    fn rails_plan_prepares_writable_tmp_and_prunes_non_deterministic_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Gemfile",
            "source 'https://rubygems.org'\ngem 'rails'\n",
        );
        write(
            dir.path(),
            "Gemfile.lock",
            "GEM\n  specs:\n\nBUNDLED WITH\n   4.1.0\n",
        );
        write(dir.path(), "config.ru", "run ->(_) { [200, {}, []] }\n");
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = RubyProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = RubyProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert_eq!(build.commands.len(), 2);
        let prepare = build.commands[0]
            .shell
            .as_deref()
            .expect("rails build must prepare writable tmp directories");
        for path in ["tmp/cache", "tmp/pids", "tmp/storage"] {
            assert!(prepare.contains(path), "missing {path}: {prepare}");
        }
        assert!(prepare.contains("umask 022"), "{prepare}");
        assert!(prepare.contains(".keep"), "{prepare}");
        assert!(
            !prepare.contains("777"),
            "tmp directories must not be world-writable: {prepare}"
        );
        assert_eq!(build.commands[1].argv, vec!["ruby", "-c", "config.ru"]);
        assert!(build.cache.enabled);
        assert_eq!(build.outputs, vec!["tmp".to_string()]);
        assert_eq!(build.cache.paths, vec!["tmp".to_string()]);
        for expected in [
            ".lingopack/bundler-cache",
            ".lingopack/bundle/**/ext/**/config.log",
            ".lingopack/bundle/**/ext/**/libtool",
            ".lingopack/bundle/**/ext/**/mkmf.log",
            ".lingopack/bundle/**/ext/**/gem_make.out",
        ] {
            assert!(
                plan.artifact.exclude.iter().any(|entry| entry == expected),
                "missing artifact exclusion {expected}: {:?}",
                plan.artifact.exclude
            );
        }
    }

    #[test]
    fn non_rails_ruby_build_does_not_add_rails_tmp_preparation() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Gemfile",
            "source 'https://rubygems.org'\ngem 'rack'\n",
        );
        write(dir.path(), "Gemfile.lock", "GEM\n  specs:\n");
        write(dir.path(), "config.ru", "run ->(_) { [200, {}, []] }\n");
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = RubyProvider.detect(&ctx, ".").into_iter().next().unwrap();
        assert!(!detection.metadata.contains_key("rails"));
        let plan = RubyProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert_eq!(build.commands.len(), 1);
        assert_eq!(build.commands[0].argv, vec!["ruby", "-c", "config.ru"]);
    }
}
