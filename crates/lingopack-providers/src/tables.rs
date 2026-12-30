use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

fn has_primary_manifest(ctx: &RepoContext, root: &str) -> bool {
    [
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
    ]
    .iter()
    .any(|m| ctx.has(root, m))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArtifactMode {
    Root,
    Out,
}

#[derive(Clone, Copy)]
struct TableSpec {
    id: &'static str,
    language: &'static str,
    ecosystem: &'static str,
    extensions: &'static [&'static str],
    manifests: &'static [&'static str],
    entry_names: &'static [&'static str],
    toolchain_id: &'static str,
    executables: &'static [&'static str],
    extra_toolchains: &'static [(&'static str, &'static [&'static str])],
    install_argv: Option<&'static [&'static str]>,
    install_trigger: &'static [&'static str],
    install_always: bool,
    install_outputs: &'static [&'static str],
    build_argv: &'static [&'static str],
    build_network: bool,
    runtime_argv: &'static [&'static str],
    runtime_kind: RuntimeKind,
    artifact: ArtifactMode,
    package_manager: Option<&'static str>,
    build_system: &'static str,
}

impl TableSpec {
    /// Pure syntax/validation stages have no outputs, but a successful result
    /// is still worth caching so warm builds can skip re-running the checker.
    fn validation_only(&self) -> bool {
        matches!(self.id, "perl" | "lua" | "powershell" | "r")
    }

    /// Compiler/build caches that survive source edits. Paths are
    /// workspace-relative and are restored only on a full stage-cache miss.
    fn incremental_paths(&self, root: &str, entry: &str) -> Vec<String> {
        let global = |path: &str| {
            if root == "." || root.is_empty() {
                path.to_string()
            } else {
                format!("{root}/{path}")
            }
        };
        match self.id {
            "nim" => vec![global(".lingopack/nimcache")],
            "dlang" => vec![global(".lingopack/d-obj")],
            "fortran" => vec![global(".lingopack/fortran-mod")],
            "pascal" => vec![global(".lingopack/fpc-cache")],
            "clojure" => vec![global(".cpcache")],
            "racket" => {
                let mut paths = vec![global("compiled")];
                if let Some((dir, _)) = entry.rsplit_once('/') {
                    if !dir.is_empty() && dir != "." {
                        paths.push(global(&format!("{dir}/compiled")));
                    }
                }
                paths.sort();
                paths.dedup();
                paths
            }
            _ => Vec::new(),
        }
    }
}

fn toml_section_has_entries(text: &str, section: &str) -> bool {
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_section = trimmed == format!("[{section}]");
            continue;
        }
        if in_section && !trimmed.is_empty() && !trimmed.starts_with('#') {
            return true;
        }
    }
    false
}

fn root_glob(root: &str, pattern: &str) -> String {
    if root == "." || root.is_empty() {
        pattern.to_string()
    } else {
        format!("{root}/{pattern}")
    }
}

fn manifest_matches(ctx: &RepoContext, root: &str, manifest: &str) -> bool {
    if let Some(suffix) = manifest.strip_prefix('*') {
        ctx.rel_files(root).iter().any(|f| f.ends_with(suffix))
    } else {
        ctx.has(root, manifest)
    }
}

fn expand_args(
    template: &[&str],
    _ctx: &RepoContext,
    _root: &str,
    entry: &str,
    source_files: &[String],
    name: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let stem = entry
        .rsplit('/')
        .next()
        .unwrap_or(entry)
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(entry);
    for part in template {
        if *part == "{srcs}" {
            out.extend(source_files.iter().cloned());
            continue;
        }
        let mut value = (*part).to_string();
        value = value
            .replace("{entry}", entry)
            .replace("{out}", ".lingopack/out/app")
            .replace("{outdir}", ".lingopack/out")
            .replace("{name}", name)
            .replace("{stem}", stem);
        out.push(value);
    }
    out
}

/// Quote one argument so it can be embedded in a POSIX shell script.
fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=+,@%".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

pub struct TableProvider(&'static TableSpec);

impl Provider for TableProvider {
    fn id(&self) -> &'static str {
        self.0.id
    }
    fn languages(&self) -> Vec<&'static str> {
        vec![self.0.language]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let spec = self.0;
        let source_files = ctx.files_with_extensions(root, spec.extensions);
        let manifests: Vec<&str> = spec
            .manifests
            .iter()
            .copied()
            .filter(|m| manifest_matches(ctx, root, m))
            .collect();
        let primary_manifest = [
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
        ]
        .iter()
        .any(|m| ctx.has(root, m));
        if source_files.is_empty() {
            return Vec::new();
        }
        if manifests.is_empty() && (primary_manifest || has_build_system_manifest(ctx, root)) {
            return Vec::new();
        }
        let entry = spec
            .entry_names
            .iter()
            .find(|n| ctx.has(root, n))
            .map(|n| (*n).to_string())
            .or_else(|| source_files.iter().find(|f| !f.contains('/')).cloned())
            .unwrap_or_else(|| source_files[0].clone());
        let mut evidence: Vec<String> =
            manifests.iter().map(|m| format!("manifest: {m}")).collect();
        evidence.push(format!(
            "{} {}. source file(s)",
            source_files.len(),
            spec.language
        ));
        evidence.push(format!("entry: {entry}"));
        let mut detection = new_detection(
            spec.id,
            spec.language,
            spec.ecosystem,
            root,
            if manifests.is_empty() { 0.68 } else { 0.94 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = spec.package_manager.map(str::to_string);
        detection.build_system = Some(spec.build_system.into());
        detection.kind = spec.runtime_kind;
        detection.toolchains = vec![spec.toolchain_id.into()];
        let name = if root == "." {
            "app".to_string()
        } else {
            root.rsplit('/').next().unwrap_or("app").to_string()
        };
        detection.metadata.insert("entry".into(), entry);
        detection.metadata.insert("name".into(), name);
        detection
            .metadata
            .insert("sources".into(), source_files.join("\n"));
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let spec = self.0;
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let entry = detection.metadata.get("entry").cloned().unwrap_or_else(|| {
            spec.entry_names
                .first()
                .copied()
                .unwrap_or("main")
                .to_string()
        });
        let name = detection
            .metadata
            .get("name")
            .cloned()
            .unwrap_or_else(|| "app".into());
        let sources: Vec<String> = detection
            .metadata
            .get("sources")
            .map(|s| {
                s.lines()
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut plan = base_plan(detection);
        plan.toolchains
            .push(toolchain(spec.toolchain_id, spec.executables, None));
        for (id, executables) in spec.extra_toolchains {
            plan.toolchains.push(toolchain(id, executables, None));
        }
        plan.package_manager = spec.package_manager.map(str::to_string);
        plan.build_system = Some(spec.build_system.into());
        let mut deps = Vec::new();
        if let Some(install) = spec.install_argv {
            let triggered =
                spec.install_always || spec.install_trigger.iter().any(|f| ctx.has(root, f));
            if triggered {
                let args = expand_args(install, ctx, root, &entry, &sources, &name);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let outputs: Vec<String> = spec
                    .install_outputs
                    .iter()
                    .map(|p| ctx.global(root, p))
                    .collect();
                let out_refs: Vec<&str> = outputs.iter().map(String::as_str).collect();
                let mut stage = StageDraft::new(
                    "install",
                    StageKind::Install,
                    vec![CommandDraft::argv(refs)],
                )
                .with_desc(&format!("Install {} dependencies", spec.language))
                .in_dir(root)
                .with_network(StageNetwork::Registries)
                .outputs(&out_refs)
                .cache_paths(&out_refs);
                if spec.id == "julia" {
                    let depot = ctx.global(root, ".lingopack/julia-depot");
                    stage
                        .environment
                        .insert("JULIA_DEPOT_PATH".into(), format!("${{WORKSPACE}}/{depot}"));
                    stage = stage.package_store_paths("julia", &out_refs);
                }
                stage.inputs = if spec.id == "julia" {
                    manifest_inputs(
                        ctx,
                        root,
                        &["Project.toml", "JuliaProject.toml", "Manifest.toml"],
                    )
                } else {
                    vec![global_root.clone()]
                };
                plan.cache_paths.extend(outputs);
                plan.stages.push(stage);
                deps.push("install".into());
            }
        }
        let build_argv = if spec.build_argv.is_empty() {
            vec!["true".to_string()]
        } else {
            expand_args(spec.build_argv, ctx, root, &entry, &sources, &name)
        };
        let incremental_paths = spec.incremental_paths(root, &entry);
        let refs: Vec<&str> = build_argv.iter().map(String::as_str).collect();
        // Output artifacts live in `.lingopack/out`, which is also the parent
        // directory for single-file outputs on providers that write
        // `{out}`. Compilers such as fpc refuse to write into a missing
        // directory and ocamlopt/solc fail at link/output time, so make sure
        // the directory exists before invoking the toolchain.
        let build_command = if spec.artifact == ArtifactMode::Out
            && !(build_argv.len() == 1 && build_argv[0] == "true")
        {
            let out_dir = ctx.global(root, ".lingopack/out");
            let mut directories = vec![out_dir.clone()];
            directories.extend(incremental_paths.iter().cloned());
            let mkdirs = directories
                .iter()
                .map(|dir| shell_quote(dir))
                .collect::<Vec<_>>()
                .join(" ");
            let script = format!(
                "mkdir -p {} && exec {}",
                mkdirs,
                build_argv
                    .iter()
                    .map(|arg| shell_quote(arg))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            CommandDraft::shell(script)
        } else {
            CommandDraft::argv(refs)
        };
        let mut build_stage = StageDraft::new("build", StageKind::Build, vec![build_command])
            .with_desc(&format!("Build the {} application", spec.language))
            .in_dir(root);
        build_stage.inputs = vec![global_root.clone()];
        build_stage.depends_on = deps;
        if !incremental_paths.is_empty() {
            build_stage.cache.incremental_paths = incremental_paths.clone();
        }
        if spec.build_network {
            build_stage = build_stage.with_network(StageNetwork::Registries);
        }
        let (artifact, runtime_workdir, runtime_command, output_dir) = match spec.artifact {
            ArtifactMode::Root => {
                let mut exclude = vec![
                    ctx.global(root, ".lingopack"),
                    ctx.global(root, "lingopack-output"),
                    ctx.global(root, "node_modules"),
                    root_glob(root, "**/__pycache__"),
                ];
                if spec.id == "clojure" {
                    exclude.push(ctx.global(root, ".cpcache"));
                }
                if spec.id == "racket" {
                    exclude.push(ctx.global(root, "compiled"));
                }
                if spec.id == "julia" {
                    // The package depot inside `.lingopack` is runtime input
                    // when a project declares Julia dependencies.
                    exclude.retain(|p| p != &ctx.global(root, ".lingopack"));
                }
                exclude.retain(|p| !p.is_empty());
                (
                    ArtifactDraft {
                        include: vec![global_root.clone()],
                        exclude,
                        auto_discover: false,
                    },
                    global_root.clone(),
                    expand_args(spec.runtime_argv, ctx, root, &entry, &sources, &name),
                    Some(global_root.clone()),
                )
            }
            ArtifactMode::Out => {
                let out_dir = ctx.global(root, ".lingopack/out");
                (
                    ArtifactDraft {
                        include: vec![out_dir.clone()],
                        exclude: Vec::new(),
                        auto_discover: false,
                    },
                    global_root.clone(),
                    expand_args(spec.runtime_argv, ctx, root, &entry, &sources, &name),
                    Some(out_dir.clone()),
                )
            }
        };
        // Cache compiled outputs when they live in a declared output directory.
        if let Some(out_dir) = &output_dir {
            if out_dir != &global_root {
                build_stage.outputs = vec![out_dir.clone()];
                build_stage.cache.paths = vec![out_dir.clone()];
                build_stage.cache.enabled = true;
                plan.cache_paths.push(out_dir.clone());
            } else if spec.validation_only()
                || !incremental_paths.is_empty()
                || (build_argv.len() == 1 && build_argv[0] == "true")
            {
                // Pure syntax checks and no-op validation stages have no output
                // files, but caching their successful result lets warm builds
                // skip repeating the check.
                build_stage.cache.enabled = true;
            } else {
                build_stage.cache.enabled = false;
            }
        } else {
            build_stage.cache.enabled = false;
        }
        plan.stages.push(build_stage);
        plan.artifact = artifact;
        plan.output_directory = output_dir;
        let cmd_refs: Vec<&str> = runtime_command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(spec.runtime_kind, &cmd_refs, &runtime_workdir);
        if spec.runtime_kind == RuntimeKind::Server {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("8080"),
                    "TCP port the application should listen on",
                ));
        }
        plan.runtime_kind = spec.runtime_kind;
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

const EMPTY: &[&str] = &[];
const EMPTY_TC: &[(&str, &[&str])] = &[];

static TABLES: &[TableSpec] = &[
    TableSpec { id: "cobol", language: "COBOL", ecosystem: "mainframe", extensions: &["cob", "cbl", "cobol"], manifests: EMPTY, entry_names: &["main.cob", "main.cbl", "program.cob", "program.cbl"], toolchain_id: "cobc", executables: &["cobc"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["cobc", "-x", "-O2", "-o", "{out}", "{srcs}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: None, build_system: "cobc" },
    TableSpec { id: "fortran", language: "Fortran", ecosystem: "scientific", extensions: &["f", "f90", "f95", "f03", "f08", "for"], manifests: EMPTY, entry_names: &["main.f90", "main.f", "program.f90", "src/main.f90"], toolchain_id: "gfortran", executables: &["gfortran"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["gfortran", "-O2", "-J", ".lingopack/fortran-mod", "-o", "{out}", "{srcs}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: None, build_system: "gfortran" },
    TableSpec { id: "pascal", language: "Pascal", ecosystem: "compiled", extensions: &["pas", "pp", "dpr"], manifests: EMPTY, entry_names: &["main.pas", "program.pas", "src/main.pas"], toolchain_id: "fpc", executables: &["fpc"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["fpc", "-O2", "-FU.lingopack/fpc-cache", "-FE.lingopack/out", "-oapp", "{entry}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: None, build_system: "fpc" },
    TableSpec { id: "scheme", language: "Scheme", ecosystem: "functional", extensions: &["scm", "ss", "sld"], manifests: EMPTY, entry_names: &["main.scm", "main.ss", "src/main.scm"], toolchain_id: "guile", executables: &["guile"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: EMPTY, build_network: false, runtime_argv: &["guile", "-s", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: None, build_system: "guile" },
    TableSpec { id: "racket", language: "Racket", ecosystem: "functional", extensions: &["rkt"], manifests: EMPTY, entry_names: &["main.rkt", "src/main.rkt"], toolchain_id: "racket", executables: &["racket", "raco"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["raco", "make", "{entry}"], build_network: false, runtime_argv: &["racket", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("raco pkg"), build_system: "raco" },
    TableSpec { id: "lua", language: "Lua", ecosystem: "scripting", extensions: &["lua"], manifests: EMPTY, entry_names: &["main.lua", "init.lua", "src/main.lua"], toolchain_id: "lua", executables: &["lua", "luac"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["luac", "-p", "{srcs}"], build_network: false, runtime_argv: &["lua", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("luarocks"), build_system: "luac" },
    TableSpec { id: "perl", language: "Perl", ecosystem: "scripting", extensions: &["pl", "pm", "t"], manifests: EMPTY, entry_names: &["main.pl", "app.pl", "script.pl", "src/main.pl"], toolchain_id: "perl", executables: &["perl"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["perl", "-c", "{entry}"], build_network: false, runtime_argv: &["perl", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("cpan"), build_system: "perl" },
    TableSpec { id: "tcl", language: "Tcl", ecosystem: "scripting", extensions: &["tcl"], manifests: EMPTY, entry_names: &["main.tcl", "app.tcl", "src/main.tcl"], toolchain_id: "tcl", executables: &["tclsh"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: EMPTY, build_network: false, runtime_argv: &["tclsh", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("tcllib"), build_system: "tclsh" },
    TableSpec { id: "powershell", language: "PowerShell", ecosystem: "scripting", extensions: &["ps1", "psm1", "psd1"], manifests: EMPTY, entry_names: &["main.ps1", "app.ps1", "run.ps1", "script.ps1"], toolchain_id: "powershell", executables: &["pwsh"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["pwsh", "-NoProfile", "-NonInteractive", "-Command", "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{entry}',[ref]$null,[ref]$e); if($e.Count -gt 0){$e | ForEach-Object { Write-Error $_ }; exit 1}"], build_network: false, runtime_argv: &["pwsh", "-NoProfile", "-File", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("psresourceget"), build_system: "pwsh" },
    TableSpec { id: "nim", language: "Nim", ecosystem: "compiled", extensions: &["nim", "nims"], manifests: &["*.nimble"], entry_names: &["src/main.nim", "main.nim", "app.nim"], toolchain_id: "nim", executables: &["nim"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["nim", "c", "--nimcache:.lingopack/nimcache", "-d:release", "-o:{out}", "{entry}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: Some("nimble"), build_system: "nim" },
    TableSpec { id: "dlang", language: "D", ecosystem: "compiled", extensions: &["d", "di"], manifests: &["dub.json", "dub.sdl"], entry_names: &["source/app.d", "src/main.d", "main.d"], toolchain_id: "ldc2", executables: &["ldc2"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["ldc2", "-O3", "-od=.lingopack/d-obj", "-of={out}", "{srcs}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: Some("dub"), build_system: "ldc2" },
    TableSpec { id: "julia", language: "Julia", ecosystem: "scientific", extensions: &["jl"], manifests: &["Project.toml", "JuliaProject.toml"], entry_names: &["main.jl", "src/main.jl", "src/app.jl"], toolchain_id: "julia", executables: &["julia"], extra_toolchains: EMPTY_TC, install_argv: Some(&["julia", "--startup-file=no", "-e", "using Pkg; Pkg.instantiate()"]), install_trigger: &["Manifest.toml", "Project.toml"], install_always: false, install_outputs: &[".lingopack/julia-depot"], build_argv: EMPTY, build_network: false, runtime_argv: &["/bin/sh", "-c", "JULIA_DEPOT_PATH=\"$PWD/.lingopack/julia-depot\" exec julia --startup-file=no --history-file=no \"$1\"", "sh", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("pkg"), build_system: "julia" },
    TableSpec { id: "r", language: "R", ecosystem: "scientific", extensions: &["r", "R"], manifests: &["DESCRIPTION", "renv.lock"], entry_names: &["main.R", "app.R", "src/main.R"], toolchain_id: "r", executables: &["Rscript"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["Rscript", "-e", "parse(file='{entry}')"], build_network: false, runtime_argv: &["Rscript", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("renv"), build_system: "Rscript" },
    TableSpec { id: "ocaml", language: "OCaml", ecosystem: "functional", extensions: &["ml", "mli"], manifests: &["dune-project"], entry_names: &["main.ml", "bin/main.ml", "src/main.ml"], toolchain_id: "ocaml", executables: &["ocamlopt"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["ocamlopt", "-o", "{out}", "{srcs}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: Some("opam"), build_system: "ocamlopt" },
    TableSpec { id: "clojure", language: "Clojure", ecosystem: "functional", extensions: &["clj", "cljs", "cljc", "edn"], manifests: &["deps.edn", "project.clj"], entry_names: &["src/main.clj", "main.clj", "src/core.clj"], toolchain_id: "clojure", executables: &["clojure"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["clojure", "-P"], build_network: true, runtime_argv: &["clojure", "-M", "-i", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("clojure cli"), build_system: "clojure" },
    TableSpec { id: "ada", language: "Ada", ecosystem: "systems", extensions: &["adb", "ads"], manifests: &["*.gpr"], entry_names: &["main.adb", "src/main.adb"], toolchain_id: "gnat", executables: &["gnatmake"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["gnatmake", "-O2", "-D", ".lingopack/out", "-o", "{out}", "{entry}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: Some("alire"), build_system: "gnatmake" },
    TableSpec { id: "prolog", language: "Prolog", ecosystem: "logic", extensions: &["pro", "prolog"], manifests: EMPTY, entry_names: &["main.pro", "main.pl", "program.pro", "program.pl"], toolchain_id: "swipl", executables: &["swipl"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: EMPTY, build_network: false, runtime_argv: &["swipl", "-q", "-s", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: Some("pack"), build_system: "swipl" },
    TableSpec { id: "smalltalk", language: "Smalltalk", ecosystem: "specialized", extensions: &["st"], manifests: EMPTY, entry_names: &["main.st", "app.st"], toolchain_id: "gst", executables: &["gst"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: EMPTY, build_network: false, runtime_argv: &["gst", "{entry}"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Root, package_manager: None, build_system: "gst" },
    TableSpec { id: "solidity", language: "Solidity", ecosystem: "smart-contracts", extensions: &["sol"], manifests: &["foundry.toml", "hardhat.config.js", "truffle-config.js"], entry_names: &["contracts/Main.sol", "src/Main.sol"], toolchain_id: "solc", executables: &["solc"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["solc", "--optimize", "--bin", "--abi", "-o", ".lingopack/out", "{entry}"], build_network: false, runtime_argv: EMPTY, runtime_kind: RuntimeKind::Library, artifact: ArtifactMode::Out, package_manager: Some("solc"), build_system: "solc" },
    TableSpec { id: "cuda", language: "CUDA", ecosystem: "accelerated", extensions: &["cu"], manifests: EMPTY, entry_names: &["main.cu", "src/main.cu"], toolchain_id: "nvcc", executables: &["nvcc"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["nvcc", "-O3", "-o", "{out}", "{srcs}"], build_network: false, runtime_argv: &["./.lingopack/out/app"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: None, build_system: "nvcc" },
    TableSpec { id: "verilog", language: "Verilog", ecosystem: "hardware", extensions: &["v", "sv"], manifests: EMPTY, entry_names: &["top.v", "main.v", "src/top.v", "top.sv", "main.sv"], toolchain_id: "iverilog", executables: &["iverilog"], extra_toolchains: EMPTY_TC, install_argv: None, install_trigger: EMPTY, install_always: false, install_outputs: EMPTY, build_argv: &["iverilog", "-g2012", "-o", ".lingopack/out/app.vvp", "{srcs}"], build_network: false, runtime_argv: &["vvp", ".lingopack/out/app.vvp"], runtime_kind: RuntimeKind::Cli, artifact: ArtifactMode::Out, package_manager: None, build_system: "iverilog" },
];

pub fn table_providers() -> Vec<Box<dyn Provider>> {
    TABLES
        .iter()
        .map(|spec| Box::new(TableProvider(spec)) as Box<dyn Provider>)
        .collect()
}

// ---------------------------------------------------------------------------
// Shell scripts
// ---------------------------------------------------------------------------

pub struct ShellProvider;

fn is_executable(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn shebang_interpreter(text: &str) -> Option<&'static str> {
    let first = text.lines().next()?.trim();
    let rest = first.strip_prefix("#!")?.trim();
    if rest.contains("bash") {
        Some("bash")
    } else if rest.contains("zsh") {
        Some("zsh")
    } else if rest.contains("fish") {
        Some("fish")
    } else if rest.contains("sh") {
        Some("sh")
    } else {
        None
    }
}

impl Provider for ShellProvider {
    fn id(&self) -> &'static str {
        "shell"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Shell", "Bash", "Zsh", "Fish"]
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
            "Gemfile",
            "composer.json",
            "mix.exs",
            "gleam.toml",
            "Package.swift",
            "build.zig",
            "pubspec.yaml",
            "shard.yml",
            "index.html",
            "Staticfile",
            "CMakeLists.txt",
            "Makefile",
        ];
        if primary.iter().any(|m| ctx.has(root, m)) || has_build_system_manifest(ctx, root) {
            return Vec::new();
        }
        let candidates = [
            "main.sh",
            "run.sh",
            "entrypoint.sh",
            "start.sh",
            "main.bash",
            "main.zsh",
            "main.fish",
            "app.sh",
            "script.sh",
        ];
        let mut entry = None;
        let mut interpreter = "sh";
        for candidate in candidates {
            if ctx.has(root, candidate) {
                entry = Some((*candidate).to_string());
                interpreter = if candidate.ends_with(".bash") {
                    "bash"
                } else if candidate.ends_with(".zsh") {
                    "zsh"
                } else if candidate.ends_with(".fish") {
                    "fish"
                } else {
                    ctx.read_at(root, candidate)
                        .and_then(|t| shebang_interpreter(&t))
                        .unwrap_or("bash")
                };
                break;
            }
        }
        if entry.is_none() {
            let mut scripts = Vec::new();
            for rel in ctx.rel_files(root) {
                let lower = rel.to_ascii_lowercase();
                if lower.ends_with(".sh")
                    || lower.ends_with(".bash")
                    || lower.ends_with(".zsh")
                    || lower.ends_with(".fish")
                {
                    scripts.push(rel);
                }
            }
            scripts.sort();
            if scripts.len() == 1 && !scripts[0].contains('/') {
                let rel = scripts.remove(0);
                interpreter = ctx
                    .read_at(root, &rel)
                    .and_then(|t| shebang_interpreter(&t))
                    .unwrap_or_else(|| {
                        if rel.ends_with(".zsh") {
                            "zsh"
                        } else if rel.ends_with(".fish") {
                            "fish"
                        } else {
                            "bash"
                        }
                    });
                entry = Some(rel);
            }
        }
        let Some(entry) = entry else {
            return Vec::new();
        };
        let language = match interpreter {
            "bash" => "Bash",
            "zsh" => "Zsh",
            "fish" => "Fish",
            _ => "Shell",
        };
        let text = ctx.read_at(root, &entry).unwrap_or_default();
        let executable = is_executable(&ctx.root.join(ctx.global(root, &entry)));
        let mut evidence = vec![
            format!("script: {entry}"),
            format!("interpreter: {interpreter}"),
        ];
        if executable {
            evidence.push("executable bit set".into());
        }
        if text.starts_with("#!") {
            evidence.push("shebang present".into());
        }
        let mut detection = new_detection(
            "shell",
            language,
            "scripting",
            root,
            if text.starts_with("#!") || executable {
                0.9
            } else {
                0.7
            },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.build_system = Some(interpreter.into());
        detection.toolchains = vec![interpreter.into()];
        detection.kind = if [
            "http.server",
            "ncat -l",
            "socat TCP-LISTEN",
            ".listen",
            "--listen",
        ]
        .iter()
        .any(|n| text.contains(n))
        {
            RuntimeKind::Server
        } else {
            RuntimeKind::Cli
        };
        detection.metadata.insert("entry".into(), entry);
        detection
            .metadata
            .insert("interpreter".into(), interpreter.into());
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let entry = detection
            .metadata
            .get("entry")
            .cloned()
            .unwrap_or_else(|| "main.sh".into());
        let interpreter = detection
            .metadata
            .get("interpreter")
            .cloned()
            .unwrap_or_else(|| "sh".into());
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("shell", &[interpreter.as_str()], None)];
        plan.build_system = Some(interpreter.clone());
        let check = if interpreter == "sh" {
            "sh"
        } else {
            interpreter.as_str()
        };
        let mut build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv([check, "-n", entry.as_str()])],
        )
        .with_desc("Validate shell script syntax")
        .in_dir(root);
        build.inputs = vec![global_root.clone()];
        plan.stages.push(build);
        let kind = detection.kind;
        let command = [interpreter.clone(), entry];
        let refs: Vec<&str> = command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &refs, &global_root);
        plan.runtime_kind = kind;
        if kind == RuntimeKind::Server {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("8080"),
                    "TCP port the application should listen on",
                ));
        }
        plan.artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: vec![
                ctx.global(root, ".lingopack"),
                ctx.global(root, "lingopack-output"),
            ],
            auto_discover: false,
        };
        plan.output_directory = Some(global_root);
        Ok(plan)
    }
}

// ---------------------------------------------------------------------------
// Elixir and Gleam
// ---------------------------------------------------------------------------

pub struct ElixirProvider;

impl Provider for ElixirProvider {
    fn id(&self) -> &'static str {
        "elixir"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Elixir"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_mix = ctx.has(root, "mix.exs");
        let files = ctx.files_with_extensions(root, &["ex", "exs"]);
        if !has_mix && files.is_empty() {
            return Vec::new();
        }
        if !has_mix && files.iter().any(|f| f.ends_with(".ex")) { /* mix project without mix.exs is unusual but still detectable */
        }
        let mut evidence = Vec::new();
        if has_mix {
            evidence.push("mix.exs".into());
        }
        if ctx.has(root, "mix.lock") {
            evidence.push("mix.lock".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Elixir source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "elixir",
            "Elixir",
            "beam",
            root,
            if has_mix { 0.96 } else { 0.78 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = has_mix.then(|| "mix".into());
        detection.build_system = Some(if has_mix { "mix" } else { "elixir" }.into());
        detection.toolchains = vec!["elixir".into()];
        detection.kind = if has_mix {
            RuntimeKind::Server
        } else {
            RuntimeKind::Cli
        };
        detection.metadata.insert(
            "has_mix".into(),
            if has_mix {
                "true".into()
            } else {
                "false".into()
            },
        );
        let entry = ctx
            .first_existing(root, &["main.exs", "app.exs", "lib/app.ex", "lib/main.ex"])
            .or_else(|| files.into_iter().find(|f| f.ends_with(".exs")))
            .unwrap_or_else(|| "main.exs".into());
        detection.metadata.insert("entry".into(), entry);
        let declares_deps = ctx
            .read_at(root, "mix.exs")
            .is_some_and(|text| text.contains("defp deps") || text.contains("def deps"));
        if ctx.has(root, "mix.lock") || declares_deps {
            detection
                .metadata
                .insert("has_dependencies".into(), "true".into());
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let has_mix = detection
            .metadata
            .get("has_mix")
            .is_some_and(|v| v == "true");
        let entry = detection
            .metadata
            .get("entry")
            .cloned()
            .unwrap_or_else(|| "main.exs".into());
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("elixir", &["elixir", "mix"], None)];
        plan.package_manager = has_mix.then(|| "mix".into());
        plan.build_system = Some(if has_mix { "mix" } else { "elixir" }.into());
        let mut deps = Vec::new();
        if has_mix {
            let env = format!("${{WORKSPACE}}/{}", ctx.global(root, ".lingopack/hex"));
            let hex = ctx.global(root, ".lingopack/hex");
            let build_dir = ctx.global(root, "_build");
            if ctx.has(root, "mix.lock") || detection.metadata.contains_key("has_dependencies") {
                let mut install = StageDraft::new(
                    "install",
                    StageKind::Install,
                    vec![CommandDraft::argv(["mix", "deps.get"])],
                )
                .with_desc("Fetch Mix dependencies")
                .in_dir(root)
                .with_network(StageNetwork::Registries)
                .outputs(&[ctx.global(root, "deps").as_str(), hex.as_str()])
                .cache_paths(&[ctx.global(root, "deps").as_str(), hex.as_str()])
                .env("MIX_HOME", &env)
                .env("HEX_HOME", &env)
                .env("MIX_ENV", "prod");
                install.inputs = manifest_inputs(
                    ctx,
                    root,
                    &["mix.exs", "mix.lock", "**/mix.exs", "**/mix.lock"],
                );
                install = install.package_store_paths("hex", &[hex.as_str()]);
                plan.stages.push(install);
                plan.cache_paths.push(ctx.global(root, "deps"));
                plan.cache_paths.push(hex);
                deps.push("install".into());
            }
            let mut build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv(["mix", "compile"])],
            )
            .with_desc("Compile the Mix project")
            .in_dir(root)
            .env("MIX_ENV", "prod")
            .env("MIX_HOME", &env)
            .env("HEX_HOME", &env)
            .outputs(&[build_dir.as_str()])
            .cache_paths(&[build_dir.as_str()])
            .incremental_cache_paths(&[build_dir.as_str()]);
            build.inputs = vec![global_root.clone()];
            build.depends_on = deps;
            plan.stages.push(build);
            plan.cache_paths.push(build_dir);
            let can_release = ctx.has(root, "config/runtime.exs") || ctx.has(root, "rel");
            if can_release {
                let app = ctx
                    .read_at(root, "mix.exs")
                    .and_then(|t| t.split("app:").nth(1).map(str::to_string))
                    .and_then(|rest| {
                        rest.trim_start().strip_prefix(':').map(|s| {
                            s.chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                .collect::<String>()
                        })
                    })
                    .unwrap_or_else(|| "app".into());
                let release = StageDraft::new(
                    "release",
                    StageKind::Finalize,
                    vec![CommandDraft::argv(["mix", "release", "--overwrite"])],
                )
                .with_desc("Assemble an OTP release")
                .in_dir(root)
                .after("build")
                .env("MIX_ENV", "prod")
                .env("MIX_HOME", &env)
                .env("HEX_HOME", &env)
                .outputs(&[ctx.global(root, "_build/prod/rel").as_str()])
                .cache_paths(&[ctx.global(root, "_build/prod/rel").as_str()])
                .incremental_cache_paths(&[ctx.global(root, "_build/prod/rel").as_str()]);
                let mut release = release;
                release.inputs = vec![global_root.clone()];
                plan.stages.push(release);
                let rel_dir = ctx.global(root, &format!("_build/prod/rel/{app}"));
                plan.artifact = ArtifactDraft {
                    include: vec![rel_dir.clone()],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                plan.runtime = runtime_draft(
                    RuntimeKind::Server,
                    &[&format!("./_build/prod/rel/{app}/bin/{app}"), "start"],
                    &global_root,
                );
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        Some("4000"),
                        "TCP port the application should listen on",
                    ));
                plan.runtime_kind = RuntimeKind::Server;
                plan.output_directory = Some(rel_dir);
            } else {
                plan.artifact = ArtifactDraft {
                    include: vec![global_root.clone()],
                    exclude: vec![
                        ctx.global(root, ".lingopack"),
                        root_glob(root, "**/__pycache__"),
                    ],
                    auto_discover: false,
                };
                plan.runtime = runtime_draft(
                    RuntimeKind::Server,
                    &["mix", "run", "--no-halt"],
                    &global_root,
                );
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        Some("4000"),
                        "TCP port the application should listen on",
                    ));
                plan.runtime_kind = RuntimeKind::Server;
                plan.output_directory = Some(global_root);
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "MIX_ENV",
                        Some("prod"),
                        "Mix environment",
                    ));
            }
        } else {
            let build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv([
                    "elixir",
                    "-e",
                    &format!(
                        "Code.string_to_quoted!(File.read!(\"{}\"))",
                        entry.replace('"', "")
                    ),
                ])],
            )
            .with_desc("Parse Elixir source")
            .in_dir(root);
            let mut build = build;
            build.inputs = vec![global_root.clone()];
            plan.stages.push(build);
            plan.artifact = ArtifactDraft {
                include: vec![global_root.clone()],
                exclude: vec![
                    ctx.global(root, ".lingopack"),
                    ctx.global(root, "lingopack-output"),
                ],
                auto_discover: false,
            };
            plan.runtime =
                runtime_draft(RuntimeKind::Cli, &["elixir", entry.as_str()], &global_root);
            plan.runtime_kind = RuntimeKind::Cli;
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct GleamProvider;

impl Provider for GleamProvider {
    fn id(&self) -> &'static str {
        "gleam"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Gleam"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_manifest = ctx.has(root, "gleam.toml");
        let files = ctx.files_with_extensions(root, &["gleam"]);
        if !has_manifest && files.is_empty() {
            return Vec::new();
        }
        let mut evidence = Vec::new();
        if has_manifest {
            evidence.push("gleam.toml".into());
        }
        if ctx.has(root, "manifest.toml") {
            evidence.push("manifest.toml".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Gleam source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "gleam",
            "Gleam",
            "beam",
            root,
            0.96,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some("gleam".into());
        detection.build_system = Some("gleam".into());
        detection.toolchains = vec!["gleam".into()];
        detection.kind = RuntimeKind::Cli;
        let declares_deps = ctx
            .read_at(root, "gleam.toml")
            .is_some_and(|text| toml_section_has_entries(&text, "dependencies"));
        if ctx.has(root, "manifest.toml") || declares_deps {
            detection
                .metadata
                .insert("has_dependencies".into(), "true".into());
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("gleam", &["gleam"], None)];
        plan.package_manager = Some("gleam".into());
        plan.build_system = Some("gleam".into());
        let mut deps = Vec::new();
        // Gleam writes downloaded packages to `build/packages` (and locks them
        // in `manifest.toml`); there is no documented GLEAM_CACHE override.
        let cache = ctx.global(root, "build/packages");
        if detection.metadata.contains_key("has_dependencies") {
            let mut install = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::argv(["gleam", "deps", "download"])],
            )
            .with_desc("Download Gleam dependencies")
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&[cache.as_str()])
            .cache_paths(&[cache.as_str()]);
            install.inputs = manifest_inputs(ctx, root, &["gleam.toml", "manifest.toml"]);
            install = install.package_store_paths("gleam", &[cache.as_str()]);
            plan.stages.push(install);
            plan.cache_paths.push(cache);
            deps.push("install".into());
        }
        let build_dir = ctx.global(root, "build");
        let mut build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(["gleam", "build"])],
        )
        .with_desc("Compile the Gleam project")
        .in_dir(root)
        .outputs(&[build_dir.as_str()])
        .cache_paths(&[build_dir.as_str()])
        .incremental_cache_paths(&[build_dir.as_str()]);
        build.inputs = vec![global_root.clone()];
        build.depends_on = deps;
        plan.stages.push(build);
        plan.cache_paths.push(build_dir);
        plan.artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: vec![ctx.global(root, ".lingopack")],
            auto_discover: false,
        };
        plan.runtime = runtime_draft(RuntimeKind::Cli, &["gleam", "run"], &global_root);
        plan.runtime_kind = RuntimeKind::Cli;
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct HaskellProvider;

impl Provider for HaskellProvider {
    fn id(&self) -> &'static str {
        "haskell"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Haskell"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let files = ctx.files_with_extensions(root, &["hs", "lhs"]);
        let has_cabal = ctx.rel_files(root).iter().any(|f| f.ends_with(".cabal"));
        let has_stack = ctx.has(root, "stack.yaml");
        if files.is_empty() && !has_cabal && !has_stack {
            return Vec::new();
        }
        if has_primary_manifest(ctx, root) && !has_cabal && !has_stack {
            return Vec::new();
        }
        let cabal = has_cabal;
        let mut evidence = Vec::new();
        if has_cabal {
            evidence.push("Cabal package file".into());
        }
        if has_stack {
            evidence.push("stack.yaml".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Haskell source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "haskell",
            "Haskell",
            "functional",
            root,
            0.94,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some(
            if has_stack && !cabal {
                "stack"
            } else {
                "cabal"
            }
            .into(),
        );
        detection.build_system = Some(
            if has_stack && !cabal {
                "stack"
            } else {
                "cabal"
            }
            .into(),
        );
        detection.toolchains = vec![if has_stack && !cabal {
            "stack".into()
        } else {
            "ghc".into()
        }];
        detection.kind = RuntimeKind::Cli;
        detection.metadata.insert(
            "cabal".into(),
            if cabal { "true".into() } else { "false".into() },
        );
        vector_entry(ctx, root, files, &mut detection);
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        let stack = detection.package_manager.as_deref() == Some("stack");
        let has_cabal = detection.metadata.get("cabal").map(String::as_str) == Some("true");
        if stack {
            plan.toolchains = vec![toolchain("stack", &["stack"], None)];
        } else if has_cabal {
            plan.toolchains = vec![toolchain("ghc", &["ghc", "cabal"], None)];
        } else {
            // Bare .hs projects without Cabal/Stack metadata compile directly
            // with GHC, fully offline and self-contained in the artifact.
            plan.toolchains = vec![toolchain("ghc", &["ghc"], None)];
            let entry = detection
                .metadata
                .get("entry")
                .map(String::as_str)
                .unwrap_or("Main.hs");
            let argv = vec![
                "ghc",
                "-O2",
                "-outputdir",
                ".lingopack/out",
                "-o",
                ".lingopack/out/app",
                entry,
            ];
            let mut build =
                StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(argv)])
                    .with_desc("Compile the Haskell program with GHC")
                    .in_dir(root)
                    .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
                    .cache_paths(&[ctx.global(root, ".lingopack/out").as_str()])
                    .incremental_cache_paths(&[ctx.global(root, ".lingopack/out").as_str()]);
            build.inputs = vec![global_root.clone()];
            plan.stages.push(build);
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::Cli, &["./.lingopack/out/app"], &global_root);
            plan.runtime_kind = RuntimeKind::Cli;
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        let build_argv: Vec<&str> = if stack {
            vec!["stack", "build"]
        } else {
            vec!["cabal", "build", "all", "-j"]
        };
        let build_dir = if stack {
            ctx.global(root, ".stack-work")
        } else {
            ctx.global(root, "dist-newstyle")
        };
        let mut build = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(build_argv)],
        )
        .with_desc("Build the Haskell project")
        .in_dir(root)
        .with_network(StageNetwork::Registries)
        .outputs(&[build_dir.as_str()])
        .cache_paths(&[build_dir.as_str()])
        .incremental_cache_paths(&[build_dir.as_str()]);
        build.inputs = vec![global_root.clone()];
        plan.cache_paths.push(build_dir);
        plan.stages.push(build);
        plan.artifact = ArtifactDraft {
            include: vec![global_root.clone()],
            exclude: vec![
                ctx.global(root, ".lingopack"),
                ctx.global(root, "dist-newstyle"),
                ctx.global(root, ".stack-work"),
            ],
            auto_discover: false,
        };
        let runtime: Vec<&str> = if stack {
            vec!["stack", "exec", "--", "app"]
        } else {
            vec!["cabal", "run"]
        };
        plan.runtime = runtime_draft(RuntimeKind::Cli, &runtime, &global_root);
        plan.runtime_kind = RuntimeKind::Cli;
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

fn vector_entry(ctx: &RepoContext, root: &str, files: Vec<String>, detection: &mut Detection) {
    let entry = ctx
        .first_existing(root, &["app/Main.hs", "src/Main.hs", "Main.hs", "main.hs"])
        .or_else(|| files.into_iter().find(|f| f.ends_with("Main.hs")))
        .unwrap_or_else(|| "Main.hs".into());
    detection.metadata.insert("entry".into(), entry);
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
    fn table_provider_compilers_declare_incremental_caches() {
        for (id, entry, expected) in [
            ("nim", "src/main.nim", ".lingopack/nimcache"),
            ("dlang", "source/app.d", ".lingopack/d-obj"),
            ("fortran", "main.f90", ".lingopack/fortran-mod"),
            ("pascal", "main.pas", ".lingopack/fpc-cache"),
            ("clojure", "src/main.clj", ".cpcache"),
            ("racket", "main.rkt", "compiled"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), entry, "x");
            let files = collect_test_files(dir.path());
            let ctx = RepoContext {
                root: dir.path(),
                files: &files,
            };
            let provider = table_providers()
                .into_iter()
                .find(|provider| provider.id() == id)
                .unwrap();
            let detection = provider.detect(&ctx, ".").into_iter().next().unwrap();
            let plan = provider.plan(&ctx, &detection).unwrap();
            let build = plan
                .stages
                .iter()
                .find(|stage| stage.id == "build")
                .unwrap();
            assert!(
                build.cache.enabled,
                "{id} incremental cache requires a cacheable build stage"
            );
            assert!(
                build.cache.incremental_paths.iter().any(|p| p == expected),
                "{id} missing incremental path {expected}: {:?}",
                build.cache.incremental_paths
            );
        }
    }

    #[test]
    fn validation_only_table_languages_cache_successful_checks() {
        for (id, entry) in [
            ("perl", "main.pl"),
            ("lua", "main.lua"),
            ("powershell", "main.ps1"),
            ("r", "main.R"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), entry, "x");
            let files = collect_test_files(dir.path());
            let ctx = RepoContext {
                root: dir.path(),
                files: &files,
            };
            let provider = table_providers()
                .into_iter()
                .find(|provider| provider.id() == id)
                .unwrap();
            let detection = provider.detect(&ctx, ".").into_iter().next().unwrap();
            let plan = provider.plan(&ctx, &detection).unwrap();
            let build = plan
                .stages
                .iter()
                .find(|stage| stage.id == "build")
                .unwrap();
            assert!(
                build.cache.enabled,
                "{id} validation stage should be cacheable"
            );
            assert!(build.cache.paths.is_empty());
        }
    }

    #[test]
    fn julia_install_uses_workspace_depot_and_shared_store() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.jl", "println(1)\n");
        write(dir.path(), "Project.toml", "[deps]\n");
        write(dir.path(), "Manifest.toml", "");
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let provider = table_providers()
            .into_iter()
            .find(|provider| provider.id() == "julia")
            .unwrap();
        let detection = provider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = provider.plan(&ctx, &detection).unwrap();
        let install = plan
            .stages
            .iter()
            .find(|stage| stage.id == "install")
            .unwrap();
        assert!(install
            .outputs
            .contains(&".lingopack/julia-depot".to_string()));
        assert_eq!(
            install
                .environment
                .get("JULIA_DEPOT_PATH")
                .map(String::as_str),
            Some("${WORKSPACE}/.lingopack/julia-depot")
        );
        assert!(install
            .cache
            .package_store
            .get("julia")
            .unwrap()
            .contains(&".lingopack/julia-depot".to_string()));
    }

    #[test]
    fn gleam_install_caches_actual_packages_directory() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.gleam", "pub fn main() { Nil }\n");
        write(
            dir.path(),
            "gleam.toml",
            "name = \"demo\"\n\n[dependencies]\nfoo = \"1.0.0\"\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = GleamProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = GleamProvider.plan(&ctx, &detection).unwrap();
        let install = plan
            .stages
            .iter()
            .find(|stage| stage.id == "install")
            .unwrap();
        assert!(install.outputs.contains(&"build/packages".to_string()));
        assert!(!install.environment.contains_key("GLEAM_CACHE"));
        assert!(install
            .cache
            .package_store
            .get("gleam")
            .unwrap()
            .contains(&"build/packages".to_string()));
        let build = plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap();
        assert!(build.cache.incremental_paths.contains(&"build".to_string()));
    }
}
