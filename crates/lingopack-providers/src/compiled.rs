use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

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
    ]
    .iter()
    .any(|m| ctx.has(root, m))
}

fn source_contains_any(ctx: &RepoContext, root: &str, files: &[String], needles: &[&str]) -> bool {
    files
        .iter()
        .filter_map(|f| ctx.read_at(root, f))
        .any(|text| needles.iter().any(|n| text.contains(n)))
}

fn makefile_target(ctx: &RepoContext, root: &str) -> Option<String> {
    let text = ctx
        .read_at(root, "Makefile")
        .or_else(|| ctx.read_at(root, "makefile"))?;
    let mut targets = Vec::new();
    for line in text.lines() {
        if line.starts_with('\t') || line.starts_with('#') || line.starts_with('.') {
            continue;
        }
        let Some((lhs, _)) = line.split_once(':') else {
            continue;
        };
        let name = lhs.split_whitespace().next().unwrap_or("");
        if name.is_empty()
            || matches!(
                name,
                "all" | "clean" | "install" | "test" | "check" | "distclean" | "uninstall" | "help"
            )
        {
            continue;
        }
        if name.contains('$')
            || name.contains('/')
            || name.contains('=')
            || name.ends_with(".o")
            || name.ends_with(".c")
            || name.ends_with(".cpp")
            || name.ends_with(".h")
        {
            continue;
        }
        targets.push(name.to_string());
    }
    targets.into_iter().next()
}

pub struct CProvider;

impl Provider for CProvider {
    fn id(&self) -> &'static str {
        "c"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["C", "C++", "Assembly", "Objective-C"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let c_files = ctx.files_with_extensions(root, &["c"]);
        let cpp_files = ctx.files_with_extensions(root, &["cpp", "cc", "cxx", "hpp", "hxx"]);
        let asm_files = ctx.files_with_extensions(root, &["s", "asm"]);
        let objc_files = ctx.files_with_extensions(root, &["m", "mm"]);
        let has_make =
            ctx.has(root, "Makefile") || ctx.has(root, "makefile") || ctx.has(root, "GNUmakefile");
        let has_cmake = ctx.has(root, "CMakeLists.txt");
        let has_ninja = ctx.has(root, "build.ninja");
        let has_meson = ctx.has(root, "meson.build");
        let has_autotools = ctx.has(root, "configure.ac")
            || (ctx.has(root, "configure") && ctx.has(root, "Makefile.in"));
        let has_any_source = !c_files.is_empty()
            || !cpp_files.is_empty()
            || !asm_files.is_empty()
            || !objc_files.is_empty();
        if !has_any_source {
            return Vec::new();
        }
        if has_primary_manifest(ctx, root) {
            return Vec::new();
        }
        let language = if !cpp_files.is_empty() && c_files.is_empty() && !objc_files.is_empty() {
            "Objective-C++"
        } else if !objc_files.is_empty() && c_files.is_empty() && cpp_files.is_empty() {
            "Objective-C"
        } else if !cpp_files.is_empty() {
            "C++"
        } else if !c_files.is_empty() {
            "C"
        } else {
            "Assembly"
        };
        let build_system = if has_cmake {
            Some("cmake")
        } else if has_meson {
            Some("meson")
        } else if has_make {
            Some("make")
        } else if has_ninja {
            Some("ninja")
        } else if has_autotools {
            Some("autotools")
        } else if !asm_files.is_empty() {
            Some("nasm")
        } else if matches!(language, "C++" | "Objective-C++" | "Objective-C") {
            Some("cxx")
        } else {
            Some("cc")
        };
        let mut evidence = vec![format!(
            "{} C/C++ source file(s)",
            c_files.len() + cpp_files.len() + asm_files.len() + objc_files.len()
        )];
        if let Some(bs) = build_system {
            evidence.push(format!("build system: {bs}"));
        }
        let mut detection = new_detection(
            "c",
            language,
            "native",
            root,
            0.9,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.build_system = build_system.map(str::to_string);
        detection.toolchains = match build_system {
            Some("make") => vec!["cc".into(), "make".into()],
            Some("cmake") => vec!["cc".into(), "cmake".into()],
            Some("meson") => vec!["cc".into(), "meson".into()],
            Some("ninja") => vec!["cc".into(), "ninja".into()],
            Some("nasm") => vec!["nasm".into(), "cc".into()],
            _ => vec!["cc".into()],
        };
        let all_sources: Vec<String> = c_files
            .iter()
            .chain(cpp_files.iter())
            .chain(asm_files.iter())
            .chain(objc_files.iter())
            .cloned()
            .collect();
        let has_main = source_contains_any(
            ctx,
            root,
            &all_sources,
            &[
                "int main",
                "void main",
                "int main(",
                "main:",
                "_start:",
                "WinMain",
            ],
        );
        let server = source_contains_any(
            ctx,
            root,
            &all_sources,
            &[
                "listen(",
                "accept(",
                "uv_run(",
                "mg_http_listen(",
                "civetweb",
                "MHD_start_daemon",
            ],
        );
        detection.kind = if !has_main && matches!(build_system, Some("cc" | "cxx")) {
            RuntimeKind::Library
        } else if server {
            RuntimeKind::Server
        } else {
            RuntimeKind::Cli
        };
        if has_make {
            detection.metadata.insert(
                "make_target".into(),
                makefile_target(ctx, root).unwrap_or_default(),
            );
        }
        detection
            .metadata
            .insert("sources".into(), all_sources.join("\n"));
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let language = detection.language.as_str();
        let bs = detection.build_system.as_deref().unwrap_or("cc");
        let mut plan = base_plan(detection);
        plan.build_system = Some(bs.into());
        plan.toolchains.push(toolchain("cc", &["cc"], None));
        if matches!(language, "C++" | "Objective-C++") {
            plan.toolchains.push(toolchain("cxx", &["c++"], None));
        }
        let files =
            ctx.files_with_extensions(root, &["c", "cpp", "cc", "cxx", "s", "S", "asm", "m", "mm"]);
        let kind = detection.kind;
        // A plain Makefile target that does not exist in the source snapshot is
        // the generated executable. Declare it explicitly so warm cache entries
        // restore it and artifact assembly does not depend on post-build
        // auto-discovery (which a cache hit cannot reproduce).
        let make_target = if bs == "make" {
            detection
                .metadata
                .get("make_target")
                .map(|target| {
                    target
                        .trim()
                        .trim_start_matches("./")
                        .trim_end_matches('/')
                        .to_string()
                })
                .filter(|target| {
                    !target.is_empty()
                        && target != "."
                        && !target.contains('/')
                        && !ctx.exists_on_disk(root, target)
                })
        } else {
            None
        };
        if matches!(bs, "cc" | "cxx" | "nasm") {
            let compiler = if language == "Assembly"
                && ctx.files_with_extensions(root, &["asm"]).len() == files.len()
            {
                "nasm"
            } else if matches!(language, "C++" | "Objective-C++") {
                "c++"
            } else {
                "cc"
            };
            if compiler == "nasm" {
                let mut compile: Vec<String> = vec![
                    "nasm".into(),
                    "-f".into(),
                    "elf64".into(),
                    "-o".into(),
                    ".lingopack/out/app.o".into(),
                ];
                compile.extend(files.iter().cloned());
                let refs: Vec<&str> = compile.iter().map(String::as_str).collect();
                let build = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![
                        CommandDraft::argv(refs),
                        CommandDraft::argv([
                            "cc",
                            "-o",
                            ".lingopack/out/app",
                            ".lingopack/out/app.o",
                        ]),
                    ],
                )
                .with_desc("Assemble and link the NASM program")
                .in_dir(root)
                .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
                .cache_paths(&[ctx.global(root, ".lingopack/out").as_str()]);
                plan.toolchains = vec![toolchain("nasm", &["nasm", "cc"], None)];
                plan.stages.push(attach_inputs(build, ctx, root));
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/out/app")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                plan.runtime = runtime_draft(kind, &["./.lingopack/out/app"], &global_root);
                plan.runtime_kind = kind;
                plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
                plan.cache_paths.push(ctx.global(root, ".lingopack/out"));
                return Ok(plan);
            }
            if kind == RuntimeKind::Library {
                let compiler = if matches!(language, "C++" | "Objective-C++") {
                    "c++"
                } else {
                    "cc"
                };
                let mut commands = Vec::new();
                for file in &files {
                    let stem = file
                        .rsplit('/')
                        .next()
                        .unwrap_or(file)
                        .rsplit_once('.')
                        .map(|(s, _)| s)
                        .unwrap_or("obj");
                    commands.push(CommandDraft::argv([
                        compiler,
                        "-O2",
                        "-c",
                        file.as_str(),
                        "-o",
                        &format!(".lingopack/obj/{stem}.o"),
                    ]));
                }
                let obj_dir = ctx.global(root, ".lingopack/obj");
                let out_dir = ctx.global(root, ".lingopack/out");
                // The archive command is argv-based; object paths are derived from sorted source stems.
                commands.push(CommandDraft::shell(
                    "mkdir -p .lingopack/out && ar rcs .lingopack/out/libapp.a .lingopack/obj/*.o",
                ));
                let mut build = StageDraft::new("build", StageKind::Build, commands)
                    .with_desc("Compile sources and create a static library")
                    .in_dir(root)
                    .outputs(&[obj_dir.as_str(), out_dir.as_str()])
                    .cache_paths(&[obj_dir.as_str(), out_dir.as_str()]);
                build = attach_inputs(build, ctx, root);
                plan.stages.push(build);
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/out/libapp.a")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
                plan.runtime_kind = RuntimeKind::Library;
                plan.output_directory = Some(out_dir);
                plan.cache_paths.push(obj_dir);
                plan.cache_paths.push(ctx.global(root, ".lingopack/out"));
                return Ok(plan);
            }
            let mut argv: Vec<String> = vec![compiler.into(), "-O2".into()];
            if compiler == "cc" && language != "Assembly" {
                argv.push("-std=c11".into());
            }
            if compiler == "c++" {
                argv.push("-std=c++17".into());
            }
            argv.extend(["-o", ".lingopack/out/app"].iter().map(|s| s.to_string()));
            argv.extend(files.clone());
            let script = format!(
                "mkdir -p .lingopack/out && exec {}",
                argv.iter()
                    .map(|a| shell_quote(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            let build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
            )
            .with_desc("Compile and link with the system C/C++ compiler")
            .in_dir(root)
            .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
            .cache_paths(&[ctx.global(root, ".lingopack/out/app").as_str()]);
            plan.toolchains = vec![toolchain("cc", &[compiler], None)];
            plan.stages.push(attach_inputs(build, ctx, root));
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            let command = ["./.lingopack/out/app".to_string()];
            let refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(kind, &refs, &global_root);
            if kind == RuntimeKind::Server {
                plan.runtime
                    .required_env
                    .push(lingopack_core::model::EnvRequirement::optional(
                        "PORT",
                        Some("8080"),
                        "TCP port the application should listen on",
                    ));
            }
            plan.runtime_kind = kind;
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
            plan.cache_paths.push(ctx.global(root, ".lingopack/out"));
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        // Existing build-system orchestration.
        let mut stages: Vec<StageDraft> = Vec::new();
        let mut auto_output = true;
        match bs {
            "cmake" => {
                let build_dir = ctx.global(root, ".lingopack/cmake-build");
                let configure = StageDraft::new(
                    "configure",
                    StageKind::Prepare,
                    vec![CommandDraft::argv([
                        "cmake",
                        "-S",
                        ".",
                        "-B",
                        ".lingopack/cmake-build",
                        "-DCMAKE_BUILD_TYPE=Release",
                    ])],
                )
                .with_desc("Configure CMake")
                .in_dir(root)
                .outputs(&[build_dir.as_str()])
                .cache_paths(&[build_dir.as_str()]);
                let configure = attach_inputs(configure, ctx, root);
                let compile = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![CommandDraft::argv([
                        "cmake",
                        "--build",
                        ".lingopack/cmake-build",
                        "--parallel",
                    ])],
                )
                .with_desc("Build with CMake")
                .in_dir(root)
                .after("configure")
                .outputs(&[build_dir.as_str()])
                .cache_paths(&[build_dir.as_str()]);
                stages.push(configure);
                stages.push(attach_inputs(compile, ctx, root));
                plan.toolchains.push(toolchain("cmake", &["cmake"], None));
                plan.cache_paths.push(build_dir);
            }
            "meson" => {
                let build_dir = ctx.global(root, ".lingopack/meson-build");
                let setup = StageDraft::new(
                    "configure",
                    StageKind::Prepare,
                    vec![CommandDraft::argv([
                        "meson",
                        "setup",
                        ".lingopack/meson-build",
                        "--buildtype=release",
                    ])],
                )
                .with_desc("Configure Meson")
                .in_dir(root)
                .outputs(&[build_dir.as_str()])
                .cache_paths(&[build_dir.as_str()]);
                let setup = attach_inputs(setup, ctx, root);
                let compile = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![CommandDraft::argv([
                        "meson",
                        "compile",
                        "-C",
                        ".lingopack/meson-build",
                    ])],
                )
                .with_desc("Build with Meson")
                .in_dir(root)
                .after("configure")
                .outputs(&[build_dir.as_str()])
                .cache_paths(&[build_dir.as_str()]);
                stages.push(setup);
                stages.push(attach_inputs(compile, ctx, root));
                plan.toolchains.push(toolchain("meson", &["meson"], None));
                plan.cache_paths.push(build_dir);
            }
            "ninja" => {
                let ninja_log = ctx.global(root, ".ninja_log");
                let ninja_deps = ctx.global(root, ".ninja_deps");
                let build = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![CommandDraft::argv(["ninja"])],
                )
                .with_desc("Build with Ninja")
                .in_dir(root)
                .incremental_cache_paths(&[ninja_log.as_str(), ninja_deps.as_str()]);
                stages.push(attach_inputs(build, ctx, root));
                plan.toolchains.push(toolchain("ninja", &["ninja"], None));
            }
            "autotools" => {
                let jobs = PARALLEL_JOBS_SHELL;
                let script = if ctx.has(root, "configure") {
                    format!("set -eu; chmod +x configure; ./configure --prefix=.lingopack/prefix; make -j{jobs}; make -j{jobs} install")
                } else {
                    format!("set -eu; autoreconf -fi; ./configure --prefix=.lingopack/prefix; make -j{jobs}; make -j{jobs} install")
                };
                let build = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![CommandDraft::shell(script.as_str())],
                )
                .with_desc("Configure, compile, and install with Autotools")
                .in_dir(root);
                stages.push(attach_inputs(build, ctx, root));
                plan.toolchains
                    .push(toolchain("autotools", &["make"], None));
            }
            _ => {
                // make
                let jobs = PARALLEL_JOBS_SHELL;
                let mut build = StageDraft::new(
                    "build",
                    StageKind::Build,
                    vec![CommandDraft::shell(format!("exec make -j{jobs}"))],
                )
                .with_desc("Build with GNU Make")
                .in_dir(root);
                if let Some(target) = &make_target {
                    build = build
                        .outputs(&[target.as_str()])
                        .cache_paths(&[target.as_str()]);
                } else {
                    // No confidently predicted output path: keep the previous
                    // uncached behaviour rather than storing an incomplete entry.
                    build = build.no_cache();
                }
                stages.push(attach_inputs(build, ctx, root));
                plan.toolchains.push(toolchain("make", &["make"], None));
            }
        }
        plan.stages = stages;
        plan.artifact = ArtifactDraft {
            include: Vec::new(),
            exclude: vec![ctx.global(root, ".lingopack/cache")],
            auto_discover: true,
        };
        if let Some(target) = &make_target {
            plan.artifact = ArtifactDraft {
                include: vec![target.clone()],
                exclude: vec![ctx.global(root, ".lingopack/cache")],
                auto_discover: false,
            };
        }
        let _ = auto_output;
        auto_output = false;
        let _ = auto_output;
        let command = ["./${ARTIFACT}".to_string()];
        let refs: Vec<&str> = command.iter().map(String::as_str).collect();
        plan.runtime = runtime_draft(kind, &refs, &global_root);
        if kind == RuntimeKind::Server {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("8080"),
                    "TCP port the application should listen on",
                ));
        }
        plan.runtime_kind = kind;
        plan.output_directory = Some(global_root);
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

fn attach_inputs(mut stage: StageDraft, ctx: &RepoContext, root: &str) -> StageDraft {
    stage.working_directory = root.into();
    stage.inputs = vec![ctx.global(root, ".")];
    stage
}

pub struct SwiftProvider;

impl Provider for SwiftProvider {
    fn id(&self) -> &'static str {
        "swift"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Swift"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_package = ctx.has(root, "Package.swift");
        let files = ctx.files_with_extensions(root, &["swift"]);
        if !has_package && files.is_empty() {
            return Vec::new();
        }
        if has_primary_manifest(ctx, root) && !has_package {
            return Vec::new();
        }
        let manifest = ctx.read_at(root, "Package.swift").unwrap_or_default();
        let mut evidence = Vec::new();
        if has_package {
            evidence.push("Package.swift".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Swift source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "swift",
            "Swift",
            "native",
            root,
            if has_package { 0.96 } else { 0.8 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = has_package.then(|| "swiftpm".into());
        detection.build_system = Some(if has_package { "swift build" } else { "swiftc" }.into());
        detection.toolchains = vec!["swift".into()];
        detection.kind =
            if source_contains_any(ctx, root, &files, &["Vapor", "Application(", "HTTPServer"]) {
                RuntimeKind::Server
            } else {
                RuntimeKind::Cli
            };
        let mut executable = None;
        if has_package {
            for line in manifest.lines() {
                let line = line.trim();
                if let Some(after) = line
                    .strip_prefix("executableTarget(")
                    .or_else(|| line.strip_prefix(".executableTarget("))
                {
                    if let Some(start) = after.find("name:") {
                        let rest = after[start + 5..].trim();
                        if let Some(first) = rest.strip_prefix('"') {
                            executable = first.split('"').next().map(str::to_string);
                        }
                    }
                }
            }
            if executable.is_none() {
                if let Some(pos) = manifest.find("name:") {
                    let rest = manifest[pos + 5..].trim();
                    if let Some(first) = rest.strip_prefix('"') {
                        executable = first.split('"').next().map(str::to_string);
                    }
                }
            }
        }
        if let Some(executable) = executable.or_else(|| {
            files.iter().find(|f| f.ends_with("main.swift")).map(|f| {
                f.rsplit('/')
                    .next()
                    .unwrap_or("app")
                    .trim_end_matches(".swift")
                    .to_string()
            })
        }) {
            detection.metadata.insert("binary_name".into(), executable);
        }
        if manifest.contains(".package(") {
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
        plan.toolchains = vec![toolchain("swift", &["swift", "swiftc"], None)];
        let kind = detection.kind;
        if ctx.has(root, "Package.swift") {
            let bin = detection
                .metadata
                .get("binary_name")
                .cloned()
                .unwrap_or_else(|| "app".into());
            let bin_path = ctx.global(root, &format!(".build/release/{bin}"));
            let swift_cache = ctx.global(root, ".lingopack/swiftpm-cache");
            let swift_config = ctx.global(root, ".lingopack/swiftpm-config");
            let swift_security = ctx.global(root, ".lingopack/swiftpm-security");
            let mut build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv([
                    "swift",
                    "build",
                    "-c",
                    "release",
                    "--disable-sandbox",
                    "--cache-path",
                    ".lingopack/swiftpm-cache",
                    "--config-path",
                    ".lingopack/swiftpm-config",
                    "--security-path",
                    ".lingopack/swiftpm-security",
                ])],
            )
            .with_desc("Build the Swift package in release mode")
            .in_dir(root)
            .outputs(&[ctx.global(root, ".build").as_str()])
            .cache_paths(&[
                ctx.global(root, ".build").as_str(),
                swift_cache.as_str(),
                swift_config.as_str(),
                swift_security.as_str(),
            ])
            .incremental_cache_paths(&[ctx.global(root, ".build").as_str(), swift_cache.as_str()]);
            if detection.metadata.contains_key("has_dependencies") {
                build = build.with_network(StageNetwork::Registries);
            }
            if ctx.has(root, "Package.swift") {
                build = build.package_store_paths("swift", &[swift_cache.as_str()]);
            }
            plan.stages.push(attach_inputs(build, ctx, root));
            plan.artifact = ArtifactDraft {
                include: vec![bin_path.clone()],
                exclude: Vec::new(),
                auto_discover: false,
            };
            let command = [format!("./.build/release/{bin}")];
            let refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(kind, &refs, &global_root);
            plan.runtime_kind = kind;
            plan.cache_paths.push(ctx.global(root, ".build"));
            plan.output_directory = Some(ctx.global(root, ".build/release"));
        } else {
            let files = ctx.files_with_extensions(root, &["swift"]);
            let status = ctx.has(root, "status.swift");
            let _ = status;
            let mut argv: Vec<String> = vec![
                "swiftc".into(),
                "-O".into(),
                "-o".into(),
                ".lingopack/out/app".into(),
            ];
            argv.extend(files);
            let script = format!(
                "mkdir -p .lingopack/out && exec {}",
                argv.iter()
                    .map(|a| shell_quote(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            let build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
            )
            .with_desc("Compile Swift sources with swiftc")
            .in_dir(root)
            .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
            .cache_paths(&[ctx.global(root, ".lingopack/out/app").as_str()]);
            plan.stages.push(attach_inputs(build, ctx, root));
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(kind, &["./.lingopack/out/app"], &global_root);
            plan.runtime_kind = kind;
            plan.cache_paths
                .push(ctx.global(root, ".lingopack/out/app"));
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
        }
        if kind == RuntimeKind::Server {
            plan.runtime
                .required_env
                .push(lingopack_core::model::EnvRequirement::optional(
                    "PORT",
                    Some("8080"),
                    "TCP port the application should listen on",
                ));
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct ZigProvider;

impl Provider for ZigProvider {
    fn id(&self) -> &'static str {
        "zig"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Zig"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_build = ctx.has(root, "build.zig");
        let files = ctx.files_with_extensions(root, &["zig"]);
        if !has_build && files.is_empty() {
            return Vec::new();
        }
        if !has_build && has_primary_manifest(ctx, root) {
            return Vec::new();
        }
        let mut evidence = Vec::new();
        if has_build {
            evidence.push("build.zig".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Zig source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "zig",
            "Zig",
            "native",
            root,
            if has_build { 0.96 } else { 0.8 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.build_system = Some(
            if has_build {
                "zig build"
            } else {
                "zig build-exe"
            }
            .into(),
        );
        detection.toolchains = vec!["zig".into()];
        detection.kind = RuntimeKind::Cli;
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        plan.toolchains = vec![toolchain("zig", &["zig"], None)];
        let global_cache = ctx.global(root, ".lingopack/zig-global-cache");
        if ctx.has(root, "build.zig") {
            let mut build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv([
                    "zig",
                    "build",
                    "-Doptimize=ReleaseSafe",
                    "--global-cache-dir",
                    ".lingopack/zig-global-cache",
                ])],
            )
            .with_desc("Build with Zig in ReleaseSafe mode")
            .in_dir(root)
            .outputs(&[ctx.global(root, "zig-out").as_str()])
            .cache_paths(&[ctx.global(root, "zig-out").as_str()])
            .incremental_cache_paths(&[
                ctx.global(root, ".zig-cache").as_str(),
                global_cache.as_str(),
            ]);
            if ctx.has(root, "build.zig.zon") {
                build = build
                    .with_network(StageNetwork::Registries)
                    .package_store_paths("zig", &[global_cache.as_str()]);
            }
            plan.stages.push(attach_inputs(build, ctx, root));
            plan.artifact = ArtifactDraft {
                include: Vec::new(),
                exclude: vec![ctx.global(root, ".zig-cache")],
                auto_discover: true,
            };
            plan.runtime = runtime_draft(RuntimeKind::Cli, &["./${ARTIFACT}"], &global_root);
            plan.cache_paths.push(ctx.global(root, "zig-out"));
            plan.output_directory = Some(ctx.global(root, "zig-out"));
        } else {
            let files = ctx.files_with_extensions(root, &["zig"]);
            let mut argv: Vec<String> = vec![
                "zig".into(),
                "build-exe".into(),
                "-O".into(),
                "ReleaseSafe".into(),
                "--global-cache-dir".into(),
                ".lingopack/zig-global-cache".into(),
                "-femit-bin=.lingopack/out/app".into(),
            ];
            argv.extend(files);
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let mut build =
                StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(refs)])
                    .with_desc("Compile the Zig program")
                    .in_dir(root)
                    .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
                    .cache_paths(&[ctx.global(root, ".lingopack/out/app").as_str()])
                    .incremental_cache_paths(&[
                        ctx.global(root, ".zig-cache").as_str(),
                        global_cache.as_str(),
                    ]);
            if ctx.has(root, "build.zig.zon") {
                build = build
                    .with_network(StageNetwork::Registries)
                    .package_store_paths("zig", &[global_cache.as_str()]);
            }
            plan.stages.push(attach_inputs(build, ctx, root));
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::Cli, &["./.lingopack/out/app"], &global_root);
            plan.cache_paths
                .push(ctx.global(root, ".lingopack/out/app"));
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
        }
        plan.runtime_kind = RuntimeKind::Cli;
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

fn flutter_tool_script(args: &str) -> String {
    format!(
        "set -eu\nFLUTTER_BIN=\"$(command -v flutter)\" || {{ echo 'flutter not found on PATH' >&2; exit 127; }}\nwhile [ -L \"$FLUTTER_BIN\" ]; do\n  link=\"$(readlink \"$FLUTTER_BIN\")\"\n  case \"$link\" in /*) FLUTTER_BIN=\"$link\" ;; *) FLUTTER_BIN=\"$(dirname \"$FLUTTER_BIN\")/$link\" ;; esac\ndone\nFLUTTER_ROOT=\"$(cd -P \"$(dirname \"$FLUTTER_BIN\")/..\" && pwd)\"\nDART=\"$FLUTTER_ROOT/bin/cache/dart-sdk/bin/dart\"\nSNAPSHOT=\"$FLUTTER_ROOT/bin/cache/flutter_tools.snapshot\"\nif [ ! -x \"$DART\" ] || [ ! -f \"$SNAPSHOT\" ]; then\n  echo \"Flutter SDK at $FLUTTER_ROOT is missing cached Dart/engine artifacts (run 'flutter precache --web' once on the worker)\" >&2\n  exit 1\nfi\nexport FLUTTER_ROOT\nexec \"$DART\" \"$SNAPSHOT\" {args}\n"
    )
}

pub struct DartProvider;

impl Provider for DartProvider {
    fn id(&self) -> &'static str {
        "dart"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Dart", "Flutter"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_pubspec = ctx.has(root, "pubspec.yaml");
        let files = ctx.files_with_extensions(root, &["dart"]);
        if !has_pubspec && files.is_empty() {
            return Vec::new();
        }
        if !has_pubspec && has_primary_manifest(ctx, root) {
            return Vec::new();
        }
        let pubspec = ctx.read_at(root, "pubspec.yaml").unwrap_or_default();
        let flutter = pubspec.lines().any(|l| l.trim() == "sdk: flutter")
            || ctx.has(root, "lib/main.dart") && pubspec.contains("flutter:");
        let mut evidence = Vec::new();
        if has_pubspec {
            evidence.push("pubspec.yaml".into());
        }
        if flutter {
            evidence.push("Flutter SDK dependency detected".into());
        }
        if !files.is_empty() {
            evidence.push(format!("{} Dart source file(s)", files.len()));
        }
        let mut detection = new_detection(
            "dart",
            if flutter { "Flutter" } else { "Dart" },
            "dart",
            root,
            0.95,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = Some("pub".into());
        detection.build_system = Some(
            if flutter {
                "flutter build"
            } else {
                "dart compile"
            }
            .into(),
        );
        detection.toolchains = vec![if flutter {
            "flutter".into()
        } else {
            "dart".into()
        }];
        detection.kind = if flutter {
            RuntimeKind::StaticSite
        } else {
            RuntimeKind::Cli
        };
        let name = pubspec
            .lines()
            .find_map(|l| {
                let l = l.trim();
                l.strip_prefix("name:").map(|n| n.trim().to_string())
            })
            .unwrap_or_else(|| "app".into());
        detection.metadata.insert("name".into(), name);
        let has_deps = pubspec.lines().any(|l| {
            l.trim_start().starts_with("http:")
                || l.trim_start().starts_with("path:")
                || l.trim_start().starts_with("git:")
                || l.trim_start().starts_with("flutter:")
                || l.trim() == "dependencies:"
        });
        if has_deps {
            detection
                .metadata
                .insert("has_dependencies".into(), "true".into());
        }
        let entry = if flutter {
            Some("lib/main.dart".to_string())
        } else {
            ctx.first_existing(
                root,
                &[
                    "bin/main.dart",
                    "bin/app.dart",
                    "main.dart",
                    "lib/main.dart",
                ],
            )
        };
        if let Some(entry) = entry {
            detection.metadata.insert("entry".into(), entry);
        }
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let mut plan = base_plan(detection);
        let flutter = detection.language == "Flutter";
        plan.toolchains = vec![if flutter {
            toolchain("flutter", &["flutter"], None)
        } else {
            toolchain("dart", &["dart"], None)
        }];
        plan.package_manager = Some("pub".into());
        let pub_cache = ctx.global(root, ".lingopack/pub-cache");
        let has_deps = detection.metadata.contains_key("has_dependencies");
        let mut deps = Vec::new();
        if has_deps {
            let pub_cmd = if flutter { "flutter" } else { "dart" };
            let argv = [pub_cmd, "pub", "get"];
            let install_command = if flutter {
                CommandDraft::shell(flutter_tool_script("pub get"))
            } else {
                CommandDraft::argv(argv)
            };
            let mut stage = StageDraft::new("install", StageKind::Install, vec![install_command])
                .with_desc("Resolve Dart/Flutter packages")
                .in_dir(root)
                .with_network(StageNetwork::Registries)
                // `.dart_tool/package_config.json` embeds absolute temporary
                // workspace paths and is regenerated by the offline `pub get`
                // in the build stage. Cache only the relocatable pub cache and
                // resolved lockfile here.
                .outputs(&[
                    pub_cache.as_str(),
                    ctx.global(root, "pubspec.lock").as_str(),
                ])
                .cache_paths(&[
                    pub_cache.as_str(),
                    ctx.global(root, "pubspec.lock").as_str(),
                ])
                .env("PUB_CACHE", &format!("${{WORKSPACE}}/{pub_cache}"))
                .env("FLUTTER_SUPPRESS_ANALYTICS", "true");
            stage.inputs = manifest_inputs(
                ctx,
                root,
                &[
                    "pubspec.yaml",
                    "pubspec.lock",
                    "**/pubspec.lock",
                    "analysis_options.yaml",
                    "**/pubspec.yaml",
                ],
            );
            if ctx.has(root, "pubspec.lock") {
                stage = stage.package_store_paths("pub", &[pub_cache.as_str()]);
            }
            plan.stages.push(stage);
            deps.push("install".into());
            plan.cache_paths.push(pub_cache.clone());
            plan.cache_paths.push(ctx.global(root, "pubspec.lock"));
        }
        if flutter {
            let mut build_commands = Vec::new();
            if has_deps {
                build_commands.push(CommandDraft::shell(flutter_tool_script(
                    "pub get --offline",
                )));
            }
            build_commands.push(CommandDraft::shell(flutter_tool_script(
                "build web --release --no-pub",
            )));
            let build = StageDraft::new("build", StageKind::Build, build_commands)
                .with_desc("Build the Flutter web application")
                .in_dir(root)
                .outputs(&[ctx.global(root, "build/web").as_str()])
                .cache_paths(&[ctx.global(root, "build/web").as_str()])
                // Flutter may fetch the matching web SDK artifacts on first use,
                // so the build stage declares registry access (auto-networked when
                // policy permits) and shares the tenant-isolated pub cache.
                .with_network(StageNetwork::Registries)
                .env(
                    "PUB_CACHE",
                    &format!(
                        "${{WORKSPACE}}/{}",
                        ctx.global(root, ".lingopack/pub-cache")
                    ),
                )
                .env("FLUTTER_SUPPRESS_ANALYTICS", "true");
            let mut build = attach_inputs(build, ctx, root);
            build.depends_on = deps;
            plan.stages.push(build);
            let web_dir = ctx.global(root, "build/web");
            plan.artifact = ArtifactDraft {
                include: vec![web_dir.clone()],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::StaticSite, &[], &web_dir.clone());
            plan.runtime_kind = RuntimeKind::StaticSite;
            plan.output_directory = Some(web_dir.clone());
            plan.cache_paths.push(web_dir);
        } else {
            let entry = detection
                .metadata
                .get("entry")
                .cloned()
                .or_else(|| {
                    ctx.first_existing(
                        root,
                        &[
                            "bin/main.dart",
                            "bin/app.dart",
                            "main.dart",
                            "lib/main.dart",
                        ],
                    )
                })
                .unwrap_or_else(|| "main.dart".into());
            let argv = [
                "dart",
                "compile",
                "exe",
                entry.as_str(),
                "-o",
                ".lingopack/out/app",
            ];
            let mut build_commands = Vec::new();
            if has_deps {
                build_commands.push(CommandDraft::argv(["dart", "pub", "get", "--offline"]));
            }
            build_commands.push(CommandDraft::argv(argv));
            let mut build = StageDraft::new("build", StageKind::Build, build_commands)
                .with_desc("Compile the Dart executable")
                .in_dir(root)
                .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
                .cache_paths(&[ctx.global(root, ".lingopack/out/app").as_str()])
                .env("PUB_CACHE", &format!("${{WORKSPACE}}/{pub_cache}"));
            build = attach_inputs(build, ctx, root);
            build.depends_on = deps;
            plan.stages.push(build);
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::Cli, &["./.lingopack/out/app"], &global_root);
            plan.runtime_kind = RuntimeKind::Cli;
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
            plan.cache_paths
                .push(ctx.global(root, ".lingopack/out/app"));
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

pub struct CrystalProvider;

impl Provider for CrystalProvider {
    fn id(&self) -> &'static str {
        "crystal"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Crystal"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let has_shard = ctx.has(root, "shard.yml");
        let files = ctx.files_with_extensions(root, &["cr"]);
        if !has_shard && files.is_empty() {
            return Vec::new();
        }
        if !has_shard && has_primary_manifest(ctx, root) {
            return Vec::new();
        }
        let shard = ctx.read_at(root, "shard.yml").unwrap_or_default();
        let name = shard
            .lines()
            .find_map(|l| {
                let l = l.trim();
                l.strip_prefix("name:")
                    .map(|n| n.trim().trim_matches('"').trim_matches('\'').to_string())
            })
            .unwrap_or_else(|| "app".into());
        let mut evidence = vec![if has_shard {
            "shard.yml".to_string()
        } else {
            format!("{} Crystal source file(s)", files.len())
        }];
        if ctx.has(root, "shard.lock") {
            evidence.push("shard.lock".into());
        }
        let mut detection = new_detection(
            "crystal",
            "Crystal",
            "crystal",
            root,
            if has_shard { 0.95 } else { 0.8 },
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = has_shard.then(|| "shards".into());
        detection.build_system = Some(
            if has_shard {
                "shards build"
            } else {
                "crystal build"
            }
            .into(),
        );
        detection.toolchains = vec!["crystal".into()];
        detection.kind = RuntimeKind::Cli;
        detection.metadata.insert("name".into(), name);
        let has_deps = ctx.has(root, "shard.lock")
            || shard
                .lines()
                .skip_while(|l| !l.trim_start().starts_with("dependencies:"))
                .skip(1)
                .take_while(|l| l.starts_with(' ') || l.trim().is_empty())
                .any(|l| l.trim_end().ends_with(':'));
        if has_deps {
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
        plan.toolchains = vec![toolchain("crystal", &["crystal", "shards"], None)];
        let crystal_cache = ctx.global(root, ".lingopack/crystal-cache");
        let mut deps = Vec::new();
        if ctx.has(root, "shard.yml") {
            plan.package_manager = Some("shards".into());
            if detection.metadata.contains_key("has_dependencies") {
                let lib_dir = ctx.global(root, "lib");
                let stage = StageDraft::new(
                    "install",
                    StageKind::Install,
                    vec![CommandDraft::argv(["shards", "install"])],
                )
                .with_desc("Install Crystal shards")
                .in_dir(root)
                .with_network(StageNetwork::Registries)
                .outputs(&[lib_dir.as_str()])
                .cache_paths(&[lib_dir.as_str()]);
                let mut stage = attach_inputs(stage, ctx, root);
                stage.inputs = manifest_inputs(ctx, root, &["shard.yml", "shard.lock"]);
                stage = stage.package_store_paths("shards", &[lib_dir.as_str()]);
                plan.stages.push(stage);
                plan.cache_paths.push(lib_dir);
                deps.push("install".into());
            }
            let name = detection
                .metadata
                .get("name")
                .cloned()
                .unwrap_or_else(|| "app".into());
            let bin_path = ctx.global(root, &format!("bin/{name}"));
            let mut build = StageDraft::new(
                "build",
                StageKind::Build,
                vec![CommandDraft::argv([
                    "shards",
                    "build",
                    "--release",
                    "--production",
                ])],
            )
            .with_desc("Build the Crystal shard")
            .in_dir(root)
            .outputs(&[bin_path.as_str()])
            .cache_paths(&[bin_path.as_str(), crystal_cache.as_str()])
            .incremental_cache_paths(&[crystal_cache.as_str()])
            .env(
                "CRYSTAL_CACHE_DIR",
                &format!("${{WORKSPACE}}/{crystal_cache}"),
            );
            build = attach_inputs(build, ctx, root);
            build.depends_on = deps;
            plan.stages.push(build);
            plan.artifact = ArtifactDraft {
                include: vec![bin_path.clone()],
                exclude: Vec::new(),
                auto_discover: false,
            };
            let command = [format!("./bin/{name}")];
            let refs: Vec<&str> = command.iter().map(String::as_str).collect();
            plan.runtime = runtime_draft(RuntimeKind::Cli, &refs, &global_root);
            plan.runtime_kind = RuntimeKind::Cli;
            plan.output_directory = Some(ctx.global(root, "bin"));
            plan.cache_paths.push(bin_path);
        } else {
            let files = ctx.files_with_extensions(root, &["cr"]);
            let entry = ctx
                .first_existing(root, &["src/main.cr", "main.cr", "src/app.cr"])
                .or_else(|| files.into_iter().next())
                .unwrap_or_else(|| "main.cr".into());
            let argv = [
                "crystal",
                "build",
                "--release",
                entry.as_str(),
                "-o",
                ".lingopack/out/app",
            ];
            let mut build =
                StageDraft::new("build", StageKind::Build, vec![CommandDraft::argv(argv)])
                    .with_desc("Compile the Crystal program")
                    .in_dir(root)
                    .outputs(&[ctx.global(root, ".lingopack/out/app").as_str()])
                    .cache_paths(&[
                        ctx.global(root, ".lingopack/out/app").as_str(),
                        crystal_cache.as_str(),
                    ])
                    .incremental_cache_paths(&[crystal_cache.as_str()])
                    .env(
                        "CRYSTAL_CACHE_DIR",
                        &format!("${{WORKSPACE}}/{crystal_cache}"),
                    );
            build = attach_inputs(build, ctx, root);
            plan.stages.push(build);
            plan.artifact = ArtifactDraft {
                include: vec![ctx.global(root, ".lingopack/out/app")],
                exclude: Vec::new(),
                auto_discover: false,
            };
            plan.runtime = runtime_draft(RuntimeKind::Cli, &["./.lingopack/out/app"], &global_root);
            plan.runtime_kind = RuntimeKind::Cli;
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
            plan.cache_paths
                .push(ctx.global(root, ".lingopack/out/app"));
        }
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

#[cfg(test)]
mod c_provider_tests {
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
    fn make_target_is_declared_as_cache_and_artifact_output() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Makefile",
            "CC ?= cc\nCFLAGS ?= -O0\n\nall: app\n\napp: main.c\n\t$(CC) $(CFLAGS) -o app main.c\n\nclean:\n\trm -f app\n",
        );
        write(
            dir.path(),
            "main.c",
            "#include <stdio.h>\nint main(void) { puts(\"hello\"); return 0; }\n",
        );
        let files = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &files,
        };
        let detection = CProvider
            .detect(&ctx, ".")
            .into_iter()
            .next()
            .expect("c detection");
        assert_eq!(detection.build_system.as_deref(), Some("make"));
        let plan = CProvider.plan(&ctx, &detection).unwrap();
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert!(build.cache.enabled);
        assert_eq!(build.cache.paths, vec!["app".to_string()]);
        assert_eq!(build.outputs, vec!["app".to_string()]);
        assert_eq!(plan.artifact.include, vec!["app".to_string()]);
        assert!(!plan.artifact.auto_discover);
    }
}
