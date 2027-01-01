use lingopack_core::model::{
    ArtifactDraft, CommandDraft, Detection, ProviderPlan, RuntimeKind, StageDraft, StageKind,
    StageNetwork,
};
use lingopack_core::Result;

use crate::util::*;
use crate::Provider;

/// Gradle init script injected by LingoPack for deterministic archives.
///
/// Regular archive tasks get Gradle's reproducible timestamps and file order.
/// ShadowJar (used by Micronaut and many JVM services) writes duplicate zip
/// entries through its own copy action and does not produce stable central
/// directory offsets even when Gradle's reproducible flags are set. The
/// normalizer rewrites the shadow jar once after the task finishes: entries
/// are deduplicated keeping the first occurrence, sorted by name, given a
/// fixed timestamp and directory entries preserved, then compressed in a
/// deterministic order. It runs inside the build container's JDK/Groovy, so
/// no extra toolchain is required.
const GRADLE_INIT_SCRIPT: &str = r#"import groovy.transform.CompileStatic
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import java.util.zip.ZipEntry
import java.io.BufferedInputStream
import java.io.FileInputStream
import java.io.ByteArrayOutputStream
import java.time.LocalDateTime
import java.nio.file.Files
import java.nio.file.StandardCopyOption

@CompileStatic
class LingopackJarNormalizer {
    static void normalize(File jar) {
        List<String> names = new ArrayList<String>()
        List<byte[]> contents = new ArrayList<byte[]>()
        Set<String> seen = new HashSet<String>()
        ZipInputStream zis = new ZipInputStream(new BufferedInputStream(new FileInputStream(jar)))
        try {
            ZipEntry e
            byte[] buf = new byte[16384]
            while ((e = zis.getNextEntry()) != null) {
                if (!seen.add(e.getName())) continue
                ByteArrayOutputStream baos = new ByteArrayOutputStream()
                int n
                while ((n = zis.read(buf)) > 0) baos.write(buf, 0, n)
                names.add(e.getName())
                contents.add(baos.toByteArray())
            }
        } finally {
            zis.close()
        }
        List<Integer> order = new ArrayList<Integer>()
        for (int i = 0; i < names.size(); i++) order.add(i)
        order.sort(new Comparator<Integer>() {
            int compare(Integer a, Integer b) {
                return names.get(a).compareTo(names.get(b))
            }
        })
        File tmp = new File(jar.getParentFile(), jar.getName() + ".lingopack-tmp")
        ZipOutputStream zos = new ZipOutputStream(new java.io.BufferedOutputStream(new FileOutputStream(tmp)))
        try {
            for (Integer idx : order) {
                ZipEntry ne = new ZipEntry(names.get(idx))
                ne.setTimeLocal(LocalDateTime.of(1980, 1, 1, 0, 0, 0))
                if (names.get(idx).endsWith("/")) {
                    ne.setMethod(ZipEntry.STORED)
                    ne.setSize(0)
                    ne.setCompressedSize(0)
                    ne.setCrc(0)
                } else {
                    ne.setMethod(ZipEntry.DEFLATED)
                }
                zos.putNextEntry(ne)
                zos.write(contents.get(idx))
                zos.closeEntry()
            }
        } finally {
            zos.close()
        }
        Files.move(tmp.toPath(), jar.toPath(), StandardCopyOption.REPLACE_EXISTING)
    }
}

allprojects {
    tasks.configureEach { t ->
        if (t instanceof org.gradle.api.tasks.bundling.AbstractArchiveTask) {
            t.preserveFileTimestamps = false
            t.reproducibleFileOrder = true
        }
        if (t.class.name.contains('ShadowJar')) {
            t.doLast { LingopackJarNormalizer.normalize(t.archiveFile.get().asFile) }
        }
    }
}"#;

fn java_main_class(ctx: &RepoContext, root: &str) -> Option<(String, String, String)> {
    // Returns (fqcn, relative file, source text).
    let mut files = ctx.files_with_extensions(root, &["java"]);
    files.sort();
    for rel in files {
        let Some(text) = ctx.read_at(root, &rel) else {
            continue;
        };
        if !text.contains("static void main") {
            continue;
        }
        let package = text.lines().find_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("package ")?;
            let name = rest.trim_end_matches(';').trim();
            if name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
            {
                Some(name.to_string())
            } else {
                None
            }
        });
        let stem = rel
            .rsplit('/')
            .next()
            .unwrap_or(&rel)
            .trim_end_matches(".java")
            .to_string();
        let class = text
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                let after = line
                    .strip_prefix("public class ")
                    .or_else(|| line.strip_prefix("public final class "))
                    .or_else(|| line.strip_prefix("class "))?;
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                    .collect();
                if name.is_empty() {
                    None
                } else {
                    Some(name)
                }
            })
            .next()
            .unwrap_or_else(|| stem.clone());
        let is_valid = |s: &str| {
            !s.is_empty()
                && s.split('.').all(|part| {
                    let mut chars = part.chars();
                    chars
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
                        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                })
        };
        if !is_valid(&class) {
            continue;
        }
        let fqcn = match package {
            Some(pkg) if is_valid(&pkg) => format!("{pkg}.{class}"),
            Some(_) => continue,
            None => class,
        };
        return Some((fqcn, rel, text));
    }
    None
}

fn jvm_build_system(ctx: &RepoContext, root: &str) -> Option<(&'static str, String)> {
    if ctx.has(root, "pom.xml") {
        return Some(("maven", "pom.xml".into()));
    }
    if ctx.has(root, "build.gradle") || ctx.has(root, "build.gradle.kts") {
        return Some(("gradle", "build.gradle".into()));
    }
    if ctx.has(root, "build.sbt") {
        return Some(("sbt", "build.sbt".into()));
    }
    if ctx.has(root, "build.xml") {
        return Some(("ant", "build.xml".into()));
    }
    None
}

fn jv_language(ctx: &RepoContext, root: &str) -> (&'static str, Vec<&'static str>) {
    let java = ctx.files_with_extensions(root, &["java"]);
    let kotlin = ctx.files_with_extensions(root, &["kt", "kts"]);
    let scala = ctx.files_with_extensions(root, &["scala"]);
    let groovy = ctx.files_with_extensions(root, &["groovy"]);
    if !kotlin.is_empty() && java.is_empty() {
        ("Kotlin", vec!["kt", "kts"])
    } else if !scala.is_empty() && java.is_empty() {
        ("Scala", vec!["scala"])
    } else if !groovy.is_empty() && java.is_empty() {
        ("Groovy", vec!["groovy"])
    } else {
        ("Java", vec!["java"])
    }
}

pub struct JvmProvider;

impl Provider for JvmProvider {
    fn id(&self) -> &'static str {
        "jvm"
    }
    fn languages(&self) -> Vec<&'static str> {
        vec!["Java", "Kotlin", "Scala", "Groovy"]
    }

    fn detect(&self, ctx: &RepoContext, root: &str) -> Vec<Detection> {
        let build_system = jvm_build_system(ctx, root);
        let (language, exts) = jv_language(ctx, root);
        let source_files = ctx.files_with_extensions(root, &exts);
        if build_system.is_none() && source_files.is_empty() {
            return Vec::new();
        }
        if build_system.is_none() {
            // Do not claim build scripts belonging to other ecosystems.
            let other = [
                "package.json",
                "Cargo.toml",
                "go.mod",
                "pyproject.toml",
                "requirements.txt",
                "Gemfile",
                "composer.json",
                "mix.exs",
                "gleam.toml",
            ];
            if other.iter().any(|m| ctx.has(root, m)) {
                return Vec::new();
            }
        }
        let mut evidence = Vec::new();
        if let Some((bs, marker)) = &build_system {
            evidence.push(format!("build system: {bs} ({marker})"));
        }
        if !source_files.is_empty() {
            evidence.push(format!("{} {language} source file(s)", source_files.len()));
        }
        let main = if language == "Java" {
            java_main_class(ctx, root)
        } else {
            None
        };
        let has_main = main.is_some();
        if let Some((fqcn, file, _)) = &main {
            evidence.push(format!("main class: {fqcn} ({file})"));
        }
        let bs = build_system.as_ref().map(|(name, _)| *name);
        let source_text = ctx
            .files_with_extensions(root, &["java", "kt", "scala", "groovy"])
            .iter()
            .filter_map(|f| ctx.read_at(root, f))
            .collect::<Vec<_>>()
            .join("\n");
        let is_server = source_text.contains("SpringApplication")
            || source_text.contains("HttpServer")
            || source_text.contains("ServerSocket")
            || source_text.contains("io.ktor")
            || source_text.contains("io.javalin")
            || source_text.contains("io.quarkus");
        let kind = if bs == Some("maven")
            || bs == Some("gradle")
            || bs == Some("ant")
            || bs == Some("sbt")
        {
            if is_server {
                RuntimeKind::Server
            } else {
                RuntimeKind::Cli
            }
        } else if (matches!(language, "Java" | "Kotlin") && has_main)
            || matches!(language, "Scala" | "Groovy")
        {
            RuntimeKind::Cli
        } else {
            RuntimeKind::Library
        };
        let method = match bs {
            Some("maven") => "maven",
            Some("gradle") => "gradle",
            Some("ant") => "ant",
            Some("sbt") => "sbt",
            _ => match language {
                "Kotlin" => "kotlinc",
                "Scala" => "scalac",
                "Groovy" => "groovyc",
                _ => "javac",
            },
        };
        let mut detection = new_detection(
            "jvm",
            language,
            "jvm",
            root,
            0.95,
            &evidence.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        detection.package_manager = bs.map(str::to_string);
        detection.build_system = Some(method.into());
        detection.kind = kind;
        detection.toolchains = match language {
            "Kotlin" => vec!["java".into(), "kotlin".into()],
            "Scala" => vec!["java".into(), "scala".into()],
            "Groovy" => vec!["java".into(), "groovy".into()],
            _ => vec!["java".into()],
        };
        if let Some(bs) = bs {
            detection.toolchains.push(bs.into());
        }
        if let Some((fqcn, _, _)) = main {
            detection.metadata.insert("main_class".into(), fqcn);
        }
        detection.metadata.insert(
            "has_sources".into(),
            if source_files.is_empty() {
                "false".into()
            } else {
                "true".into()
            },
        );
        vec![detection]
    }

    fn plan(&self, ctx: &RepoContext, detection: &Detection) -> Result<ProviderPlan> {
        let root = detection.root.as_str();
        let global_root = ctx.global(root, ".");
        let method = detection.build_system.as_deref().unwrap_or("javac");
        let language = detection.language.as_str();
        let mut plan = base_plan(detection);
        plan.package_manager = detection.package_manager.clone();
        plan.build_system = Some(method.into());
        plan.toolchains
            .push(toolchain("java", &["java", "javac", "jar"], None));
        if method == "maven" {
            plan.toolchains.push(toolchain("maven", &["mvn"], None));
        }
        if method == "gradle" {
            plan.toolchains.push(toolchain("gradle", &["gradle"], None));
        }
        if method == "ant" {
            plan.toolchains.push(toolchain("ant", &["ant"], None));
        }
        if method == "sbt" {
            plan.toolchains.push(toolchain("sbt", &["sbt"], None));
        }
        if language == "Kotlin" {
            plan.toolchains
                .push(toolchain("kotlin", &["kotlinc"], None));
        }
        if language == "Scala" {
            plan.toolchains
                .push(toolchain("scala", &["scalac", "scala"], None));
        }
        if language == "Groovy" {
            plan.toolchains
                .push(toolchain("groovy", &["groovyc", "groovy"], None));
        }
        let kind = detection.kind;
        if method == "javac" || method == "kotlinc" || method == "scalac" || method == "groovyc" {
            let (commands, inputs_text, _has_main) = if language == "Java" {
                let main = java_main_class(ctx, root);
                let main_class = main.as_ref().map(|(fqcn, _, _)| fqcn.clone());
                let compile = CommandDraft::argv(["/bin/sh", "-c", "set -eu; mkdir -p .lingopack/classes .lingopack/out; find . -name '*.java' -not -path './.lingopack/*' -print | LC_ALL=C sort > .lingopack/sources.txt; javac -encoding UTF-8 -d .lingopack/classes @.lingopack/sources.txt"]);
                let mut cmds = vec![compile];
                if let Some(fqcn) = &main_class {
                    cmds.push(CommandDraft::argv([
                        "jar",
                        "--create",
                        "--file",
                        ".lingopack/out/app.jar",
                        "--main-class",
                        fqcn,
                        "-C",
                        ".lingopack/classes",
                        ".",
                    ]));
                } else {
                    cmds.push(CommandDraft::argv([
                        "jar",
                        "--create",
                        "--file",
                        ".lingopack/out/app.jar",
                        "-C",
                        ".lingopack/classes",
                        ".",
                    ]));
                }
                (cmds, String::new(), main_class.is_some())
            } else if language == "Kotlin" {
                let sources: Vec<String> = ctx.files_with_extensions(root, &["kt", "kts"]);
                let mut args: Vec<String> = vec!["kotlinc".into()];
                args.extend(sources);
                args.extend(
                    ["-include-runtime", "-d", ".lingopack/out/app.jar"]
                        .iter()
                        .map(|s| s.to_string()),
                );
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                (vec![CommandDraft::argv(refs)], String::new(), true)
            } else if language == "Scala" {
                let sources: Vec<String> = ctx.files_with_extensions(root, &["scala"]);
                let quoted_sources: Vec<String> = sources
                    .iter()
                    .map(|source| {
                        if source
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "_-./".contains(c))
                        {
                            source.clone()
                        } else {
                            format!("'{}'", source.replace('\'', "'\\''"))
                        }
                    })
                    .collect();
                let script = format!(
                    "set -eu; mkdir -p .lingopack/classes .lingopack/out; exec scalac -d .lingopack/classes {}",
                    quoted_sources.join(" ")
                );
                (
                    vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
                    String::new(),
                    false,
                )
            } else {
                let entry = ctx
                    .first_existing(
                        root,
                        &["Main.groovy", "main.groovy", "App.groovy", "app.groovy"],
                    )
                    .or_else(|| {
                        ctx.files_with_extensions(root, &["groovy"])
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| "Main.groovy".into());
                let compile = CommandDraft::argv(["groovyc", "-d", ".lingopack/classes", &entry]);
                (vec![compile], entry, true)
            };
            let _ = inputs_text;
            let mut build_stage = StageDraft::new("build", StageKind::Build, commands)
                .with_desc("Compile sources with the native language toolchain")
                .in_dir(root)
                .outputs(&[
                    ctx.global(root, ".lingopack/out").as_str(),
                    ctx.global(root, ".lingopack/classes").as_str(),
                ])
                .cache_paths(&[
                    ctx.global(root, ".lingopack/out").as_str(),
                    ctx.global(root, ".lingopack/classes").as_str(),
                ])
                .incremental_cache_paths(&[
                    ctx.global(root, ".lingopack/classes").as_str(),
                    ctx.global(root, ".lingopack/out").as_str(),
                ]);
            build_stage.inputs = vec![global_root.clone()];
            plan.stages.push(build_stage);
            plan.cache_paths.push(ctx.global(root, ".lingopack/out"));
            if language == "Java" && main_has_class(detection) {
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/out/app.jar")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                let command = [
                    "java".into(),
                    "-jar".into(),
                    ".lingopack/out/app.jar".into(),
                ];
                let refs: Vec<&str> = command.iter().map(String::as_str).collect();
                plan.runtime = runtime_draft(kind, &refs, &global_root);
                plan.runtime_kind = kind;
                if kind == RuntimeKind::Server {
                    plan.runtime.required_env.push(
                        lingopack_core::model::EnvRequirement::optional(
                            "PORT",
                            Some("8080"),
                            "TCP port the application should listen on",
                        ),
                    );
                }
            } else if language == "Kotlin" {
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/out/app.jar")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                let command = [
                    "java".into(),
                    "-jar".into(),
                    ".lingopack/out/app.jar".into(),
                ];
                let refs: Vec<&str> = command.iter().map(String::as_str).collect();
                plan.runtime = runtime_draft(kind, &refs, &global_root);
                plan.runtime_kind = kind;
            } else if language == "Scala" {
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/classes")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                let main = scala_main_class(ctx, root).unwrap_or_else(|| "Main".into());
                let command = [
                    "scala".into(),
                    "run".into(),
                    "--jar".into(),
                    ".lingopack/classes".into(),
                    "--main-class".into(),
                    main,
                ];
                let refs: Vec<&str> = command.iter().map(String::as_str).collect();
                plan.runtime = runtime_draft(kind, &refs, &global_root);
                plan.runtime_kind = kind;
            } else if language == "Groovy" {
                let entry = ctx
                    .first_existing(
                        root,
                        &["Main.groovy", "main.groovy", "App.groovy", "app.groovy"],
                    )
                    .or_else(|| {
                        ctx.files_with_extensions(root, &["groovy"])
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| "Main.groovy".into());
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, &entry)],
                    exclude: vec![
                        ctx.global(root, ".lingopack"),
                        ctx.global(root, "lingopack-output"),
                    ],
                    auto_discover: false,
                };
                let command = ["groovy".into(), entry];
                let refs: Vec<&str> = command.iter().map(String::as_str).collect();
                plan.runtime = runtime_draft(kind, &refs, &global_root);
                plan.runtime_kind = kind;
            } else {
                // Library jar without a main class.
                plan.artifact = ArtifactDraft {
                    include: vec![ctx.global(root, ".lingopack/out/app.jar")],
                    exclude: Vec::new(),
                    auto_discover: false,
                };
                plan.runtime = runtime_draft(RuntimeKind::Library, &[], &global_root);
                plan.runtime_kind = RuntimeKind::Library;
            }
            plan.output_directory = Some(ctx.global(root, ".lingopack/out"));
            plan.cache_paths.sort();
            plan.cache_paths.dedup();
            return Ok(plan);
        }
        // Maven / Gradle / Ant / SBT
        //
        // Maven and Gradle dependency caches live under the conventional build
        // output directory (target/ or build/), not in a dot-directory at the
        // project root. Applications that lint or checkstyle the whole project
        // tree conventionally exclude their own build output; Spring PetClinic's
        // nohttp scan, for example, excludes **/target/** but scans everything
        // else. The cache paths stay workspace-relative so cache restore,
        // incremental restore and the package store keep working, and the
        // package-store scope points only at the dependency-cache subtree.
        let (
            commands,
            outputs,
            artifact_includes,
            artifact_excludes,
            cache_extra,
            package_store_extra,
        ) = match method {
            "maven" => {
                let runner = if ctx.has(root, "mvnw") {
                    "./mvnw"
                } else {
                    "mvn"
                };
                // Pin the archive timestamp for every Maven build: Maven
                // Archiver and the Spring Boot repackage plugin both honour
                // `project.build.outputTimestamp`, and otherwise fresh builds
                // at different wall-clock times produce different jars.
                // 1980-01-02 (not 1980-01-01T00:00:00Z) is inside Spring
                // Boot's build-info range, which starts at 1980-01-01T00:00:02Z.
                // `maven.gitcommitid.skip` matters too: the git-commit-id
                // plugin records `git.build.host` from the (random) Docker
                // container hostname into git.properties, which makes the jar
                // differ across otherwise identical builds even when the
                // timestamp is pinned.
                let script = format!(
                    "set -eu\nexec {runner} -B -T 1C -DskipTests \"-Dmaven.repo.local=$MAVEN_USER_HOME\" -Dproject.build.outputTimestamp=1980-01-02T00:00:00Z -Dmaven.gitcommitid.skip=true package\n"
                );
                let root_target = ctx.global(root, "target");
                let includes = vec![ctx.global(root, "target/*.jar")];
                let excludes = vec![
                    ctx.global(root, "target/*-sources.jar"),
                    ctx.global(root, "target/*-javadoc.jar"),
                    ctx.global(root, "target/original-*.jar"),
                ];
                (
                    vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
                    vec![root_target],
                    includes,
                    excludes,
                    Vec::new(),
                    vec![ctx.global(root, "target/.lingopack-m2")],
                )
            }
            "gradle" => {
                let runner = if ctx.has(root, "gradlew") {
                    "./gradlew"
                } else {
                    "gradle"
                };
                let init_script = "build/.lingopack-gradle-init.gradle";
                let script = format!(
                    "set -eu\nmkdir -p build\ncat > {init_script} <<'LINGOPACK_GRADLE_INIT'\n{GRADLE_INIT_SCRIPT}\nLINGOPACK_GRADLE_INIT\nexec {runner} build -x test --no-daemon --parallel --project-cache-dir \"$LINGOPACK_JVM_GRADLE_PROJECT_CACHE\" --init-script {init_script}\n"
                );
                let includes = vec![ctx.global(root, "build/libs/*.jar")];
                let excludes = vec![
                    ctx.global(root, "build/libs/*-sources.jar"),
                    ctx.global(root, "build/libs/*-javadoc.jar"),
                    ctx.global(root, "build/libs/*-plain.jar"),
                ];
                // A Gradle build can be a multi-project build: settings.gradle(.kts)
                // includes subprojects, each of which emits into its own `build`
                // directory. Capture every discovered project's build tree so a
                // warm cache restores the artifacts and Gradle task state of all
                // modules rather than only the root project. Without the
                // subproject outputs Gradle sees a restored project cache but
                // missing module outputs and the warm build fails to produce the
                // runnable jar.
                let outputs = gradle_build_dirs(ctx, root);
                (
                    vec![CommandDraft::argv(["/bin/sh", "-c", script.as_str()])],
                    outputs,
                    includes,
                    excludes,
                    Vec::new(),
                    vec![ctx.global(root, "build/.lingopack-gradle")],
                )
            }
            "ant" => {
                let argv = ["ant".to_string()];
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                let includes = vec![
                    ctx.global(root, "dist/*.jar"),
                    ctx.global(root, "build/*.jar"),
                    ctx.global(root, "target/*.jar"),
                ];
                (
                    vec![CommandDraft::argv(refs)],
                    vec![
                        ctx.global(root, "dist"),
                        ctx.global(root, "build"),
                        ctx.global(root, "target"),
                    ],
                    includes,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
            }
            _ => {
                let argv = [
                    "sbt".to_string(),
                    "-batch".to_string(),
                    "compile".to_string(),
                ];
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                let sbt_caches = vec![
                    ctx.global(root, ".lingopack/ivy"),
                    ctx.global(root, ".lingopack/sbt-boot"),
                    ctx.global(root, ".lingopack/sbt-global"),
                    ctx.global(root, ".lingopack/coursier"),
                ];
                (
                    vec![CommandDraft::argv(refs)],
                    vec![ctx.global(root, "target")],
                    vec![],
                    Vec::new(),
                    sbt_caches.clone(),
                    sbt_caches,
                )
            }
        };
        let output_refs: Vec<&str> = outputs.iter().map(String::as_str).collect();
        let cache_refs: Vec<&str> = outputs
            .iter()
            .chain(cache_extra.iter())
            .map(String::as_str)
            .collect();
        let mut build_stage = StageDraft::new("build", StageKind::Build, commands)
            .with_desc(&format!("Build with {method}"))
            .in_dir(root)
            .with_network(StageNetwork::Registries)
            .outputs(&output_refs)
            .cache_paths(&cache_refs);
        build_stage.inputs = vec![global_root.clone()];
        match method {
            "maven" => {
                let m2 = ctx.global(root, "target/.lingopack-m2");
                build_stage
                    .environment
                    .insert("MAVEN_USER_HOME".into(), format!("${{WORKSPACE}}/{m2}"));
            }
            "gradle" => {
                build_stage.environment.insert(
                    "GRADLE_USER_HOME".into(),
                    format!(
                        "${{WORKSPACE}}/{}",
                        ctx.global(root, "build/.lingopack-gradle")
                    ),
                );
                build_stage.environment.insert(
                    "LINGOPACK_JVM_GRADLE_PROJECT_CACHE".into(),
                    format!(
                        "${{WORKSPACE}}/{}",
                        ctx.global(root, "build/.lingopack-gradle-project")
                    ),
                );
            }
            "sbt" => {
                let workspace_prefix = "${WORKSPACE}";
                let ivy = format!("{workspace_prefix}/{}", ctx.global(root, ".lingopack/ivy"));
                let boot = format!(
                    "{workspace_prefix}/{}",
                    ctx.global(root, ".lingopack/sbt-boot")
                );
                let global = format!(
                    "{workspace_prefix}/{}",
                    ctx.global(root, ".lingopack/sbt-global")
                );
                build_stage.environment.insert("SBT_OPTS".into(), format!("-Dsbt.ivy.home={ivy} -Dsbt.boot.directory={boot} -Dsbt.global.base={global}"));
                build_stage.environment.insert(
                    "COURSIER_CACHE".into(),
                    format!(
                        "{workspace_prefix}/{}/coursier",
                        ctx.global(root, ".lingopack")
                    ),
                );
            }
            _ => {}
        }
        // Dependency/compiler caches survive source edits: restore the
        // declared build output dirs and package-manager caches on a full
        // stage miss, then reuse them for an incremental rebuild.
        build_stage.cache.incremental_paths =
            cache_refs.iter().map(|path| (*path).to_string()).collect();
        if !package_store_extra.is_empty() {
            let store_refs: Vec<&str> = package_store_extra.iter().map(String::as_str).collect();
            build_stage = build_stage.package_store_paths("jvm", &store_refs);
        }
        plan.stages.push(build_stage);
        plan.cache_paths.extend(outputs);
        plan.cache_paths.extend(cache_extra);
        plan.artifact = ArtifactDraft {
            include: artifact_includes,
            exclude: artifact_excludes,
            auto_discover: false,
        };
        plan.output_directory = Some(ctx.global(root, "target"));
        plan.runtime_kind = kind;
        let command = if method == "sbt" {
            vec!["sbt".into(), "-batch".into(), "run".into()]
        } else {
            vec!["java".into(), "-jar".into(), "${ARTIFACT}".into()]
        };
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
        plan.cache_paths.sort();
        plan.cache_paths.dedup();
        Ok(plan)
    }
}

/// Workspace-relative build output directories for the root Gradle project and
/// every subproject declared through a `build.gradle` / `build.gradle.kts`.
/// Included builds (for example `gradle/plugins`) are included too: their
/// outputs live under the same per-project `build` convention and capturing
/// them is harmless and avoids a stale compiled plugin when the cache restores.
fn gradle_build_dirs(ctx: &RepoContext, root: &str) -> Vec<String> {
    let mut modules: Vec<String> = vec![String::new()];
    for rel in ctx.rel_files(root) {
        let Some(parent) = rel
            .strip_suffix("/build.gradle.kts")
            .or_else(|| rel.strip_suffix("/build.gradle"))
        else {
            continue;
        };
        if parent.is_empty()
            || parent.split('/').any(|part| {
                part.is_empty()
                    || part == "build"
                    || part == ".lingopack"
                    || part == "node_modules"
                    || part == ".git"
            })
        {
            continue;
        }
        modules.push(parent.to_string());
    }
    modules.sort();
    modules.dedup();
    modules
        .into_iter()
        .map(|module| {
            let build = if module.is_empty() {
                "build".to_string()
            } else {
                format!("{module}/build")
            };
            ctx.global(root, &build)
        })
        .collect()
}

fn main_has_class(detection: &Detection) -> bool {
    detection.metadata.contains_key("main_class")
}

fn scala_main_class(ctx: &RepoContext, root: &str) -> Option<String> {
    for rel in ctx.files_with_extensions(root, &["scala"]) {
        let Some(text) = ctx.read_at(root, &rel) else {
            continue;
        };
        let package = text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("package ")
                .map(|p| p.trim().to_string())
        });
        for line in text.lines() {
            let line = line.trim();
            if let Some(pos) = line.find("object ") {
                if text.contains("def main(") || line.contains("extends App") {
                    let name: String = line[pos + 7..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() {
                        return Some(match package {
                            Some(p) => format!("{p}.{name}"),
                            None => name,
                        });
                    }
                }
            }
        }
    }
    None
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

    fn plan_for(files: &[(&str, &str)]) -> (tempfile::TempDir, ProviderPlan) {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            write(dir.path(), rel, content);
        }
        let collected = collect_test_files(dir.path());
        let ctx = RepoContext {
            root: dir.path(),
            files: &collected,
        };
        let detection = JvmProvider.detect(&ctx, ".").into_iter().next().unwrap();
        let plan = JvmProvider.plan(&ctx, &detection).unwrap();
        (dir, plan)
    }

    #[test]
    fn maven_plan_keeps_repository_cache_out_of_the_scanned_tree() {
        let (_dir, plan) = plan_for(&[
            ("pom.xml", "<project></project>"),
            (
                "src/main/java/App.java",
                "public class App { public static void main(String[] args) {} }",
            ),
        ]);
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert_eq!(build.commands[0].argv[0], "/bin/sh");
        let script = build.commands[0].argv.join(" ");
        assert!(script.contains("-Dmaven.repo.local=$MAVEN_USER_HOME"));
        assert!(
            script.contains("-Dproject.build.outputTimestamp=1980-01-02T00:00:00Z"),
            "Maven archives must be reproducible: {script}"
        );
        assert!(
            script.contains("-Dmaven.gitcommitid.skip=true"),
            "git-commit-id embeds the random container hostname: {script}"
        );
        assert!(!script.contains(".lingopack/m2"));
        assert!(!script.contains("/tmp/"));
        assert!(!build.environment.contains_key("MAVEN_OPTS"));
        assert_eq!(
            build.environment.get("MAVEN_USER_HOME").map(String::as_str),
            Some("${WORKSPACE}/target/.lingopack-m2")
        );
        // The Maven repository is part of the target output, so a stage-cache
        // hit restores the entire build state and the source scan never sees
        // a project-root cache directory.
        assert_eq!(build.cache.paths, vec!["target".to_string()]);
        assert_eq!(build.cache.incremental_paths, vec!["target".to_string()]);
        assert_eq!(
            build.cache.package_store.get("jvm").unwrap(),
            &vec!["target/.lingopack-m2".to_string()]
        );
        assert!(build
            .cache
            .paths
            .iter()
            .all(|p| !p.starts_with(".lingopack")));
    }

    #[test]
    fn gradle_plan_keeps_caches_under_build_output() {
        let (_dir, plan) = plan_for(&[
            ("build.gradle", "plugins { id 'java' }"),
            (
                "src/main/java/App.java",
                "public class App { public static void main(String[] args) {} }",
            ),
        ]);
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        let script = build.commands[0].argv.join(" ");
        assert!(script.contains("--project-cache-dir \"$LINGOPACK_JVM_GRADLE_PROJECT_CACHE\""));
        assert!(script.contains("--init-script build/.lingopack-gradle-init.gradle"));
        assert!(script.contains("class LingopackJarNormalizer"));
        assert!(script.contains("contains('ShadowJar')"));
        assert_eq!(
            build
                .environment
                .get("GRADLE_USER_HOME")
                .map(String::as_str),
            Some("${WORKSPACE}/build/.lingopack-gradle")
        );
        assert_eq!(
            build
                .environment
                .get("LINGOPACK_JVM_GRADLE_PROJECT_CACHE")
                .map(String::as_str),
            Some("${WORKSPACE}/build/.lingopack-gradle-project")
        );
        assert_eq!(build.cache.paths, vec!["build".to_string()]);
        assert_eq!(build.cache.incremental_paths, vec!["build".to_string()]);
        assert_eq!(
            build.cache.package_store.get("jvm").unwrap(),
            &vec!["build/.lingopack-gradle".to_string()]
        );
        assert!(build
            .cache
            .paths
            .iter()
            .all(|p| !p.starts_with(".lingopack")));
    }

    #[test]
    fn gradle_plan_caches_every_subproject_build_directory() {
        let (_dir, plan) = plan_for(&[
            (
                "settings.gradle.kts",
                "include(\"service\", \"service-api\", \"service-bus\")",
            ),
            ("build.gradle.kts", "plugins { java }"),
            ("service/build.gradle.kts", "plugins { java }"),
            ("service-api/build.gradle.kts", "plugins { java }"),
            ("service-bus/build.gradle.kts", "plugins { java }"),
            ("build.gradle", "plugins { id 'java' }"),
            (
                "src/main/java/App.java",
                "public class App { public static void main(String[] args) {} }",
            ),
        ]);
        let build = plan.stages.iter().find(|s| s.id == "build").unwrap();
        assert_eq!(
            build.cache.paths,
            vec![
                "build".to_string(),
                "service/build".to_string(),
                "service-api/build".to_string(),
                "service-bus/build".to_string(),
            ]
        );
        assert_eq!(build.cache.incremental_paths, build.cache.paths);
        assert_eq!(build.outputs, build.cache.paths);
    }
}
