//! Explainable repository inspection and automatic detection.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lingopack_core::digest::Digest;
use lingopack_core::model::Detection;
use lingopack_core::{LingoPackError, Result};
use lingopack_providers::{detect_all, RepoContext};
use lingopack_security::snapshot::{scan_source_tree, SourceManifest, SourceSnapshotOptions};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".tox",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "__pycache__",
    ".lingopack",
    "lingopack-output",
    ".mypy_cache",
    ".pytest_cache",
    ".idea",
    ".vscode",
    "vendor",
    "bazel-bin",
    "bazel-out",
    "bazel-testlogs",
];

/// Source-extension language signal. These are hints for the human report and
/// for multi-language evidence; they never grant build support by themselves.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanguageSignal {
    pub language: String,
    pub file_count: usize,
    pub extensions: Vec<String>,
    pub evidence: String,
}

#[derive(Clone, Debug)]
pub struct Inspection {
    pub source: SourceManifest,
    pub files: Vec<String>,
    pub detections: Vec<Detection>,
    pub language_signals: Vec<LanguageSignal>,
}

fn security(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Security(message.into())
}

/// List regular source files for detection. Heavy dependency directories and
/// build outputs (except conventional static `dist/`/`build/` directories) are
/// excluded to avoid being influenced by installed third-party content.
pub fn detection_file_list(root: &Path) -> Result<Vec<String>> {
    let root = fs::canonicalize(root).map_err(|e| {
        LingoPackError::InvalidInput(format!("cannot access source directory: {e}"))
    })?;
    let mut files = Vec::new();
    let walker = WalkDir::new(&root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.path() == root {
                return true;
            }
            if !entry.file_type().is_dir() {
                return true;
            }
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !EXCLUDED_DIRS.contains(&name))
        });
    for entry in walker {
        let entry = entry.map_err(|e| security(format!("repository walk failed: {e}")))?;
        if entry.path() == root {
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| security("path escaped root during repository inspection"))?;
        let text = relative
            .to_str()
            .ok_or_else(|| security("repository contains a non-UTF-8 file name"))?
            .replace('\\', "/");
        if text.len() > 1024 {
            continue;
        }
        files.push(text);
        if files.len() > 300_000 {
            return Err(security(
                "repository exceeds the 300000-file detection limit",
            ));
        }
    }
    files.sort();
    Ok(files)
}

fn extension_map() -> BTreeMap<&'static str, &'static str> {
    let mut map = BTreeMap::new();
    for (lang, exts) in [
        ("JavaScript", &["js", "mjs", "cjs", "jsx"][..]),
        ("TypeScript", &["ts", "tsx", "mts", "cts"][..]),
        ("Python", &["py"][..]),
        ("Go", &["go"][..]),
        ("Rust", &["rs"][..]),
        ("Java", &["java"][..]),
        ("Kotlin", &["kt", "kts"][..]),
        ("Scala", &["scala"][..]),
        ("C#", &["cs"][..]),
        ("F#", &["fs"][..]),
        ("C", &["c", "h"][..]),
        ("C++", &["cpp", "cc", "cxx", "hpp", "hxx"][..]),
        ("Assembly", &["s", "asm"][..]),
        ("PHP", &["php"][..]),
        ("Ruby", &["rb"][..]),
        ("Elixir", &["ex", "exs"][..]),
        ("Gleam", &["gleam"][..]),
        ("Clojure", &["clj", "cljs", "cljc"][..]),
        ("COBOL", &["cob", "cbl", "cobol"][..]),
        ("Crystal", &["cr"][..]),
        ("Dart", &["dart"][..]),
        ("Swift", &["swift"][..]),
        ("Zig", &["zig"][..]),
        ("Haskell", &["hs", "lhs"][..]),
        ("Lua", &["lua"][..]),
        ("Perl", &["pl", "pm"][..]),
        ("Tcl", &["tcl"][..]),
        ("Groovy", &["groovy"][..]),
        ("PowerShell", &["ps1", "psm1", "psd1"][..]),
        ("Scheme", &["scm", "ss"][..]),
        ("Racket", &["rkt"][..]),
        ("Fortran", &["f", "f90", "f95", "f03", "f08"][..]),
        ("COBOL", &["cob", "cbl"][..]),
        ("Pascal", &["pas", "pp", "dpr"][..]),
        ("Nim", &["nim"][..]),
        ("D", &["d"][..]),
        ("Julia", &["jl"][..]),
        ("R", &["r"][..]),
        ("OCaml", &["ml", "mli"][..]),
        ("Solidity", &["sol"][..]),
        ("CUDA", &["cu"][..]),
        ("Verilog", &["v", "sv"][..]),
        ("HTML", &["html", "htm"][..]),
        ("CSS", &["css"][..]),
    ] {
        for ext in exts {
            map.insert(*ext, lang);
        }
    }
    map
}

pub fn detect_language_signals(files: &[String]) -> Vec<LanguageSignal> {
    let map = extension_map();
    let mut counts: BTreeMap<&'static str, (usize, Vec<String>)> = BTreeMap::new();
    for file in files {
        let lower = file.to_ascii_lowercase();
        let ext = lower.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        if let Some(language) = map.get(ext) {
            let entry = counts.entry(language).or_default();
            entry.0 += 1;
            if !entry.1.iter().any(|e| e == ext) {
                entry.1.push(ext.to_string());
            }
        }
    }
    counts
        .into_iter()
        .map(|(language, (count, mut extensions))| {
            extensions.sort();
            LanguageSignal {
                language: language.to_string(),
                file_count: count,
                evidence: format!(
                    "{} source file(s) with extensions: {}",
                    count,
                    extensions.join(", ")
                ),
                extensions,
            }
        })
        .collect()
}

/// Inspect a directory: compute the source snapshot digest, discover languages
/// and frameworks, and retain all evidence for the plan.
pub fn inspect_source(root: &Path) -> Result<Inspection> {
    let metadata = fs::metadata(root).map_err(|e| {
        LingoPackError::InvalidInput(format!("cannot inspect {}: {e}", root.display()))
    })?;
    if !metadata.is_dir() {
        return Err(LingoPackError::InvalidInput(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let source = scan_source_tree(root, &SourceSnapshotOptions::for_source_tree_at(root))?;
    let files = detection_file_list(root)?;
    let ctx = RepoContext {
        root,
        files: &files,
    };
    let detections = detect_all(&ctx);
    let language_signals = detect_language_signals(&files);
    Ok(Inspection {
        source,
        files,
        detections,
        language_signals,
    })
}

/// Additional extension-only detections for the plan, clearly marked as weak
/// evidence and never used to choose a build.
pub fn supporting_detections(inspection: &Inspection) -> Vec<Detection> {
    let primary_languages: Vec<String> = inspection
        .detections
        .iter()
        .map(|d| d.language.to_ascii_lowercase())
        .collect();
    inspection
        .language_signals
        .iter()
        .filter(|signal| {
            let lang = signal.language.to_ascii_lowercase();
            !primary_languages.iter().any(|p| {
                p == &lang
                    || (lang == "javascript" && p == "typescript")
                    || (lang == "html" && p == "staticfile")
            })
        })
        .map(|signal| Detection {
            provider_id: "file-signal".into(),
            language: signal.language.clone(),
            ecosystem: "source-file-signal".into(),
            framework: None,
            package_manager: None,
            build_system: None,
            kind: lingopack_core::model::RuntimeKind::Unknown,
            confidence: 0.3,
            root: ".".into(),
            evidence: vec![signal.evidence.clone()],
            toolchains: Vec::new(),
            metadata: BTreeMap::new(),
        })
        .collect()
}

pub fn source_tree_digest(source: &SourceManifest) -> Digest {
    source.tree_digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn detects_python_and_node_services_with_evidence() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("services/api")).unwrap();
        fs::write(
            dir.path().join("services/api/package.json"),
            r#"{"name":"api","scripts":{"start":"node server.js"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("services/api/server.js"),
            "require('http').createServer((q,s)=>s.end('ok')).listen(process.env.PORT||3000)",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("services/worker")).unwrap();
        fs::write(
            dir.path().join("services/worker/main.py"),
            "print('worker')\n",
        )
        .unwrap();
        let inspection = inspect_source(dir.path()).unwrap();
        assert!(inspection.detections.iter().any(|d| d.provider_id == "node"
            && d.root == "services/api"
            && d.kind == lingopack_core::model::RuntimeKind::Server));
        assert!(inspection
            .detections
            .iter()
            .any(|d| d.provider_id == "python" && d.root == "services/worker"));
        assert!(!inspection
            .source
            .entries
            .iter()
            .any(|e| e.path.starts_with(".git")));
        assert!(inspection
            .language_signals
            .iter()
            .any(|s| s.language == "JavaScript"));
    }

    #[test]
    fn static_html_is_detected_without_configuration() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("index.html"), "<h1>Hello</h1>").unwrap();
        fs::write(dir.path().join("style.css"), "h1{color:red}").unwrap();
        let inspection = inspect_source(dir.path()).unwrap();
        let static_detection = inspection
            .detections
            .iter()
            .find(|d| d.provider_id == "static")
            .unwrap();
        assert_eq!(
            static_detection.kind,
            lingopack_core::model::RuntimeKind::StaticSite
        );
        assert!(static_detection
            .evidence
            .iter()
            .any(|e| e.contains("index.html")));
    }
}
