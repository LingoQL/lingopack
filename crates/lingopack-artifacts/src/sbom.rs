use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use lingopack_core::{LingoPackError, Result, VERSION};
use serde_json::{json, Value};
use walkdir::WalkDir;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub source: String,
}

impl Component {
    fn purl(&self) -> String {
        let kind = match self.source.as_str() {
            "npm" | "pnpm" | "yarn" | "bun" => "npm",
            "cargo" => "cargo",
            "go" => "golang",
            "pypi" | "poetry" => "pypi",
            "composer" => "composer",
            "gem" => "gem",
            _ => "generic",
        };
        if kind == "generic" {
            format!(
                "pkg:generic/{}@{}",
                url_encode(&self.name),
                url_encode(&self.version)
            )
        } else {
            format!(
                "pkg:{kind}/{}@{}",
                url_encode(&self.name),
                url_encode(&self.version)
            )
        }
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/' | b'@') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn add_component(set: &mut BTreeSet<Component>, name: &str, version: &str, source: &str) {
    let name = name.trim().trim_matches('"');
    if name.is_empty() {
        return;
    }
    set.insert(Component {
        name: name.to_string(),
        version: version.trim().trim_matches('"').to_string(),
        source: source.to_string(),
    });
}

fn parse_package_lock(text: &str, set: &mut BTreeSet<Component>) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (path, package) in packages {
            if path.is_empty() {
                continue;
            }
            let name = package
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    path.rsplit("node_modules/")
                        .next()
                        .filter(|n| !n.is_empty())
                        .map(str::to_string)
                });
            let version = package
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(name) = name {
                add_component(set, &name, version, "npm");
            }
        }
    } else if let Some(deps) = value.get("dependencies").and_then(Value::as_object) {
        fn walk(deps: &serde_json::Map<String, Value>, set: &mut BTreeSet<Component>) {
            for (name, dep) in deps {
                let version = dep
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                add_component(set, name, version, "npm");
                if let Some(nested) = dep.get("dependencies").and_then(Value::as_object) {
                    walk(nested, set);
                }
            }
        }
        walk(deps, set);
    }
}

fn parse_cargo_lock(text: &str, set: &mut BTreeSet<Component>) {
    // Parse the stable Cargo.lock subset directly instead of depending on TOML
    // parser edge cases across versions (e.g. a minimal [[package]] block).
    for block in text.split("[[package]]").skip(1) {
        let mut name = String::new();
        let mut version = String::from("unknown");
        for line in block.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("name = ") {
                name = value.trim().trim_matches('"').to_string();
            } else if let Some(value) = line.strip_prefix("version = ") {
                version = value.trim().trim_matches('"').to_string();
            }
        }
        if !name.is_empty() {
            add_component(set, &name, &version, "cargo");
        }
    }
}

fn parse_go_sum(text: &str, set: &mut BTreeSet<Component>) {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(module), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        if version.ends_with("/go.mod") {
            continue;
        }
        add_component(set, module, version.trim_start_matches('v'), "go");
    }
}

fn parse_requirements(text: &str, set: &mut BTreeSet<Component>) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((name, version)) = line.split_once("==") {
            add_component(
                set,
                name,
                version.split(';').next().unwrap_or(version),
                "pypi",
            );
        } else if line.contains("=") {
            let (name, version) = line.split_once('=').unwrap_or((line, "unknown"));
            add_component(
                set,
                name.trim_end_matches(['<', '>', '!', '~']),
                version,
                "pypi",
            );
        }
    }
}

fn parse_composer_lock(text: &str, set: &mut BTreeSet<Component>) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    for key in ["packages", "packages-dev"] {
        if let Some(packages) = value.get(key).and_then(Value::as_array) {
            for package in packages {
                let name = package.get("name").and_then(Value::as_str).unwrap_or("");
                let version = package
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                add_component(set, name, version, "composer");
            }
        }
    }
}

fn parse_gemfile_lock(text: &str, set: &mut BTreeSet<Component>) {
    let mut in_specs = false;
    for line in text.lines() {
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        if in_specs && !line.starts_with(' ') {
            in_specs = false;
        }
        if !in_specs || !line.starts_with("    ") {
            continue;
        }
        let trimmed = line.trim();
        if let Some((name, rest)) = trimmed.split_once(' ') {
            if let Some(version) = rest.strip_prefix('(').and_then(|r| r.split(')').next()) {
                add_component(set, name, version, "gem");
            }
        }
    }
}

fn parse_poetry_lock(text: &str, set: &mut BTreeSet<Component>) {
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return;
    };
    if let Some(packages) = value.get("package").and_then(|p| p.as_array()) {
        for package in packages {
            let name = package.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let version = package
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            add_component(set, name, version, "poetry");
        }
    }
}

fn parse_pnpm_lock(text: &str, set: &mut BTreeSet<Component>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('/') || !trimmed.ends_with(':') {
            continue;
        }
        let key = trimmed.trim_start_matches('/').trim_end_matches(':');
        if let Some(at) = key.rfind('@') {
            if at > 0
                && key
                    .as_bytes()
                    .get(at + 1)
                    .is_some_and(|b| b.is_ascii_digit())
            {
                add_component(set, &key[..at], &key[at + 1..], "pnpm");
            }
        }
    }
}

fn parse_yarn_lock(text: &str, set: &mut BTreeSet<Component>) {
    let mut pending: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            let key = line.trim_end_matches(':').trim_matches('"');
            let spec = key.split(',').next().unwrap_or(key).trim_matches('"');
            let name = if let Some(pos) = spec.rfind('@') {
                if pos > 0 {
                    spec[..pos].to_string()
                } else {
                    spec.to_string()
                }
            } else {
                spec.to_string()
            };
            pending = Some(name);
        } else if let Some(rest) = line.trim().strip_prefix("version ") {
            if let (Some(name), Some(version)) = (&pending, Some(rest.trim().trim_matches('"'))) {
                add_component(set, name, version, "yarn");
                pending = None;
            }
        }
    }
}

/// Discover dependency components from lockfiles in the repository. This is an
/// inventory of declared/locked packages, not a vulnerability scan.
pub fn collect_components(workspace: &Path) -> Result<Vec<Component>> {
    let mut set = BTreeSet::new();
    let walker = WalkDir::new(workspace)
        .max_depth(5)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if !entry.file_type().is_dir() {
                return true;
            }
            !matches!(
                entry.file_name().to_str(),
                Some(
                    ".git"
                        | "node_modules"
                        | "target"
                        | ".venv"
                        | "venv"
                        | ".lingopack"
                        | "lingopack-output"
                        | "vendor"
                        | ".build"
                        | "dist"
                        | "build"
                        | ".next"
                        | ".nuxt"
                        | ".output"
                        | ".svelte-kit"
                        | ".turbo"
                        | ".nx"
                        | ".cache"
                        | ".parcel-cache"
                        | ".yarn"
                        | ".pnpm-store"
                        | ".gradle"
                        | ".angular"
                        | ".dart_tool"
                        | ".terraform"
                        | "__pycache__"
                        | "coverage"
                        | "bower_components"
                )
            )
        });
    for entry in walker {
        let entry = entry.map_err(|e| {
            LingoPackError::Artifact(format!("dependency inventory walk failed: {e}"))
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        // Only lockfiles are dependency inventory inputs. Avoid reading the
        // (potentially very large) build outputs and source files in the tree.
        if !matches!(
            name.as_str(),
            "package-lock.json"
                | "npm-shrinkwrap.json"
                | "Cargo.lock"
                | "go.sum"
                | "requirements.txt"
                | "requirements-prod.txt"
                | "composer.lock"
                | "Gemfile.lock"
                | "poetry.lock"
                | "pnpm-lock.yaml"
                | "yarn.lock"
        ) {
            continue;
        }
        if entry
            .metadata()
            .map(|m| m.len() > 32 * 1024 * 1024)
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        match name.as_str() {
            "package-lock.json" | "npm-shrinkwrap.json" => parse_package_lock(&text, &mut set),
            "Cargo.lock" => parse_cargo_lock(&text, &mut set),
            "go.sum" => parse_go_sum(&text, &mut set),
            "requirements.txt" | "requirements-prod.txt" => parse_requirements(&text, &mut set),
            "composer.lock" => parse_composer_lock(&text, &mut set),
            "Gemfile.lock" => parse_gemfile_lock(&text, &mut set),
            "poetry.lock" => parse_poetry_lock(&text, &mut set),
            "pnpm-lock.yaml" => parse_pnpm_lock(&text, &mut set),
            "yarn.lock" => parse_yarn_lock(&text, &mut set),
            _ => {}
        }
    }
    Ok(set.into_iter().collect())
}

/// Build SPDX 2.3 and CycloneDX 1.5 JSON documents from the dependency inventory.
pub fn build_sboms(
    workspace: &Path,
    app_name: &str,
    app_version: Option<&str>,
    created_at: &str,
    build_id: &str,
) -> Result<(Value, Value, usize)> {
    let components = collect_components(workspace)?;
    let app_version = app_version.unwrap_or("0.0.0");
    let namespace = format!(
        "https://lingopack.dev/spdx/{}/{}/{}",
        url_encode(app_name),
        url_encode(app_version),
        url_encode(build_id)
    );
    let mut spdx_packages = vec![json!({
        "SPDXID": "SPDXRef-Root",
        "name": app_name, "versionInfo": app_version,
        "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
        "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
        "supplier": "NOASSERTION", "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "APPLICATION"
    })];
    let mut spdx_relationships = vec![
        json!({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Root"}),
    ];
    let mut cdx_components = Vec::new();
    let mut cdx_refs = Vec::new();
    for (index, component) in components.iter().enumerate() {
        let spdx_id = format!("SPDXRef-Package-{}", index + 1);
        let purl = component.purl();
        spdx_packages.push(json!({
            "SPDXID": spdx_id, "name": component.name, "versionInfo": component.version,
            "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
            "supplier": "NOASSERTION", "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "LIBRARY",
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]
        }));
        spdx_relationships.push(json!({"spdxElementId": "SPDXRef-Root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": spdx_id}));
        let bom_ref = format!("pkg-{}", index + 1);
        cdx_refs.push(bom_ref.clone());
        cdx_components.push(json!({"type": "library", "bom-ref": bom_ref, "name": component.name, "version": component.version, "purl": purl, "scope": "required"}));
    }
    let spdx = json!({
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}-sbom", app_name), "documentNamespace": namespace,
        "creationInfo": {"created": created_at, "creators": [format!("Tool: lingopack-{VERSION}")]},
        "packages": spdx_packages, "relationships": spdx_relationships,
        "comment": "Dependency inventory generated from lockfiles by LingoPack. Licenses are NOASSERTION unless verified separately."
    });
    let serial = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, namespace.as_bytes()).to_string();
    let cdx = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": format!("urn:uuid:{serial}"), "version": 1,
        "metadata": {
            "timestamp": created_at,
            "tools": {"components": [{"type": "application", "name": "lingopack", "version": VERSION}]},
            "component": {"type": "application", "bom-ref": "root", "name": app_name, "version": app_version}
        },
        "components": cdx_components,
        "dependencies": [{"ref": "root", "dependsOn": cdx_refs}]
    });
    Ok((spdx, cdx, components.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_lockfiles_into_both_sboms() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/express":{"version":"4.19.2"}}}"#).unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("requirements.txt"),
            "fastapi==0.115.0\n# comment\n",
        )
        .unwrap();
        let (spdx, cdx, count) = build_sboms(
            dir.path(),
            "app",
            Some("1.0.0"),
            "2026-01-01T00:00:00Z",
            "build-1",
        )
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(spdx["packages"].as_array().unwrap().len(), 4);
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["components"].as_array().unwrap().len(), 3);
        let purls: Vec<String> = cdx["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["purl"].as_str().unwrap().to_string())
            .collect();
        assert!(purls.iter().any(|p| p == "pkg:pypi/fastapi@0.115.0"));
    }

    #[test]
    fn go_sum_dedup_and_gemfile_parse() {
        let mut set = BTreeSet::new();
        parse_go_sum(
            "github.com/x/y v1.2.3 h1:abc\ngithub.com/x/y v1.2.3/go.mod h1:def\n",
            &mut set,
        );
        assert_eq!(set.len(), 1);
        let mut gem = BTreeSet::new();
        parse_gemfile_lock(
            "GEM\n  specs:\n    rack (3.0.0)\n    sinatra (4.0.0)\n",
            &mut gem,
        );
        assert_eq!(gem.len(), 2);
    }
}
