use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use flate2::write::GzEncoder;
use flate2::Compression;
use lingopack_core::digest::Digest;
use lingopack_core::{LingoPackError, Result, VERSION};
use lingopack_ir::BuildPlan;
use lingopack_security::{canonical_root, ensure_safe_dir};
use serde_json::{json, Value};
use walkdir::WalkDir;

use crate::{artifact_error, sha256_file};

fn write_layer_tar(artifact_dir: &Path, destination: &Path) -> Result<()> {
    let root = canonical_root(artifact_dir)?;
    let file = File::create(destination)?;
    let mut builder = tar::Builder::new(file);
    let mut dirs_seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    dirs_seen.insert("app".into());
    let entries: Vec<_> = WalkDir::new(&root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .collect();
    for entry in entries {
        let entry = entry.map_err(|e| artifact_error(format!("OCI layer walk failed: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| artifact_error("OCI layer path escaped root"))?
            .to_str()
            .ok_or_else(|| artifact_error("OCI layer path is not UTF-8"))?
            .replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        let name = format!("app/{rel}");
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_dir() {
            // Emit parent directories once, in lexical order.
            let mut current = String::new();
            for component in name.split('/') {
                if !current.is_empty() {
                    current.push('/');
                }
                current.push_str(component);
                if dirs_seen.insert(current.clone()) {
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    header.set_mtime(0);
                    header.set_uid(0);
                    header.set_gid(0);
                    header.set_cksum();
                    builder.append_data(&mut header, format!("{current}/"), io::empty())?;
                }
            }
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        if meta.file_type().is_symlink() {
            let target = fs::read_link(entry.path())?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name(target)?;
            header.set_cksum();
            builder.append_data(&mut header, &name, io::empty())?;
        } else if meta.is_file() {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            header.set_mode(if meta.permissions().mode() & 0o111 != 0 {
                0o755
            } else {
                0o644
            });
            header.set_cksum();
            let mut source = File::open(entry.path())?;
            builder.append_data(&mut header, &name, &mut source)?;
        }
    }
    let file = builder
        .into_inner()
        .map_err(|e| artifact_error(format!("cannot finalize OCI layer: {e}")))?;
    file.sync_all()?;
    Ok(())
}

fn gzip_file(source: &Path, destination: &Path) -> Result<()> {
    let mut input = File::open(source)?;
    let output = File::create(destination)?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    io::copy(&mut input, &mut encoder)?;
    let output = encoder
        .finish()
        .map_err(|e| artifact_error(format!("cannot finalize OCI layer compression: {e}")))?;
    output.sync_all()?;
    Ok(())
}

fn oci_arch(arch: &str) -> String {
    match arch {
        "arm64" | "aarch64" => "arm64".into(),
        "x86_64" | "amd64" => "amd64".into(),
        "x86" | "i386" | "i686" => "386".into(),
        other => other.to_ascii_lowercase(),
    }
}
fn oci_os(os: &str) -> String {
    match os {
        "macos" => "darwin".into(),
        "windows" => "windows".into(),
        "linux" => "linux".into(),
        other => other.to_ascii_lowercase(),
    }
}

/// Build a real OCI image layout from the artifact directory. The layer is a
/// gzip tar rooted at `/app`, the config sets a resolved command and non-root
/// user, and no secret values are embedded.
pub fn export_oci_layout(
    artifact_dir: &Path,
    staging: &Path,
    plan: &BuildPlan,
    resolved_runtime: &Value,
    created_at: &str,
    build_id: &str,
) -> Result<(Digest, Digest, String)> {
    let command: Vec<String> = resolved_runtime
        .get("command")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if command.is_empty() {
        return Err(LingoPackError::Unsupported(
            "OCI image export requires a runtime command; static sites remain directory artifacts"
                .into(),
        ));
    }
    let layout = staging.join("oci");
    ensure_safe_dir(staging, "oci/blobs/sha256")?;
    let blobs = layout.join("blobs/sha256");
    let layer_tar = layout.join(".layer.tar");
    let layer_gz = layout.join(".layer.tar.gz");
    write_layer_tar(artifact_dir, &layer_tar)?;
    let diff_id = sha256_file(&layer_tar)?;
    gzip_file(&layer_tar, &layer_gz)?;
    let layer_digest = sha256_file(&layer_gz)?;
    let layer_size = fs::metadata(&layer_gz)?.len();
    fs::rename(&layer_gz, blobs.join(layer_digest.to_hex()))?;
    let _ = fs::remove_file(&layer_tar);
    let _ = fs::remove_file(&layer_gz);

    let arch = oci_arch(&plan.target.architecture);
    let os = oci_os(&plan.target.platform);
    let working_dir = {
        let wd = resolved_runtime
            .get("working_directory")
            .and_then(|v| v.as_str())
            .unwrap_or(".");
        let trimmed = wd.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            "/app".into()
        } else {
            format!("/app/{trimmed}")
        }
    };
    let mut envs: Vec<String> = vec![
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "LANG=C.UTF-8".into(),
        "LC_ALL=C.UTF-8".into(),
        "TZ=UTC".into(),
    ];
    if let Some(required) = resolved_runtime
        .get("required_env")
        .and_then(|v| v.as_array())
    {
        for env in required {
            if env.get("secret").and_then(|v| v.as_bool()) == Some(true) {
                continue;
            }
            if let (Some(name), Some(default)) = (
                env.get("name").and_then(|v| v.as_str()),
                env.get("default").and_then(|v| v.as_str()),
            ) {
                envs.push(format!("{name}={default}"));
            }
        }
    }
    let created = if plan.reproducibility.enabled {
        "1970-01-01T00:00:00Z".to_string()
    } else {
        created_at.to_string()
    };
    let mut image_config = json!({
        "architecture": arch, "os": os, "created": created,
        "config": {
            "Env": envs, "Cmd": command, "WorkingDir": working_dir, "User": "65532:65532",
            "Labels": {
                "org.opencontainers.image.title": plan.application.name,
                "org.opencontainers.image.version": plan.application.version.clone().unwrap_or_else(|| "0.0.0".into()),
                "org.opencontainers.image.created": created,
                "dev.lingopack.plan.digest": plan.plan_digest()?.to_string(),
                "dev.lingopack.policy.version": plan.security.policy_version.to_string(),
            }
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id.to_string()]},
        "history": [{"created": created, "created_by": format!("lingopack {VERSION}")}],
    });
    if let Some(port) = resolved_runtime.get("port").and_then(|v| v.as_u64()) {
        image_config["config"]["ExposedPorts"] = json!({ format!("{port}/tcp"): {} });
    }
    let config_bytes = serde_json::to_vec(&image_config)?;
    let config_digest = crate::sha256_bytes(&config_bytes);
    fs::write(blobs.join(config_digest.to_hex()), &config_bytes)?;
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config_bytes.len()},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer_digest, "size": layer_size}],
        "annotations": {
            "org.opencontainers.image.title": plan.application.name,
            "org.opencontainers.image.created": created,
            "dev.lingopack.build.id": build_id,
        }
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_digest = crate::sha256_bytes(&manifest_bytes);
    fs::write(blobs.join(manifest_digest.to_hex()), &manifest_bytes)?;
    let version = plan
        .application
        .version
        .as_deref()
        .map(sanitize_tag)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "latest".into());
    let app = lingopack_core::ids::sanitize_app_name(&plan.application.name);
    let image_ref = format!("lingopack/{app}:{version}");
    let index = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest, "size": manifest_bytes.len(),
            "platform": {"architecture": arch, "os": os},
            "annotations": {"org.opencontainers.image.ref.name": image_ref},
        }],
    });
    let index_bytes = serde_json::to_vec(&index)?;
    let index_digest = crate::sha256_bytes(&index_bytes);
    fs::write(layout.join("index.json"), &index_bytes)?;
    fs::write(
        layout.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    Ok((manifest_digest, index_digest, image_ref))
}

fn sanitize_tag(value: &str) -> String {
    let mut out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches(|c| c == '.' || c == '-').to_string();
    if out.is_empty() {
        return out;
    }
    if out.len() > 100 {
        out[..100].trim_end_matches(['.', '-']).to_string()
    } else {
        out
    }
}

#[allow(dead_code)]
fn _read_wrapper(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    Ok(buf)
}
