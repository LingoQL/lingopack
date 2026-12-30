use std::fs::{self, File};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn is_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

use flate2::write::GzEncoder;
use flate2::Compression;
use lingopack_core::digest::Digest;
use lingopack_core::{LingoPackError, Result, VERSION};
use lingopack_ir::BuildPlan;
use lingopack_security::{canonical_root, ensure_safe_dir};
use serde_json::{json, Value};
use walkdir::WalkDir;

use crate::{artifact_error, sha256_file};
use sha2::{Digest as _, Sha256};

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
            header.set_mode(if is_executable(&meta) { 0o755 } else { 0o644 });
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

/// Build a runnable Docker image on top of a real base image and save a
/// Docker-archive tar loadable with `docker load -i image.tar`. Requires a
/// reachable Docker daemon and a pre-pulled base image.
fn docker_archive_cache_key(
    artifact_digest: &Digest,
    resolved_runtime: &Value,
    base_image: &str,
    optimized: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"dockerfile-layers-v3");
    hasher.update(artifact_digest.to_string().as_bytes());
    hasher.update(base_image.as_bytes());
    hasher.update(if optimized {
        &b"optimized"[..]
    } else {
        &b"standard"[..]
    });
    hasher.update(resolved_runtime.to_string().as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn docker_cache_root() -> Option<PathBuf> {
    if let Some(root) = std::env::var_os("LINGOPACK_CACHE_DIR") {
        return Some(PathBuf::from(root));
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        return Some(PathBuf::from(xdg).join("lingopack"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Some(PathBuf::from(home).join(".cache/lingopack"));
    }
    Some(std::env::temp_dir().join("lingopack-cache"))
}

#[allow(clippy::too_many_arguments)]
fn docker_layer_copies(
    artifact_dir: &Path,
    _optimized: bool,
    dest_root: &str,
) -> Result<Vec<String>> {
    let mut names: Vec<String> = fs::read_dir(artifact_dir)?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    names.sort_by_key(|name| {
        let priority = match name.as_str() {
            "node_modules" | ".venv" | "venv" | "vendor" | "site-packages" => 0,
            "package.json" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock"
            | "requirements.txt" => 1,
            _ => 2,
        };
        (priority, name.clone())
    });
    let mut lines = Vec::new();
    for name in names {
        let source = format!("artifact/{name}");
        let destination = format!("{dest_root}/{name}");
        let copy = serde_json::to_string(&vec![source, destination])?;
        // Keep application files owned by the non-root runtime user in both
        // standard and optimized images so Next.js caches and pnpm's script
        // runner can write inside the app directory.
        lines.push(format!("COPY --chown=65532:65532 {copy}\n"));
    }
    if lines.is_empty() {
        lines.push(format!("COPY --chown=65532:65532 artifact/ {dest_root}/\n"));
    }
    Ok(lines)
}

#[allow(clippy::too_many_arguments)]
pub fn export_docker_image(
    artifact_dir: &Path,
    staging: &Path,
    plan: &BuildPlan,
    resolved_runtime: &Value,
    base_image: &str,
    tag_override: Option<&str>,
    save_archive: bool,
    optimized: bool,
    artifact_digest: Option<&Digest>,
    created_at: &str,
    build_id: &str,
) -> Result<(Option<Digest>, String, String)> {
    let provider_id = plan.providers.first().map(|p| p.id.as_str()).unwrap_or("");
    let command: Vec<String> = resolved_runtime
        .get("command")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let static_runtime =
        plan.runtime.kind == lingopack_core::model::RuntimeKind::StaticSite && command.is_empty();
    if command.is_empty() && !static_runtime {
        return Err(LingoPackError::Unsupported(
            "Docker image export requires a runtime command (start.command/kind or a detected API/server); static directories are exported with nginx automatically or can set a start command in lingopack.toml".into(),
        ));
    }
    let version = plan
        .application
        .version
        .as_deref()
        .map(sanitize_tag)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "latest".into());
    let app = lingopack_core::ids::sanitize_app_name(&plan.application.name);
    let image_ref = tag_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("lingopack/{app}:{version}"));
    let archive_cache_entry: Option<PathBuf> = if save_archive {
        artifact_digest
            .map(|digest| docker_archive_cache_key(digest, resolved_runtime, base_image, optimized))
            .and_then(|key| docker_cache_root().map(|root| root.join("docker-archives").join(key)))
    } else {
        None
    };
    // Fast path: an unchanged image already has a cached archive. Return it
    // before invoking Docker at all, so repeat `--format docker` builds skip
    // the Dockerfile write, base-image inspect/pull, `docker build` and
    // `docker save` steps entirely.
    if save_archive {
        if let Some(entry) = &archive_cache_entry {
            let archive_hit = entry.with_extension("tar");
            let digest_hit = entry.with_extension("sha256");
            if archive_hit.is_file() && digest_hit.is_file() {
                let hex = fs::read_to_string(&digest_hit)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let non_empty = fs::metadata(&archive_hit)
                    .map(|metadata| metadata.len() > 0)
                    .unwrap_or(false);
                if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) && non_empty {
                    if let Ok(digest) = Digest::from_hex(&hex) {
                        if fs::copy(&archive_hit, staging.join("image.tar")).is_ok() {
                            return Ok((Some(digest), image_ref, "cached|cached".into()));
                        }
                    }
                }
            }
        }
    }
    let dockerfile_path = staging.join(".lingopack.Dockerfile");
    let mut dockerfile = String::new();
    dockerfile.push_str(&format!(
        "# Generated by LingoPack {VERSION} for build {build_id}\n"
    ));
    let mut cleanup_extra: Vec<PathBuf> = Vec::new();
    if static_runtime {
        let nginx_conf = staging.join(".lingopack-nginx.conf");
        let config = r#"worker_processes auto;
pid /tmp/lingopack-nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 512; }
http {
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  access_log /dev/stdout;
  client_body_temp_path /tmp/client_temp;
  proxy_temp_path /tmp/proxy_temp;
  fastcgi_temp_path /tmp/fastcgi_temp;
  uwsgi_temp_path /tmp/uwsgi_temp;
  scgi_temp_path /tmp/scgi_temp;
  server {
    listen 3000;
    listen [::]:3000;
    root /usr/share/nginx/html;
    index index.html;
    location / { try_files $uri $uri/ =404; }
  }
}
"#;
        fs::write(&nginx_conf, config)?;
        cleanup_extra.push(nginx_conf);
        dockerfile.push_str(&format!("FROM {base_image}\n"));
        dockerfile.push_str("WORKDIR /app\n");
        for line in docker_layer_copies(artifact_dir, optimized, "/app")? {
            dockerfile.push_str(&line);
        }
        for line in docker_layer_copies(artifact_dir, optimized, "/usr/share/nginx/html")? {
            dockerfile.push_str(&line);
        }
        dockerfile.push_str("COPY .lingopack-nginx.conf /etc/nginx/nginx.conf\n");
        dockerfile.push_str("USER 65532:65532\n");
        dockerfile.push_str("EXPOSE 3000\n");
        dockerfile.push_str("CMD [\"nginx\", \"-g\", \"daemon off;\"]\n");
    } else {
        let wd = resolved_runtime
            .get("working_directory")
            .and_then(|v| v.as_str())
            .unwrap_or(".");
        let trimmed = wd.trim_start_matches("./").trim_end_matches('/');
        let working_dir = if trimmed.is_empty() || trimmed == "." {
            "/app".to_string()
        } else {
            format!("/app/{trimmed}")
        };
        dockerfile.push_str(&format!("FROM {base_image}\n"));
        dockerfile.push_str("WORKDIR /app\n");
        // The generated image runs as UID 65532. Give it a writable HOME and
        // the package manager provisioned during the build so runtime commands
        // such as `pnpm run start` never need Corepack, network access, or a
        // write to `/.cache` on first container start.
        dockerfile.push_str("ENV HOME=/home/lingopack\n");
        if staging.join(".lingopack-runtime/home/node-pm/bin").is_dir() {
            dockerfile.push_str("ENV PATH=/home/lingopack/node-pm/bin:$PATH\n");
        }
        dockerfile.push_str("COPY --chown=65532:65532 .lingopack-runtime/home /home/lingopack\n");
        for line in docker_layer_copies(artifact_dir, optimized, "/app")? {
            dockerfile.push_str(&line);
        }
        if optimized {
            match provider_id {
                "node" => {
                    dockerfile.push_str("ENV NODE_ENV=production\n");
                }
                "python" => {
                    dockerfile.push_str("ENV PYTHONUNBUFFERED=1\n");
                    dockerfile.push_str("ENV PYTHONDONTWRITEBYTECODE=1\n");
                }
                _ => {}
            }
        }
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
                    dockerfile.push_str(&format!("ENV {name}={default}\n"));
                }
            }
        }
        if let Some(port) = resolved_runtime.get("port").and_then(|v| v.as_u64()) {
            dockerfile.push_str(&format!("EXPOSE {port}\n"));
        }
        dockerfile.push_str("USER 65532:65532\n");
        dockerfile.push_str(&format!("WORKDIR {working_dir}\n"));
        dockerfile.push_str(&format!("CMD {}\n", serde_json::to_string(&command)?));
    }
    fs::write(&dockerfile_path, &dockerfile)?;
    // Pull the base image on demand when it is missing locally. This keeps
    // the default per-language images invisible to end users on fresh hosts.
    let base_present = Command::new("docker")
        .args(["image", "inspect", base_image, "--format", "{{.Id}}"])
        .output()
        .ok()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !base_present {
        let attempts = std::env::var("LINGOPACK_IMAGE_PULL_ATTEMPTS")
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(3)
            .clamp(1, 10);
        let delay_ms = std::env::var("LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(2_000)
            .min(60_000);
        let mut last_error = String::new();
        let mut pulled = false;
        for attempt in 1..=attempts {
            match Command::new("docker").args(["pull", base_image]).output() {
                Ok(pull) if pull.status.success() => {
                    pulled = true;
                    break;
                }
                Ok(pull) => {
                    last_error = String::from_utf8_lossy(&pull.stderr).trim().to_string();
                }
                Err(error) => {
                    last_error =
                        format!("cannot run docker pull for base image '{base_image}': {error}");
                }
            }
            if attempt < attempts {
                std::thread::sleep(Duration::from_millis(
                    delay_ms.saturating_mul(attempt as u64),
                ));
            }
        }
        if !pulled {
            let _ = fs::remove_file(&dockerfile_path);
            for path in &cleanup_extra {
                let _ = fs::remove_file(path);
            }
            return Err(artifact_error(format!(
                "base image '{base_image}' is not present locally and automatic pull failed after {attempts} attempt(s): {last_error}"
            )));
        }
    }
    let output = Command::new("docker")
        .env("DOCKER_BUILDKIT", "1")
        .args(["build", "--pull=false", "-t", &image_ref, "-f"])
        .arg(&dockerfile_path)
        .arg(staging)
        .output()
        .map_err(|e| artifact_error(format!("cannot run docker for image export: {e}; install Docker Desktop/Engine or omit the 'docker' artifact format")))?;
    let _ = fs::remove_file(&dockerfile_path);
    for path in &cleanup_extra {
        let _ = fs::remove_file(path);
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: String = stderr
            .chars()
            .rev()
            .take(1600)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(artifact_error(format!(
            "docker image build failed for {image_ref} on base image '{base_image}' (ensure 'docker pull {base_image}' succeeds and the image supports Linux containers): {}",
            tail.trim()
        )));
    }
    let image_id = Command::new("docker")
        .args(["image", "inspect", &image_ref, "--format", "{{.Id}}"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let base_id = Command::new("docker")
        .args(["image", "inspect", base_image, "--format", "{{.Id}}"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let digest = if save_archive {
        let archive = staging.join("image.tar");
        // Docker image archives are content-addressed by image ID. Cache the
        // archive (and its digest) under the tenant cache directory so a
        // rebuild of an unchanged image skips the slow docker save + hash.
        let cached_digest: Option<Digest> = {
            let mut hit = None;
            if let Some(entry) = &archive_cache_entry {
                let archive_hit = entry.with_extension("tar");
                let digest_hit = entry.with_extension("sha256");
                if archive_hit.is_file() && digest_hit.is_file() {
                    let hex = fs::read_to_string(&digest_hit)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if hex.len() == 64
                        && hex.chars().all(|c| c.is_ascii_hexdigit())
                        && fs::copy(&archive_hit, &archive).is_ok()
                    {
                        hit = Digest::from_hex(&hex).ok();
                    }
                }
            }
            hit
        };
        if let Some(digest) = cached_digest {
            Some(digest)
        } else {
            // On Unix, stream the docker save through tee so SHA-256 is
            // computed while the archive is being written, avoiding a second
            // full read of image.tar afterwards.
            #[cfg(unix)]
            let pipelined: Option<Digest> = {
                let hash_cmd = if cfg!(target_os = "macos") {
                    "shasum -a 256"
                } else {
                    "sha256sum"
                };
                let script = format!(
                    "set -o pipefail; docker save \"$LP_IMAGE\" | tee \"$LP_ARCHIVE\" | {hash_cmd} | cut -d ' ' -f1"
                );
                let output = Command::new("/bin/sh")
                    .args(["-c", &script])
                    .env("LP_IMAGE", &image_ref)
                    .env("LP_ARCHIVE", &archive)
                    .output()
                    .ok();
                match output {
                    Some(out) if out.status.success() => {
                        let hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        let valid = hex.len() == 64
                            && hex.chars().all(|c| c.is_ascii_hexdigit())
                            && archive.metadata().map(|m| m.len() > 0).unwrap_or(false);
                        if valid {
                            Digest::from_hex(&hex).ok()
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            };
            #[cfg(not(unix))]
            let pipelined: Option<Digest> = None;
            let digest = if let Some(digest) = pipelined {
                digest
            } else {
                let save = Command::new("docker")
                    .args(["save", "-o"])
                    .arg(&archive)
                    .arg(&image_ref)
                    .output()
                    .map_err(|e| artifact_error(format!("cannot run docker save: {e}")))?;
                if !save.status.success() {
                    return Err(artifact_error(format!(
                        "docker save failed for {image_ref}: {}",
                        String::from_utf8_lossy(&save.stderr).trim()
                    )));
                }
                sha256_file(&archive)?
            };
            // Populate the archive cache for the next build (best effort).
            if let Some(entry) = &archive_cache_entry {
                if let Some(parent) = entry.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let archive_dest = entry.with_extension("tar");
                let digest_dest = entry.with_extension("sha256");
                let suffix = format!("tmp.{}", std::process::id());
                let archive_tmp = archive_dest.with_extension(format!("tar.{suffix}"));
                let digest_tmp = digest_dest.with_extension(format!("sha256.{suffix}"));
                if fs::copy(&archive, &archive_tmp).is_ok() {
                    let _ = fs::rename(&archive_tmp, &archive_dest);
                    if fs::write(&digest_tmp, digest.to_hex()).is_ok() {
                        let _ = fs::rename(&digest_tmp, &digest_dest);
                    }
                }
            }
            Some(digest)
        }
    } else {
        None
    };
    let _ = created_at;
    Ok((digest, image_ref, format!("{image_id}|{base_id}")))
}

pub(crate) fn sanitize_tag(value: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_archive_cache_key_distinguishes_optimized_and_base_image() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app"), b"hello").unwrap();
        let runtime = json!({"command": ["node", "index.js"]});
        let digest = Digest::sha256(b"hello");
        let standard = docker_archive_cache_key(&digest, &runtime, "node:22-bookworm", false);
        let standard_again = docker_archive_cache_key(&digest, &runtime, "node:22-bookworm", false);
        assert_eq!(standard, standard_again);
        // Toggling --optimized must never reuse the other mode's archive.
        let toggled = docker_archive_cache_key(&digest, &runtime, "node:22-bookworm", true);
        assert_ne!(standard, toggled);
        let slim = docker_archive_cache_key(&digest, &runtime, "node:22-bookworm-slim", true);
        assert_ne!(toggled, slim);
        let changed_digest = Digest::sha256(b"changed");
        let changed =
            docker_archive_cache_key(&changed_digest, &runtime, "node:22-bookworm", false);
        assert_ne!(standard, changed);
        drop(dir);
    }
}
