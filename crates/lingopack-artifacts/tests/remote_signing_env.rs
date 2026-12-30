//! End-to-end test for the environment-controlled remote signing path.
//!
//! This integration test runs in its own process (one test per binary), so
//! setting LINGOPACK_SIGNING_SERVICE_URL / LINGOPACK_SIGNING_TOKEN / tenant
//! cannot race with other artifact tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lingopack_artifacts::{export_artifacts, verify_artifacts, ExportOptions};
use lingopack_core::digest::Digest;
use lingopack_core::model::{
    BackendKind, NetworkPolicy, ResourceLimits, RuntimeKind, SecurityProfile, StageKind,
    StageNetwork,
};
use lingopack_core::BUILD_PLAN_VERSION;
use lingopack_ir::{
    ApplicationSpec, ArtifactSpec, BuildPlan, CacheSpec, CommandSpec, DetectionRecord,
    GeneratorInfo, ProvenanceSpec, ReproducibilitySpec, RuntimeSpec, SecretsSpec, SecuritySpec,
    SourceSnapshot, Stage, StageCacheSpec, TargetSpec,
};
use lingopack_security::snapshot::{scan_source_tree, SourceSnapshotOptions};
use lingopack_signing::{
    issue_token, Action, FileKeyProvider, KeyProvider, RotateOptions, ServiceConfig, SigningService,
};
use serde_json::Value;

const ENV_KEYS: [&str; 3] = [
    "LINGOPACK_SIGNING_SERVICE_URL",
    "LINGOPACK_SIGNING_TOKEN",
    "LINGOPACK_SIGNING_TENANT",
];

fn plan(formats: &[&str], command: &[&str], include: &[&str]) -> BuildPlan {
    let stage = Stage {
        id: "build".into(),
        description: String::new(),
        kind: StageKind::Build,
        depends_on: vec![],
        working_directory: ".".into(),
        commands: vec![CommandSpec {
            argv: vec!["true".into()],
            shell: None,
            env: Default::default(),
        }],
        environment: Default::default(),
        inputs: vec![".".into()],
        outputs: vec![],
        cache: StageCacheSpec {
            enabled: false,
            paths: vec![],
            incremental_paths: vec![],
            package_store: Default::default(),
        },
        network: StageNetwork::None,
        timeout_secs: 300,
    };
    BuildPlan {
        schema_version: BUILD_PLAN_VERSION,
        target: TargetSpec {
            platform: "macos".into(),
            architecture: "arm64".into(),
        },
        application: ApplicationSpec {
            name: "fixture".into(),
            version: Some("1.2.3".into()),
            kind: RuntimeKind::Cli,
            framework: None,
            package_manager: None,
            build_system: Some("test".into()),
            root: ".".into(),
        },
        source: SourceSnapshot {
            tree_digest: Digest::sha256(b"source"),
            revision: Some("0123456789abcdef0123456789abcdef01234567".into()),
            file_count: 1,
            total_bytes: 6,
            kind: "directory".into(),
        },
        detections: vec![DetectionRecord {
            provider_id: "test".into(),
            language: "Test".into(),
            ecosystem: "test".into(),
            framework: None,
            package_manager: None,
            build_system: None,
            confidence: 0.9,
            root: ".".into(),
            evidence: vec!["fixture".into()],
            toolchains: vec![],
        }],
        toolchains: vec![],
        providers: vec![],
        stages: vec![stage],
        artifact: ArtifactSpec {
            include: include.iter().map(|value| value.to_string()).collect(),
            exclude: vec![],
            auto_discover: false,
            formats: formats.iter().map(|value| value.to_string()).collect(),
        },
        runtime: RuntimeSpec {
            kind: RuntimeKind::Cli,
            command: command.iter().map(|value| value.to_string()).collect(),
            working_directory: ".".into(),
            port: None,
            required_env: vec![],
            healthcheck: None,
            architectures: vec!["arm64".into()],
            components: vec![],
            startup_timeout_secs: 60,
            shutdown_grace_secs: 10,
        },
        environment: Default::default(),
        resources: ResourceLimits::default(),
        cache: CacheSpec {
            enabled: true,
            isolation: "tenant".into(),
            strategy: "content-addressed".into(),
            reuse_allowed: true,
            max_size_mb: 128,
            scope: None,
            trust_domain: "test".into(),
        },
        security: SecuritySpec {
            profile: SecurityProfile::Hardened,
            backend: BackendKind::SandboxExec,
            network: NetworkPolicy::Deny,
            filesystem_restrictions: vec!["workspace-only".into()],
            resources: ResourceLimits::default(),
            secrets: SecretsSpec::default(),
            cache_isolation_enforced: true,
            artifact_verification_required: true,
            no_new_privileges: true,
            non_root_required: true,
            policy_version: Digest::sha256(b"policy"),
        },
        provenance: ProvenanceSpec {
            enabled: true,
            format: "in-toto-statement/v1".into(),
            sbom_formats: vec!["spdx-json".into(), "cyclonedx-json".into()],
            independent_verification: true,
            require_signature: true,
        },
        reproducibility: ReproducibilitySpec {
            enabled: false,
            normalized_timestamps: false,
            controlled_environment: false,
            locked_dependencies_required: false,
            limitations: vec![],
        },
        generator: GeneratorInfo::default(),
    }
}

fn make_project() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("project");
    fs::create_dir_all(ws.join("dist")).unwrap();
    fs::write(ws.join("dist/index.html"), "<h1>hi</h1>").unwrap();
    fs::write(ws.join("dist/tool"), "#!/bin/sh\necho tool\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ws.join("dist/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    (dir, ws)
}

fn start_remote_signer(dir: &Path) -> (String, String, String, String) {
    let keyring = dir.join("signing-keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    let key = provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"env-integration-token-secret-0123456789abcdef-64-bytes-long".to_vec();
    let config = ServiceConfig {
        access_log: false,
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = service.serve(listener);
    });
    let base = format!("http://{address}");
    let mut ready = false;
    for _ in 0..250 {
        if let Ok(response) = ureq::get(&format!("{base}/v1/health")).call() {
            if response.status().as_u16() == 200 {
                ready = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(ready, "local signing service did not become ready");
    let (token, _) = issue_token(
        &secret,
        "worker:env-test",
        &["acme".to_string()],
        &[Action::Sign],
        600,
        lingopack_signing::token::unix_now(),
    )
    .unwrap();
    (base, token, key.key_id, key.public_key)
}

#[test]
fn env_configured_remote_signing_replaces_local_key_with_local_fallback() {
    let saved: Vec<(&str, Option<String>)> = ENV_KEYS
        .iter()
        .map(|key| (*key, std::env::var(key).ok()))
        .collect();
    for key in ENV_KEYS {
        std::env::remove_var(key);
    }

    let (dir, ws) = make_project();
    let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
    let (base, token, key_id, public_key) = start_remote_signer(dir.path());

    // Configure remote signing purely through the documented environment.
    std::env::set_var("LINGOPACK_SIGNING_SERVICE_URL", &base);
    std::env::set_var("LINGOPACK_SIGNING_TOKEN", &token);
    std::env::set_var("LINGOPACK_SIGNING_TENANT", "acme");

    let remote_out = dir.path().join("env-remote-output");
    let unused_local_key = dir.path().join("env-local-unused.key");
    let remote_options = ExportOptions {
        build_id: "build-env-remote".into(),
        output_dir: remote_out.clone(),
        started_at: "2026-01-01T00:00:00Z".into(),
        finished_at: "2026-01-01T00:00:01Z".into(),
        source_manifest: Some(manifest.clone()),
        signing_key_path: Some(unused_local_key.clone()),
        ..ExportOptions::default()
    };
    let exported = export_artifacts(
        &plan(&["directory"], &["./dist/tool"], &["dist"]),
        &ws,
        &remote_options,
    )
    .unwrap();
    assert_eq!(exported.signature_key_id, key_id);
    assert!(
        !unused_local_key.exists(),
        "local signing key must not be created"
    );
    assert!(remote_out.join("metadata/attestation.json").is_file());
    let bundle: Value =
        serde_json::from_slice(&fs::read(remote_out.join("metadata/signature.bundle")).unwrap())
            .unwrap();
    assert_eq!(bundle["signer"], "lingopack-signing-service");
    assert_eq!(bundle["key_id"], key_id.as_str());
    let verified = verify_artifacts(&remote_out, Some(&public_key)).unwrap();
    assert!(verified.signature_verified && verified.attestation_verified);

    // Partial remote configuration is a hard error, not a silent local fallback.
    std::env::remove_var("LINGOPACK_SIGNING_TOKEN");
    let error_output = dir.path().join("env-partial-output");
    let partial_options = ExportOptions {
        build_id: "build-env-partial".into(),
        output_dir: error_output.clone(),
        source_manifest: Some(manifest.clone()),
        signing_key_path: Some(dir.path().join("env-local-partial.key")),
        ..ExportOptions::default()
    };
    let error = export_artifacts(
        &plan(&["directory"], &["./dist/tool"], &["dist"]),
        &ws,
        &partial_options,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("LINGOPACK_SIGNING_TOKEN"),
        "{error}"
    );
    assert!(!error_output.exists());
    std::env::remove_var("LINGOPACK_SIGNING_SERVICE_URL");
    std::env::remove_var("LINGOPACK_SIGNING_TENANT");

    // With both variables unset the existing local Ed25519 path is preserved.
    let local_out = dir.path().join("env-local-output");
    let local_key = dir.path().join("env-local.key");
    let local_options = ExportOptions {
        build_id: "build-env-local".into(),
        output_dir: local_out.clone(),
        source_manifest: Some(manifest),
        signing_key_path: Some(local_key.clone()),
        ..ExportOptions::default()
    };
    export_artifacts(
        &plan(&["directory"], &["./dist/tool"], &["dist"]),
        &ws,
        &local_options,
    )
    .unwrap();
    assert!(local_key.exists());
    assert!(!local_out.join("metadata/attestation.json").exists());
    let local_bundle: Value =
        serde_json::from_slice(&fs::read(local_out.join("metadata/signature.bundle")).unwrap())
            .unwrap();
    assert_eq!(local_bundle["signer"], "local-ed25519");
    assert!(verify_artifacts(&local_out, None).is_ok());

    for (key, value) in saved {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
}
