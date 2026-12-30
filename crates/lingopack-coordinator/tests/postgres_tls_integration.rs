//! Real PostgreSQL TLS integration test, gated on the environment produced by
//! `tests/coordinator/tls_postgres_smoke.sh`:
//!
//!   LINGOPACK_TEST_POSTGRES_TLS_URL=postgres://...@db.lingopack.test:PORT/postgres?sslmode=verify-full&hostaddr=127.0.0.1
//!   LINGOPACK_TEST_POSTGRES_TLS_WRONG_HOST_URL=postgres://...@wrong-host.lingopack.test:PORT/postgres?sslmode=verify-full&hostaddr=127.0.0.1
//!   LINGOPACK_TEST_POSTGRES_TLS_CA_CERT=/path/to/ca.crt
//!   LINGOPACK_TEST_POSTGRES_TLS_WRONG_CA_CERT=/path/to/other-ca.crt   (optional)
//!
//! The script starts a disposable `postgres:16-alpine` container with SSL
//! enabled and an openssl-generated CA and server certificate.

use std::path::{Path, PathBuf};

use lingopack_coordinator::quota::QuotaConfig;
use lingopack_coordinator::{Coordinator, CoordinatorError, JobRequest, JobStatus};

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

struct TlsSettings {
    verify_full_url: String,
    wrong_host_url: String,
    ca_cert: PathBuf,
    wrong_ca_cert: Option<PathBuf>,
}

fn tls_settings(test_name: &str) -> Option<TlsSettings> {
    let Some(verify_full_url) = env_value("LINGOPACK_TEST_POSTGRES_TLS_URL") else {
        eprintln!("skipping {test_name}: LINGOPACK_TEST_POSTGRES_TLS_URL is not set (run tests/coordinator/tls_postgres_smoke.sh)");
        return None;
    };
    let wrong_host_url = env_value("LINGOPACK_TEST_POSTGRES_TLS_WRONG_HOST_URL")
        .expect("LINGOPACK_TEST_POSTGRES_TLS_WRONG_HOST_URL must be set with the TLS URL");
    let ca_cert = PathBuf::from(
        env_value("LINGOPACK_TEST_POSTGRES_TLS_CA_CERT")
            .expect("LINGOPACK_TEST_POSTGRES_TLS_CA_CERT must be set with the TLS URL"),
    );
    let wrong_ca_cert = env_value("LINGOPACK_TEST_POSTGRES_TLS_WRONG_CA_CERT").map(PathBuf::from);
    Some(TlsSettings {
        verify_full_url,
        wrong_host_url,
        ca_cert,
        wrong_ca_cert,
    })
}

/// Replace (or add) the sslmode query parameter while keeping hostaddr and all
/// other URL parameters intact.
fn with_sslmode(url: &str, mode: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return format!("{url}?sslmode={mode}");
    };
    let mut found = false;
    let parameters: Vec<String> = query
        .split('&')
        .map(|parameter| {
            if parameter
                .split_once('=')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("sslmode"))
            {
                found = true;
                format!("sslmode={mode}")
            } else {
                parameter.to_string()
            }
        })
        .collect();
    let mut result = format!("{base}?{}", parameters.join("&"));
    if !found {
        result.push_str(&format!("&sslmode={mode}"));
    }
    result
}

fn job(id: &str, tenant: &str) -> JobRequest {
    JobRequest {
        execution_id: id.into(),
        idempotency_key: format!("key-{id}"),
        project_path: "/tmp/project".into(),
        tenant_id: tenant.into(),
        arguments: Vec::new(),
        architecture: None,
        cpu_millis: 1000,
        memory_mib: 512,
        disk_mib: 1024,
        cache_project: None,
        target_worker: None,
        max_attempts: 2,
    }
}

fn describe<T>(outcome: &std::result::Result<T, CoordinatorError>) -> String {
    match outcome.as_ref() {
        Ok(_) => "connected".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn postgres_tls_verify_modes_require_ca_and_matching_hostname() {
    let Some(settings) = tls_settings("postgres_tls_verify_modes_require_ca_and_matching_hostname")
    else {
        return;
    };

    // verify-full with the supplied CA and matching hostname must connect and
    // perform real coordinator work end to end.
    let coordinator = Coordinator::connect_postgres_with_ca(
        &settings.verify_full_url,
        QuotaConfig::default(),
        Some(&settings.ca_cert),
    )
    .expect("sslmode=verify-full with the test CA and hostname must connect");
    let tenant = format!("pg-tls-{}", std::process::id());
    let execution_id = format!("pg-tls-job-{}", std::process::id());
    coordinator
        .submit_job(job(&execution_id, &tenant), None)
        .expect("submit over verified PostgreSQL TLS");
    let stored = coordinator
        .get_job(&execution_id)
        .expect("read over verified PostgreSQL TLS")
        .expect("submitted job must be visible");
    assert_eq!(stored.status, JobStatus::Queued);
    assert_eq!(stored.request.tenant_id, tenant);

    for mode in ["require", "verify-ca", "verify-full"] {
        let right_url = with_sslmode(&settings.verify_full_url, mode);
        let wrong_host_url = with_sslmode(&settings.wrong_host_url, mode);

        let with_ca = Coordinator::connect_postgres_with_ca(
            &right_url,
            QuotaConfig::default(),
            Some(&settings.ca_cert),
        );
        assert!(
            with_ca.is_ok(),
            "sslmode={mode} with the correct CA/hostname must succeed: {}",
            describe(&with_ca)
        );

        // The integration CA is freshly generated for this run, so it is not in
        // the system trust store: without the CA the same connection must fail.
        let without_ca = Coordinator::connect_postgres(&right_url, QuotaConfig::default());
        assert!(
            matches!(&without_ca, Err(CoordinatorError::Internal(_))),
            "sslmode={mode} without the test CA must fail TLS verification: {}",
            describe(&without_ca)
        );

        // The connector verifies hostnames for all three TLS modes (stricter
        // than libpq for require/verify-ca): a trusted CA with the wrong hostname
        // must be rejected.
        let wrong_host = Coordinator::connect_postgres_with_ca(
            &wrong_host_url,
            QuotaConfig::default(),
            Some(&settings.ca_cert),
        );
        assert!(
            matches!(&wrong_host, Err(CoordinatorError::Internal(_))),
            "sslmode={mode} with the wrong hostname must fail TLS verification: {}",
            describe(&wrong_host)
        );

        if let Some(wrong_ca) = &settings.wrong_ca_cert {
            let wrong_ca_result = Coordinator::connect_postgres_with_ca(
                &right_url,
                QuotaConfig::default(),
                Some(wrong_ca),
            );
            assert!(
                matches!(&wrong_ca_result, Err(CoordinatorError::Internal(_))),
                "sslmode={mode} with a different CA must fail TLS verification: {}",
                describe(&wrong_ca_result)
            );
        }
    }
}

#[test]
fn postgres_ca_certificate_is_rejected_for_plaintext_urls() {
    let Some(settings) = tls_settings("postgres_ca_certificate_is_rejected_for_plaintext_urls")
    else {
        return;
    };
    let disable_url = with_sslmode(&settings.verify_full_url, "disable");
    let error = match Coordinator::connect_postgres_with_ca(
        &disable_url,
        QuotaConfig::default(),
        Some(&settings.ca_cert),
    ) {
        Ok(_) => panic!("a CA bundle must not be silently ignored for a plaintext URL"),
        Err(error) => error,
    };
    assert!(
        matches!(error, CoordinatorError::InvalidInput(_))
            && error.to_string().contains("does not enable TLS"),
        "{error}"
    );

    // A missing CA bundle is an input error as well.
    let missing = Path::new("/nonexistent/lingopack-test-ca.pem");
    let error = match Coordinator::connect_postgres_with_ca(
        &settings.verify_full_url,
        QuotaConfig::default(),
        Some(missing),
    ) {
        Ok(_) => panic!("a missing CA bundle must fail startup"),
        Err(error) => error,
    };
    assert!(
        matches!(error, CoordinatorError::InvalidInput(_))
            && error
                .to_string()
                .contains("cannot read PostgreSQL CA certificate"),
        "{error}"
    );
}
