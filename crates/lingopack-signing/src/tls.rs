//! Built-in TLS for the signing service.
//!
//! The server terminates TLS with rustls using the ring crypto provider (pure
//! Rust, cross-platform). When a client CA bundle is configured, rustls
//! WebPkiClientVerifier requires and verifies client certificates (mTLS).
//! Signing clients use ureq's rustls integration with an optional custom CA
//! bundle and an optional TLS client identity in [`crate::client`].

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use lingopack_core::{LingoPackError, Result};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};

/// PEM certificate chain and private key for the built-in HTTPS listener.
pub const ENV_TLS_CERT: &str = "LINGOPACK_SIGNING_TLS_CERT";
pub const ENV_TLS_KEY: &str = "LINGOPACK_SIGNING_TLS_KEY";
/// PEM CA bundle used by the server to require and verify client certificates.
pub const ENV_TLS_CLIENT_CA: &str = "LINGOPACK_SIGNING_TLS_CLIENT_CA";
/// PEM client certificate chain (or a combined certificate and key PEM).
pub const ENV_TLS_CLIENT_CERT: &str = "LINGOPACK_SIGNING_TLS_CLIENT_CERT";
/// PEM client private key (optional when the certificate file is combined).
pub const ENV_TLS_CLIENT_KEY: &str = "LINGOPACK_SIGNING_TLS_CLIENT_KEY";
/// Secondary HTTPS listen address when the primary listener serves plain HTTP.
pub const ENV_TLS_BIND: &str = "LINGOPACK_SIGNING_TLS_BIND";

fn tls_error(message: impl Into<String>) -> LingoPackError {
    LingoPackError::InvalidInput(message.into())
}

/// Process-wide ring crypto provider used by both the server and clients.
///
/// The ring backend is pure Rust and available on every supported target; the
/// deprecation notice only refers to the absence of post-quantum algorithms.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn parse_pem_certificates(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certificates: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut Cursor::new(pem))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| tls_error(format!("cannot parse {what} PEM: {error}")))?;
    if certificates.is_empty() {
        return Err(tls_error(format!("{what} contains no certificates")));
    }
    Ok(certificates)
}

/// Build a rustls server configuration from a PEM certificate chain and key.
pub fn server_config_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    server_config_from_pem_with_client_ca(cert_pem, key_pem, None)
}

/// Build a rustls server configuration from a PEM certificate chain and key.
///
/// When `client_ca_pem` is set, the server requires a client certificate
/// signed by one of the CA certificates in that PEM bundle (mTLS) and rejects
/// connections that present no certificate or a certificate from another CA.
pub fn server_config_from_pem_with_client_ca(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>> {
    let certificates = parse_pem_certificates(cert_pem, "TLS certificate")?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem))
        .map_err(|error| tls_error(format!("cannot parse TLS private key PEM: {error}")))?
        .ok_or_else(|| tls_error("TLS private key contains no private key"))?;
    let provider = ring_crypto_provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| tls_error(format!("TLS protocol configuration failed: {error}")))?;
    let builder = match client_ca_pem {
        Some(client_ca_pem) => {
            let ca_certificates =
                parse_pem_certificates(client_ca_pem, "TLS client CA certificate")?;
            let mut roots = RootCertStore::empty();
            for certificate in ca_certificates {
                roots.add(certificate).map_err(|error| {
                    tls_error(format!("TLS client CA certificate rejected: {error}"))
                })?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|error| {
                    tls_error(format!(
                        "TLS client certificate verifier configuration failed: {error}"
                    ))
                })?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(certificates, key)
        .map_err(|error| tls_error(format!("TLS certificate/key rejected: {error}")))?;
    Ok(Arc::new(config))
}

/// Load a rustls server configuration from certificate and key files.
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    load_server_config_with_client_ca(cert_path, key_path, None)
}

/// Load a rustls server configuration from certificate and key files, with an
/// optional PEM client CA bundle enabling mandatory mTLS client authentication.
pub fn load_server_config_with_client_ca(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<Arc<ServerConfig>> {
    let cert_pem = fs::read(cert_path).map_err(|error| {
        tls_error(format!(
            "cannot read TLS certificate {}: {error}",
            cert_path.display()
        ))
    })?;
    let key_pem = fs::read(key_path).map_err(|error| {
        tls_error(format!(
            "cannot read TLS private key {}: {error}",
            key_path.display()
        ))
    })?;
    let client_ca_pem = match client_ca_path {
        Some(path) => Some(fs::read(path).map_err(|error| {
            tls_error(format!(
                "cannot read TLS client CA certificate {}: {error}",
                path.display()
            ))
        })?),
        None => None,
    };
    server_config_from_pem_with_client_ca(&cert_pem, &key_pem, client_ca_pem.as_deref())
}

#[cfg(test)]
mod tests {
    use super::{server_config_from_pem, server_config_from_pem_with_client_ca};

    #[test]
    fn rejects_garbage_pem() {
        assert!(server_config_from_pem(b"not a certificate", b"not a key").is_err());
    }

    #[test]
    fn rejects_mismatched_or_missing_key() {
        let cert = b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        assert!(server_config_from_pem(cert, b"not a key").is_err());
        assert!(server_config_from_pem(
            cert,
            b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"
        )
        .is_err());
    }

    #[test]
    fn rejects_garbage_or_empty_client_ca_pem() {
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();

        let error = server_config_from_pem_with_client_ca(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            Some(b"not a certificate"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("TLS client CA"), "{error}");

        // An empty client CA bundle is rejected rather than silently disabling mTLS.
        let error = server_config_from_pem_with_client_ca(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            Some(b""),
        )
        .unwrap_err();
        assert!(error.to_string().contains("no certificates"), "{error}");

        // A CA certificate enables mandatory client certificate verification.
        assert!(server_config_from_pem_with_client_ca(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            Some(cert_pem.as_bytes()),
        )
        .is_ok());
    }
}
