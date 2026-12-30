//! Built-in TLS for the signing service.
//!
//! The server terminates TLS with rustls using the ring crypto provider (pure
//! Rust, cross-platform). Signing clients use ureq's rustls integration for a
//! custom CA certificate in [`crate::client`].

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use lingopack_core::{LingoPackError, Result};
use rustls::pki_types::CertificateDer;
use rustls::ServerConfig;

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

/// Build a rustls server configuration from a PEM certificate chain and key.
pub fn server_config_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    let certificates: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(cert_pem))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| tls_error(format!("cannot parse TLS certificate PEM: {error}")))?;
    if certificates.is_empty() {
        return Err(tls_error("TLS certificate contains no certificates"));
    }
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem))
        .map_err(|error| tls_error(format!("cannot parse TLS private key PEM: {error}")))?
        .ok_or_else(|| tls_error("TLS private key contains no private key"))?;
    let provider = ring_crypto_provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| tls_error(format!("TLS protocol configuration failed: {error}")))?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| tls_error(format!("TLS certificate/key rejected: {error}")))?;
    Ok(Arc::new(config))
}

/// Load a rustls server configuration from certificate and key files.
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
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
    server_config_from_pem(&cert_pem, &key_pem)
}

#[cfg(test)]
mod tests {
    use super::server_config_from_pem;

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
}
