//! HTTP(S) client helpers shared by the coordinator CLI, the worker agent and
//! the distributed reproducibility command.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

use crate::{CoordinatorError, Result};

/// Client-side request failure with the HTTP status code when a response was
/// received (transport and TLS errors have no status).
#[derive(Debug, Clone)]
pub struct ClientError {
    pub status: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "HTTP {status}: {}", self.message),
            None => formatter.write_str(&self.message),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<ClientError> for CoordinatorError {
    fn from(error: ClientError) -> Self {
        CoordinatorError::Internal(error.to_string())
    }
}

/// Build a ureq agent configured for the coordinator API.
///
/// When `ca_cert` is provided, the PEM bundle replaces the default trust
/// roots (useful for a self-signed coordinator certificate). HTTPS
/// certificates are always verified; verification cannot be disabled.
pub fn build_agent(ca_cert: Option<&Path>) -> Result<ureq::Agent> {
    let mut tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::tls::ring_crypto_provider());
    if let Some(path) = ca_cert {
        let pem = std::fs::read(path).map_err(|error| {
            CoordinatorError::InvalidInput(format!(
                "cannot read CA certificate {}: {error}",
                path.display()
            ))
        })?;
        let mut certificates: Vec<Certificate<'static>> = Vec::new();
        for item in ureq::tls::parse_pem(&pem) {
            match item {
                Ok(ureq::tls::PemItem::Certificate(certificate)) => certificates.push(certificate),
                Ok(_) => {}
                Err(error) => {
                    return Err(CoordinatorError::InvalidInput(format!(
                        "cannot parse CA certificate {}: {error}",
                        path.display()
                    )));
                }
            }
        }
        if certificates.is_empty() {
            return Err(CoordinatorError::InvalidInput(format!(
                "CA certificate {} contains no certificates",
                path.display()
            )));
        }
        tls = tls.root_certs(RootCerts::new_with_certs(&certificates));
    }
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .tls_config(tls.build())
        .build();
    Ok(config.new_agent())
}

fn finish_response(
    mut response: ureq::http::Response<ureq::Body>,
) -> std::result::Result<Value, ClientError> {
    let status = response.status().as_u16();
    let mut text = String::new();
    response
        .body_mut()
        .as_reader()
        .read_to_string(&mut text)
        .map_err(|error| ClientError {
            status: Some(status),
            message: format!("cannot read response body: {error}"),
        })?;
    if status >= 400 {
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| text.trim().chars().take(200).collect());
        return Err(ClientError {
            status: Some(status),
            message,
        });
    }
    serde_json::from_str(&text).map_err(|error| ClientError {
        status: Some(status),
        message: format!("invalid JSON response: {error}"),
    })
}

fn transport_error(error: ureq::Error) -> ClientError {
    ClientError {
        status: None,
        message: error.to_string(),
    }
}

/// POST a JSON body, optionally with a bearer token, and decode the JSON reply.
pub fn post_json(
    agent: &ureq::Agent,
    url: &str,
    token: Option<&str>,
    body: &Value,
) -> std::result::Result<Value, ClientError> {
    let mut request = agent.post(url);
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    match request.send_json(body.clone()) {
        Ok(response) => finish_response(response),
        Err(error) => Err(transport_error(error)),
    }
}

/// GET a JSON resource, optionally with a bearer token.
pub fn get_json(
    agent: &ureq::Agent,
    url: &str,
    token: Option<&str>,
) -> std::result::Result<Value, ClientError> {
    let mut request = agent.get(url);
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    match request.call() {
        Ok(response) => finish_response(response),
        Err(error) => Err(transport_error(error)),
    }
}
