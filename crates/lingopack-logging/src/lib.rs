//! Structured, redacted build events and metrics output.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chrono::{SecondsFormat, Utc};
use lingopack_core::digest::Digest;
use lingopack_security::SecretRedactor;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEvent {
    pub timestamp: String,
    pub level: String,
    pub event: String,
    pub build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

#[derive(Clone)]
pub struct BuildLogger {
    events: Arc<Mutex<Vec<LogEvent>>>,
    redactor: SecretRedactor,
    json: bool,
    verbose: bool,
    quiet: bool,
    build_id: String,
}

impl BuildLogger {
    pub fn new(
        build_id: impl Into<String>,
        redactor: SecretRedactor,
        json: bool,
        verbose: bool,
        quiet: bool,
    ) -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
            redactor,
            json,
            verbose,
            quiet,
            build_id: build_id.into(),
        }
    }

    pub fn redact(&self, text: &str) -> String {
        self.redactor.redact(text)
    }

    pub fn emit(
        &self,
        level: &str,
        event: &str,
        stage_id: Option<&str>,
        message: &str,
        fields: BTreeMap<String, Value>,
    ) {
        let message = self.redactor.redact(message);
        let fields_for_print = fields.clone();
        let entry = LogEvent {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            level: level.into(),
            event: event.into(),
            build_id: self.build_id.clone(),
            stage_id: stage_id.map(str::to_string),
            message: message.clone(),
            fields,
        };
        let should_print = !self.quiet && (self.json || self.verbose || level != "debug");
        if let Ok(mut events) = self.events.lock() {
            events.push(entry.clone());
        }
        if should_print {
            if self.json {
                if let Ok(line) = serde_json::to_string(&entry) {
                    eprintln!("{line}");
                }
            } else {
                let stage = entry
                    .stage_id
                    .as_deref()
                    .map(|s| format!("[{s}] "))
                    .unwrap_or_default();
                eprintln!(
                    "{:<5} {}{}{}",
                    level.to_ascii_uppercase(),
                    stage,
                    message,
                    if fields_for_print.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " {}",
                            serde_json::to_string(&fields_for_print).unwrap_or_default()
                        )
                    }
                );
            }
        }
    }

    pub fn info(&self, event: &str, stage_id: Option<&str>, message: &str) {
        self.emit("info", event, stage_id, message, BTreeMap::new());
    }
    pub fn warn(&self, event: &str, stage_id: Option<&str>, message: &str) {
        self.emit("warn", event, stage_id, message, BTreeMap::new());
    }
    pub fn error(&self, event: &str, stage_id: Option<&str>, message: &str) {
        self.emit("error", event, stage_id, message, BTreeMap::new());
    }
    pub fn debug(&self, event: &str, stage_id: Option<&str>, message: &str) {
        self.emit("debug", event, stage_id, message, BTreeMap::new());
    }
    pub fn events(&self) -> Vec<LogEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

/// Lightweight event-bus metric snapshot for summaries and future OpenTelemetry
/// exporters. Values are derived from executed stage results.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BuildMetrics {
    pub stages_total: u64,
    pub stages_succeeded: u64,
    pub stages_failed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_skipped_secret: u64,
    pub bytes_restored: u64,
    pub bytes_stored: u64,
    pub artifact_bytes: u64,
    pub duration_ms: u64,
    pub plan_digest: Option<Digest>,
}
