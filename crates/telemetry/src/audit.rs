//! Structured audit log with strict, fail-closed secret redaction.
//!
//! Every audit line is a single JSON object:
//! `{"ts_ms":<unix-ms>,"event":"<event>","fields":{...}}`.
//!
//! Redaction rules:
//! * Any field whose key is (or contains a `_`/`-` separated segment matching)
//!   `password`, `passwd`, `secret`, `token`, `key`, `private`, `credential`,
//!   `authorization`, `cookie`, `seed`, `nonce` or `signature` is replaced with
//!   `"[REDACTED]"` before serialization.
//! * Values are capped at [`MAX_AUDIT_VALUE_LEN`] bytes (on a char boundary)
//!   and JSON-escaped; control characters can never break the line format.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const REDACTED: &str = "[REDACTED]";
pub const MAX_AUDIT_VALUE_LEN: usize = 512;

const SENSITIVE_SEGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "key",
    "apikey",
    "private",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "seed",
    "nonce",
    "signature",
];

/// Returns true when `key` names a secret-bearing field.
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if SENSITIVE_SEGMENTS.contains(&lower.as_str()) {
        return true;
    }
    lower
        .split(|c| c == '_' || c == '-' || c == '.' || c == ' ')
        .any(|segment| !segment.is_empty() && SENSITIVE_SEGMENTS.contains(&segment))
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn truncate_value(value: &str) -> String {
    if value.len() <= MAX_AUDIT_VALUE_LEN {
        return value.to_string();
    }
    let mut end = MAX_AUDIT_VALUE_LEN;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = value[..end].to_string();
    out.push_str("...");
    out
}

/// Render one field value with redaction + length cap applied.
pub fn render_field_value(key: &str, value: &str) -> String {
    if is_sensitive_key(key) {
        REDACTED.to_string()
    } else {
        json_escape(&truncate_value(value))
    }
}

/// Build a complete JSON audit line.
pub fn format_audit_line(ts_ms: u64, event: &str, fields: &[(&str, &str)]) -> String {
    let mut line = String::with_capacity(128);
    line.push_str("{\"ts_ms\":");
    line.push_str(&ts_ms.to_string());
    line.push_str(",\"event\":\"");
    line.push_str(&json_escape(event));
    line.push_str("\",\"fields\":{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push('"');
        line.push_str(&json_escape(key));
        line.push_str("\":\"");
        line.push_str(&render_field_value(key, value));
        line.push('"');
    }
    line.push_str("}}");
    line
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Thread-safe audit sink (stderr and/or append-only JSON-lines file).
pub struct AuditLog {
    file: Option<Mutex<File>>,
    to_stderr: bool,
}

impl AuditLog {
    /// Audit lines go to stderr with an `[audit] ` prefix (no file).
    pub fn stderr() -> Self {
        Self {
            file: None,
            to_stderr: true,
        }
    }

    /// Audit lines are appended to `path` (JSON lines) and echoed to stderr.
    pub fn stderr_and_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(Mutex::new(file)),
            to_stderr: true,
        })
    }

    /// Audit lines are appended to `path` only.
    pub fn file_only(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(Mutex::new(file)),
            to_stderr: false,
        })
    }

    /// Format and emit one audit event. Returns the emitted JSON line.
    pub fn record(&self, event: &str, fields: &[(&str, &str)]) -> String {
        let line = format_audit_line(unix_ms(), event, fields);
        if self.to_stderr {
            eprintln!("[audit] {line}");
        }
        if let Some(file) = &self.file {
            match file.lock() {
                Ok(mut f) => {
                    if let Err(e) = writeln!(f, "{line}").and_then(|_| f.flush()) {
                        eprintln!("[audit] failed to write audit log: {e}");
                    }
                }
                Err(poisoned) => {
                    let mut f = poisoned.into_inner();
                    if let Err(e) = writeln!(f, "{line}").and_then(|_| f.flush()) {
                        eprintln!("[audit] failed to write audit log: {e}");
                    }
                }
            }
        }
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bearing_fields_are_redacted() {
        for key in [
            "password",
            "Password",
            "unattended_password",
            "secret",
            "client_secret",
            "auth_token",
            "token",
            "private_key",
            "key",
            "device-key",
            "api_key",
            "credential",
            "credentials",
            "authorization",
            "session_cookie",
            "seed",
            "nonce",
            "signature",
        ] {
            assert!(is_sensitive_key(key), "key should be sensitive: {key}");
        }
        for key in [
            "session_id",
            "pid",
            "user_sid",
            "registration_id",
            "agent_version",
            "monkey", // no exact segment match
            "keyboard", // segment is "keyboard", not "key"
        ] {
            assert!(!is_sensitive_key(key), "key should not be sensitive: {key}");
        }
        let line = format_audit_line(
            1234,
            "test.event",
            &[
                ("user_sid", "S-1-5-21-1"),
                ("password", "hunter2"),
                ("public_key", "deadbeef"),
                ("token_digest", "abc"),
            ],
        );
        assert!(line.contains("\"user_sid\":\"S-1-5-21-1\""));
        assert!(line.contains("\"password\":\"[REDACTED]\""));
        assert!(line.contains("\"public_key\":\"[REDACTED]\""));
        assert!(line.contains("\"token_digest\":\"[REDACTED]\""));
        assert!(!line.contains("hunter2"));
        assert!(!line.contains("deadbeef"));
        assert!(!line.contains("\"abc\""));
    }

    #[test]
    fn values_are_json_escaped_and_length_capped() {
        let line = format_audit_line(
            5,
            "evt",
            &[("detail", "quote\" slash\\ line\nbreak\tctrl\u{0007}")],
        );
        assert!(line.contains("quote\\\" slash\\\\ line\\nbreak\\tctrl\\u0007"));
        assert_eq!(line.matches('\n').count(), 0);

        let long = "x".repeat(MAX_AUDIT_VALUE_LEN + 50);
        let line = format_audit_line(5, "evt", &[("detail", &long)]);
        assert!(line.contains("..."));
        assert!(line.len() < MAX_AUDIT_VALUE_LEN + 120);

        // Multi-byte truncation stays on a char boundary and valid UTF-8.
        let long = "é".repeat(MAX_AUDIT_VALUE_LEN);
        let line = format_audit_line(5, "evt", &[("detail", &long)]);
        assert!(line.ends_with("\"}}"));
    }

    #[test]
    fn file_sink_appends_valid_json_lines() {
        let path = std::env::temp_dir().join(format!(
            "deskomega-audit-test-{}-{}.jsonl",
            std::process::id(),
            unix_ms()
        ));
        let log = AuditLog::file_only(&path).unwrap();
        let first = log.record("agent.register", &[("pid", "42"), ("token", "supersecret")]);
        let second = log.record("agent.unregister", &[("pid", "42")]);
        assert!(first.contains("[REDACTED]"));
        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("{\"ts_ms\":"));
        assert!(lines[0].contains("\"event\":\"agent.register\""));
        assert!(lines[1].contains("\"event\":\"agent.unregister\""));
        assert!(!content.contains("supersecret"));
        assert_eq!(second.matches("\"pid\":\"42\"").count(), 1);
        let _ = std::fs::remove_file(&path);
    }
}
