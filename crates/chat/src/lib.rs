//! Chat message handling with grant enforcement and audit logging.
//!
//! Chat messages form a distinct logical channel with their own capability
//! check and audit events. Every message is bounded by [`MAX_CHAT_PAYLOAD`],
//! must pass [`SessionGrant::require`] before delivery, and is audited with
//! metadata only (length and session), never message contents.

use input::error::InputError;
use security::{Capability, SecurityError, SessionGrant};
use telemetry::audit::AuditLog;

/// Maximum payload size for a chat text message.
pub const MAX_CHAT_PAYLOAD: usize = 8 * 1024;

/// A chat message text, bounded by [`MAX_CHAT_PAYLOAD`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatText {
    pub text: String,
}

/// Audit a successfully authorized chat message.
///
/// The event carries metadata only and deliberately never includes the message
/// body, so sensitive text can never reach the audit sink.
pub fn audit_chat_message_sent(
    audit: &AuditLog,
    session_epoch: u64,
    seq: u64,
    text_len: usize,
) -> String {
    let epoch = session_epoch.to_string();
    let seq = seq.to_string();
    let len = text_len.to_string();
    audit.record(
        "chat.message_sent",
        &[
            ("session_epoch", epoch.as_str()),
            ("seq", seq.as_str()),
            ("text_len", len.as_str()),
            ("granted", "true"),
        ],
    )
}

/// Audit a rejected chat message (grant denial or payload violation).
pub fn audit_chat_message_rejected(
    audit: &AuditLog,
    session_epoch: u64,
    text_len: usize,
    reason: &str,
) -> String {
    let epoch = session_epoch.to_string();
    let len = text_len.to_string();
    audit.record(
        "chat.message_rejected",
        &[
            ("session_epoch", epoch.as_str()),
            ("text_len", len.as_str()),
            ("granted", "false"),
            ("reason", reason),
        ],
    )
}

/// Dispatch a chat text message after enforcing grant requirements.
///
/// The sender must hold `Capability::Chat` in its grant and the session epoch
/// must match. Empty or oversized messages are rejected before auditing as
/// delivered. The audit event records length metadata only.
pub fn dispatch_chat_text(
    grant: &SessionGrant,
    now_ms: u64,
    epoch: u64,
    seq: u64,
    text: &str,
    audit: &AuditLog,
) -> Result<(), InputError> {
    if let Err(e) = grant.require(now_ms, epoch, Capability::Chat) {
        audit_chat_message_rejected(audit, grant.session_epoch(), text.len(), &e.to_string());
        return Err(InputError::Security(e));
    }
    if text.is_empty() {
        audit_chat_message_rejected(audit, grant.session_epoch(), 0, "empty message");
        return Err(InputError::Security(SecurityError::PermissionDenied(
            Capability::Chat,
        )));
    }
    if text.len() > MAX_CHAT_PAYLOAD {
        audit_chat_message_rejected(
            audit,
            grant.session_epoch(),
            text.len(),
            "payload too large",
        );
        return Err(InputError::Security(SecurityError::PermissionDenied(
            Capability::Chat,
        )));
    }

    let _ = audit_chat_message_sent(audit, grant.session_epoch(), seq, text.len());
    Ok(())
}

/// Render chat text safely for a single console line.
///
/// Control characters are escaped so a remote peer cannot inject terminal
/// escape sequences or forge log lines. The result is intended for local
/// display only and must never be written to the audit log.
pub fn display_preview(text: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push('\t'),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Convenience constructor validating chat text bounds.
pub fn make_chat_text(text: &str) -> Result<ChatText, InputError> {
    if text.is_empty() || text.len() > MAX_CHAT_PAYLOAD {
        return Err(InputError::Security(SecurityError::PermissionDenied(
            Capability::Chat,
        )));
    }
    Ok(ChatText {
        text: text.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::Permissions;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_FILE: AtomicU64 = AtomicU64::new(0);

    fn temp_audit() -> (AuditLog, std::path::PathBuf) {
        let n = NEXT_TEST_FILE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "deskomega-chat-audit-{}-{n}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let log = AuditLog::file_only(&path).unwrap();
        (log, path)
    }

    fn grant_with(perms: u16) -> SessionGrant {
        SessionGrant::issue([0x11; 16], 7, Permissions::from_bits(perms), 100, 10_000).unwrap()
    }

    #[test]
    fn make_chat_text_valid() {
        let ct = make_chat_text("hello world").unwrap();
        assert_eq!(ct.text, "hello world");
        assert_eq!(ct.text.len(), 11);
    }

    #[test]
    fn make_chat_text_too_long() {
        let too_long = "x".repeat(MAX_CHAT_PAYLOAD + 1);
        let err = make_chat_text(&too_long);
        assert!(err.is_err());
        let err_msg = err.unwrap_err().to_string();
        assert!(
            err_msg.contains("permission denied"),
            "expected 'permission denied', got: {err_msg}"
        );
    }

    #[test]
    fn make_chat_text_empty() {
        let err = make_chat_text("");
        assert!(err.is_err());
        let err_msg = err.unwrap_err().to_string();
        assert!(
            err_msg.contains("permission denied"),
            "expected 'permission denied', got: {err_msg}"
        );
    }

    #[test]
    fn dispatch_enforces_chat_grant_and_audits_without_content() {
        let (log, path) = temp_audit();
        let g = grant_with(Permissions::SCREEN_VIEW | Permissions::CHAT);
        dispatch_chat_text(&g, 500, 7, 1, "top secret hunter2", &log).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"event\":\"chat.message_sent\""));
        assert!(content.contains("\"session_epoch\":\"7\""));
        assert!(content.contains("\"text_len\":\"18\""));
        assert!(!content.contains("hunter2"));
        assert!(!content.contains("top secret"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dispatch_denies_missing_chat_permission_including_clipboard_only() {
        for perms in [
            Permissions::SCREEN_VIEW,
            Permissions::CLIPBOARD,
            Permissions::SCREEN_VIEW | Permissions::CLIPBOARD | Permissions::FILE_TRANSFER,
        ] {
            let (log, path) = temp_audit();
            let g = grant_with(perms);
            let err = dispatch_chat_text(&g, 500, 7, 1, "nope", &log).unwrap_err();
            assert!(matches!(
                err,
                InputError::Security(SecurityError::PermissionDenied(Capability::Chat))
            ));
            let content = std::fs::read_to_string(&path).unwrap();
            assert!(content.contains("\"event\":\"chat.message_rejected\""));
            assert!(content.contains("\"granted\":\"false\""));
            assert!(!content.contains("\"event\":\"chat.message_sent\""));
            assert!(!content.contains("nope"));
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn dispatch_rejects_expired_or_wrong_epoch_and_oversize() {
        let (log, path) = temp_audit();
        let g = grant_with(Permissions::SCREEN_VIEW | Permissions::CHAT);
        assert!(dispatch_chat_text(&g, 50, 7, 1, "early", &log).is_err());
        assert!(dispatch_chat_text(&g, 500, 8, 1, "epoch", &log).is_err());
        assert!(dispatch_chat_text(&g, 99_999, 7, 1, "late", &log).is_err());
        let oversized = "x".repeat(MAX_CHAT_PAYLOAD + 1);
        assert!(dispatch_chat_text(&g, 500, 7, 1, &oversized, &log).is_err());
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            content
                .matches("\"event\":\"chat.message_rejected\"")
                .count(),
            4
        );
        assert!(!content.contains("\"event\":\"chat.message_sent\""));
        let _ = std::fs::remove_file(&path);
    }
    #[test]
    fn display_preview_escapes_control_characters() {
        assert_eq!(display_preview("hello world"), "hello world");
        assert_eq!(display_preview("a\nb\r\x1b[31m"), "a\\nb\\r\\u{1b}[31m");
        assert_eq!(display_preview("tab\there"), "tab\there");
    }
}
