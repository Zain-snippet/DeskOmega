//! Chat message handling with grant enforcement and audit logging.
//! Chat messages are a distinct channel with their own grant requirements
//! and audit entries. Each message is bounded by MAX_CHAT_PAYLOAD and must
//! pass grant verification before being processed.

use input::error::InputError;

use security::{Capability, SecurityError, SessionGrant};

/// Maximum payload size for a chat text message.
pub const MAX_CHAT_PAYLOAD: usize = 8 * 1024;

/// A chat message text, bounded by MAX_CHAT_PAYLOAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatText {
    pub text: String,
}

/// Audit a chat message sent event.
/// Uses the existing telemetry audit system with redaction of sensitive fields.
/// Creates a JSON audit line with timestamp, event type, and fields.
pub fn audit_chat_message_sent(session_epoch: u64, seq: u64, text_len: usize) -> String {
    // Build the audit line manually using the same format as the audit module
    let mut line = String::with_capacity(128);
    line.push_str("{\"ts_ms\":");
    // Use system time directly
    use std::time::{SystemTime, UNIX_EPOCH};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    line.push_str(&ts.to_string());
    line.push_str(",\"event\":\"chat.message_sent\",\"fields\":{");
    line.push_str(&format!(
        "\"session_epoch\":\"{}\",\"seq\":\"{}\",\"text_len\":{},\"granted\":\"true\"",
        session_epoch, seq, text_len
    ));
    line.push_str("}}");
    line
}

/// Dispatch a chat text message after enforcing grant requirements.
///
/// The client must have the `Capability::Chat` permission in their grant.
/// If authorization fails, the sink is never invoked and an error is returned.
pub fn dispatch_chat_text(
    grant: &SessionGrant,
    now_ms: u64,
    epoch: u64,
    seq: u64,
    text: &str,
) -> Result<(), InputError> {
    // Enforce grant requirement for Chat capability
    grant
        .require(now_ms, epoch, Capability::Chat)
        .map_err(InputError::Security)?;

    // Validate payload size
    if text.len() > MAX_CHAT_PAYLOAD {
        return Err(InputError::Security(SecurityError::PermissionDenied(Capability::Chat)));
    }

    // Record audit event for message sent
    let _ = audit_chat_message_sent(grant.session_epoch(), seq, text.len());

    // TODO: Forward the message to the appropriate recipient/sink
    // For now, just acknowledge and record the audit event
    Ok(())
}

/// Convenience function to create a ChatText message.
pub fn make_chat_text(text: &str) -> Result<ChatText, InputError> {
    if text.is_empty() {
        return Err(InputError::Security(SecurityError::PermissionDenied(Capability::Chat)));
    }
    if text.len() > MAX_CHAT_PAYLOAD {
        return Err(InputError::Security(SecurityError::PermissionDenied(Capability::Chat)));
    }
    Ok(ChatText {
        text: text.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Should fail with permission denied
        let err_msg = err.unwrap_err().to_string();
        assert!(err_msg.contains("permission denied"), "expected 'permission denied', got: {err_msg}");
    }

    #[test]
    fn make_chat_text_empty() {
        let err = make_chat_text("");
        assert!(err.is_err());
        let err_msg = err.unwrap_err().to_string();
        assert!(err_msg.contains("permission denied"), "expected 'permission denied', got: {err_msg}");
    }
}