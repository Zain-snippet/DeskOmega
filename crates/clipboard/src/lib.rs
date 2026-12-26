//! Clipboard plane logic.
//!
//! Win32 text clipboard access requires an interactive window station; the
//! change detector only calls the side-effect-free `GetClipboardSequenceNumber`.
//! Payloads are bounded to `MAX_CLIPBOARD_TEXT` UTF-8 bytes before encode or
//! decode (checked allocations).

use core::fmt;

pub const MAX_CLIPBOARD_TEXT: usize = 64 * 1024;

#[link(name = "user32")]
extern "system" {
    fn GetClipboardSequenceNumber() -> u32;
}

/// Side-effect-free clipboard change counter. Returns 0 when no window
/// station is available.
pub fn clipboard_sequence_number() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardError {
    TooLarge { len: usize, max: usize },
    Truncated,
    InvalidUtf8,
    TrailingBytes,
}

impl fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClipboardError::TooLarge { len, max } => {
                write!(f, "clipboard text of {len} bytes exceeds max {max}")
            }
            ClipboardError::Truncated => write!(f, "truncated clipboard payload"),
            ClipboardError::InvalidUtf8 => write!(f, "clipboard payload is not valid UTF-8"),
            ClipboardError::TrailingBytes => write!(f, "trailing bytes after clipboard payload"),
        }
    }
}

impl std::error::Error for ClipboardError {}

/// Bounded UTF-8 clipboard text with explicit length-prefixed encoding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClipboardPayload {
    text: String,
}

impl ClipboardPayload {
    pub fn new(text: impl Into<String>) -> Result<Self, ClipboardError> {
        let text = text.into();
        if text.len() > MAX_CLIPBOARD_TEXT {
            return Err(ClipboardError::TooLarge {
                len: text.len(),
                max: MAX_CLIPBOARD_TEXT,
            });
        }
        Ok(Self { text })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn len(&self) -> usize {
        self.text.len()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Wire format: `[len u32 LE][utf8 bytes]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.text.len());
        out.extend_from_slice(&(self.text.len() as u32).to_le_bytes());
        out.extend_from_slice(self.text.as_bytes());
        out
    }

    /// Decode, checking length and UTF-8 before allocating the string.
    pub fn decode(bytes: &[u8]) -> Result<Self, ClipboardError> {
        if bytes.len() < 4 {
            return Err(ClipboardError::Truncated);
        }
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if len > MAX_CLIPBOARD_TEXT {
            return Err(ClipboardError::TooLarge {
                len,
                max: MAX_CLIPBOARD_TEXT,
            });
        }
        let body = &bytes[4..];
        if body.len() < len {
            return Err(ClipboardError::Truncated);
        }
        if body.len() > len {
            return Err(ClipboardError::TrailingBytes);
        }
        let text = core::str::from_utf8(&body[..len])
            .map_err(|_| ClipboardError::InvalidUtf8)?
            .to_owned();
        Ok(Self { text })
    }
}

/// Detects clipboard sequence-number changes by polling.
#[derive(Debug, Clone, Default)]
pub struct ClipboardMonitor {
    last_seen: Option<u32>,
}

impl ClipboardMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an observed sequence number; returns `Some(seq)` when it differs
    /// from the previously observed non-zero value.
    pub fn observe(&mut self, seq: u32) -> Option<u32> {
        if seq == 0 {
            return None;
        }
        if self.last_seen == Some(seq) {
            return None;
        }
        self.last_seen = Some(seq);
        Some(seq)
    }

    /// Poll the real Win32 clipboard sequence number.
    pub fn poll(&mut self) -> Option<u32> {
        self.observe(clipboard_sequence_number())
    }

    pub fn last_seen(&self) -> Option<u32> {
        self.last_seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip_including_unicode() {
        let p = ClipboardPayload::new("hello clipboard — Ω ✓").unwrap();
        let bytes = p.encode();
        assert_eq!(ClipboardPayload::decode(&bytes).unwrap(), p);
        assert_eq!(p.len(), "hello clipboard — Ω ✓".len());
    }

    #[test]
    fn oversize_payload_rejected() {
        let big = "a".repeat(MAX_CLIPBOARD_TEXT + 1);
        assert!(matches!(
            ClipboardPayload::new(big).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        // Hostile length prefix must be rejected without allocating.
        let mut bytes = ((MAX_CLIPBOARD_TEXT + 1) as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(b"tiny");
        assert!(matches!(
            ClipboardPayload::decode(&bytes).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        // Exactly at cap is allowed.
        let max = "a".repeat(MAX_CLIPBOARD_TEXT);
        let p = ClipboardPayload::new(max).unwrap();
        assert_eq!(ClipboardPayload::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn malformed_payloads_rejected() {
        assert!(matches!(
            ClipboardPayload::decode(&[1, 2]).unwrap_err(),
            ClipboardError::Truncated
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[5, 0, 0, 0, b'a']).unwrap_err(),
            ClipboardError::Truncated
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[1, 0, 0, 0, b'a', b'b']).unwrap_err(),
            ClipboardError::TrailingBytes
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[2, 0, 0, 0, 0xFF, 0xFE]).unwrap_err(),
            ClipboardError::InvalidUtf8
        ));
    }

    #[test]
    fn monitor_reports_only_changes() {
        let mut m = ClipboardMonitor::new();
        assert_eq!(m.observe(7), Some(7));
        assert_eq!(m.observe(7), None);
        assert_eq!(m.observe(0), None);
        assert_eq!(m.observe(8), Some(8));
        assert_eq!(m.last_seen(), Some(8));
    }

    #[test]
    fn win32_sequence_number_does_not_panic() {
        let mut m = ClipboardMonitor::new();
        let _ = m.poll();
        assert_eq!(clipboard_sequence_number(), clipboard_sequence_number());
    }
}
