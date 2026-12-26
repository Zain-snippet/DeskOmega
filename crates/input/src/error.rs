use core::fmt;
use security::SecurityError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    Security(SecurityError),
    StaleSequence { seq: u64, last_seq: u64 },
    EpochMismatch { expected: u64, actual: u64 },
    UnsupportedMessage(u16),
    SendFailed(u32),
    Sink(String),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::Security(e) => write!(f, "input authorization failed: {e}"),
            InputError::StaleSequence { seq, last_seq } => {
                write!(f, "stale input sequence {seq} (last {last_seq})")
            }
            InputError::EpochMismatch { expected, actual } => {
                write!(f, "input epoch mismatch: expected {expected}, got {actual}")
            }
            InputError::UnsupportedMessage(t) => write!(f, "unsupported input message type {t}"),
            InputError::SendFailed(code) => write!(f, "SendInput failed (Win32 error {code})"),
            InputError::Sink(s) => write!(f, "input sink error: {s}"),
        }
    }
}

impl std::error::Error for InputError {}
