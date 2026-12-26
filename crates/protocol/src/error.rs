//! Protocol errors. All parsing is bounds-checked; no unbounded allocations.

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    UnexpectedEof,
    TrailingBytes,
    UnsupportedVersion(u16),
    PayloadTooLarge { len: usize, max: usize },
    InvalidLength,
    InvalidMessageType(u16),
    InvalidUtf8,
    InvalidBool(u8),
    InvalidField(&'static str),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::UnexpectedEof => write!(f, "unexpected end of input"),
            ProtocolError::TrailingBytes => write!(f, "trailing bytes after message payload"),
            ProtocolError::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            ProtocolError::PayloadTooLarge { len, max } => {
                write!(f, "payload length {len} exceeds channel cap {max}")
            }
            ProtocolError::InvalidLength => write!(f, "invalid or overflowing length"),
            ProtocolError::InvalidMessageType(t) => write!(f, "unknown message type {t}"),
            ProtocolError::InvalidUtf8 => write!(f, "invalid UTF-8 string"),
            ProtocolError::InvalidBool(b) => write!(f, "invalid bool byte {b}"),
            ProtocolError::InvalidField(s) => write!(f, "invalid field: {s}"),
        }
    }
}

impl std::error::Error for ProtocolError {}
