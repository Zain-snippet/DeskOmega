//! Permission capabilities and grant enforcement errors.

use core::fmt;

/// Capability that a remote action may require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    ScreenView,
    KeyboardInput,
    MouseInput,
    Audio,
    Mic,
    ClipboardInput,
    Clipboard,
    Chat,
    FileTransfer,
    TcpTunnel,
    Admin,
}

impl Capability {
    /// Bit in the wire `Permissions` bitfield.
    pub const fn bit(self) -> u16 {
        use protocol::Permissions as P;
        match self {
            Capability::ScreenView => P::SCREEN_VIEW,
            Capability::KeyboardInput => P::KEYBOARD_INPUT,
            Capability::MouseInput => P::MOUSE_INPUT,
            Capability::Audio => P::AUDIO,
            Capability::Mic => P::MIC,
            Capability::ClipboardInput => P::CLIPBOARD,
            Capability::Clipboard => P::CLIPBOARD,
            Capability::Chat => P::CHAT,
            Capability::FileTransfer => P::FILE_TRANSFER,
            Capability::TcpTunnel => P::TCP_TUNNEL,
            Capability::Admin => P::ADMIN,
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Capability::ScreenView => "screen_view",
            Capability::KeyboardInput => "keyboard_input",
            Capability::MouseInput => "mouse_input",
            Capability::Audio => "audio",
            Capability::Mic => "mic",
            Capability::ClipboardInput => "clipboard_input",
            Capability::Clipboard => "clipboard",
            Capability::Chat => "chat",
            Capability::FileTransfer => "file_transfer",
            Capability::TcpTunnel => "tcp_tunnel",
            Capability::Admin => "admin",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    GrantExpired { now_ms: u64, expires_at_ms: u64 },
    GrantNotYetValid { now_ms: u64, issued_at_ms: u64 },
    EpochMismatch { expected: u64, actual: u64 },
    PermissionDenied(Capability),
    InvalidGrant(&'static str),
    Crypto(&'static str),
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecurityError::GrantExpired {
                now_ms,
                expires_at_ms,
            } => write!(f, "grant expired at {expires_at_ms}ms (now {now_ms}ms)"),
            SecurityError::GrantNotYetValid {
                now_ms,
                issued_at_ms,
            } => write!(f, "grant not valid until {issued_at_ms}ms (now {now_ms}ms)"),
            SecurityError::EpochMismatch { expected, actual } => {
                write!(
                    f,
                    "session epoch mismatch: expected {expected}, got {actual}"
                )
            }
            SecurityError::PermissionDenied(cap) => write!(f, "permission denied: {cap}"),
            SecurityError::InvalidGrant(s) => write!(f, "invalid grant: {s}"),
            SecurityError::Crypto(s) => write!(f, "crypto error: {s}"),
        }
    }
}

impl std::error::Error for SecurityError {}
