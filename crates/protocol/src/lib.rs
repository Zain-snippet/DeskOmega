//! DeskOmega versioned wire protocol.
//!
//! Pure-std, bounds-checked, explicit-length binary codec. All messages travel
//! inside a fixed 16-byte header carrying `protocol_version`, `session_epoch`,
//! `msg_type`, and `payload_len`. Per-channel payload caps are enforced before
//! any slice/allocation.

pub mod codec;
pub mod error;
pub mod framing;
pub mod messages;

pub use codec::{Reader, Writer};
pub use error::ProtocolError;
pub use framing::{
    decode_frame, encode_frame, Frame, FrameHeader, HEADER_LEN, PROTOCOL_VERSION,
};
pub use messages::{
    channel_of, max_payload_for, msg_type, AudioHeader, Channel, Message, Permissions,
    SessionGrantPayload, VideoHeader, MAX_AUDIO_PAYLOAD, MAX_CONTROL_PAYLOAD, MAX_INPUT_PAYLOAD,
    MAX_VIDEO_PAYLOAD,
};
