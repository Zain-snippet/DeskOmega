//! DeskOmega versioned wire protocol.
//!
//! Pure-std, bounds-checked, explicit-length binary codec. All messages travel
//! inside a fixed 16-byte header carrying `protocol_version`, `session_epoch`,
//! `msg_type`, and `payload_len`. Per-channel payload caps are enforced before
//! any slice/allocation.

pub mod codec;
pub mod connection_code;
pub mod error;
pub mod framing;
pub mod media;
pub mod messages;

pub use codec::{Reader, Writer};
pub use connection_code::{
    connection_code, connection_code_matches, normalize_connection_code, CONNECTION_CODE_LEN,
};
pub use error::ProtocolError;
pub use framing::{decode_frame, encode_frame, Frame, FrameHeader, HEADER_LEN, PROTOCOL_VERSION};
pub use media::{
    decode_audio_datagram, decode_video_datagram, encode_audio_datagram, encode_video_datagram,
    fragment_video_frame, AudioDatagram, VideoDatagram, MAX_FRAGMENT_COUNT, VIDEO_FRAGMENT_PAYLOAD,
};
pub use messages::{
    channel_of, max_payload_for, msg_type, AudioHeader, Channel, Message, Permissions,
    SessionGrantPayload, VideoHeader, AUDIO_STREAM_MIC, AUDIO_STREAM_SYSTEM, MAX_AUDIO_PAYLOAD,
    MAX_CHAT_PAYLOAD, MAX_CLIPBOARD_PAYLOAD, MAX_CONTROL_PAYLOAD, MAX_FILE_CHUNK_PAYLOAD,
    MAX_INPUT_PAYLOAD, MAX_MEDIA_DATAGRAM, MAX_PRINT_JOB_BYTES, MAX_PRINT_PAYLOAD,
    MAX_TUNNEL_PAYLOAD, MAX_VIDEO_FRAME_BYTES, MAX_VIDEO_PAYLOAD,
};
