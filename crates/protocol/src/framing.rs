//! Explicit versioned framing.
//!
//! Wire layout (little-endian):
//!
//! ```text
//! +------------------+-------------------+----------------+-----------------+------------------+
//! | protocol_version |   session_epoch   |    msg_type    |  payload_len    |     payload      |
//! |      u16 (2)     |     u64 (8)       |   u16 (2)      |    u32 (4)      | payload_len bytes|
//! +------------------+-------------------+----------------+-----------------+------------------+
//! ```
//!
//! The fixed header is 16 bytes. `payload_len` is enforced against the
//! per-channel cap **before** any payload slice is taken.

use crate::codec::{Reader, Writer};
use crate::error::ProtocolError;
use crate::messages::{max_payload_for, Message};

pub const PROTOCOL_VERSION: u16 = 2;
pub const HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub session_epoch: u64,
    pub msg_type: u16,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Decode a header from the first `HEADER_LEN` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::UnexpectedEof);
        }
        let mut r = Reader::new(&bytes[..HEADER_LEN]);
        let version = r.u16()?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let session_epoch = r.u64()?;
        let msg_type = r.u16()?;
        let payload_len = r.u32()?;
        Ok(Self {
            version,
            session_epoch,
            msg_type,
            payload_len,
        })
    }

    /// Total frame length (header + payload) with checked arithmetic.
    pub fn total_len(&self) -> Result<usize, ProtocolError> {
        let payload =
            usize::try_from(self.payload_len).map_err(|_| ProtocolError::InvalidLength)?;
        let max = max_payload_for(self.msg_type)
            .ok_or(ProtocolError::InvalidMessageType(self.msg_type))?;
        if payload > max {
            return Err(ProtocolError::PayloadTooLarge { len: payload, max });
        }
        HEADER_LEN
            .checked_add(payload)
            .ok_or(ProtocolError::InvalidLength)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub session_epoch: u64,
    pub message: Message,
}

/// Encode a message into a complete frame with explicit version header.
pub fn encode_frame(session_epoch: u64, message: &Message) -> Result<Vec<u8>, ProtocolError> {
    let code = message.type_code();
    let max = max_payload_for(code).ok_or(ProtocolError::InvalidMessageType(code))?;

    let mut payload_writer = Writer::new();
    message.encode_payload(&mut payload_writer)?;
    let payload = payload_writer.into_vec();

    if payload.len() > max {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload.len(),
            max,
        });
    }

    let payload_len = u32::try_from(payload.len()).map_err(|_| ProtocolError::InvalidLength)?;
    let total = HEADER_LEN
        .checked_add(payload.len())
        .ok_or(ProtocolError::InvalidLength)?;
    let mut w = Writer::with_capacity(total);
    w.u16(PROTOCOL_VERSION);
    w.u64(session_epoch);
    w.u16(code);
    w.u32(payload_len);
    w.raw(&payload);
    Ok(w.into_vec())
}

/// Decode one complete frame, enforcing version, channel cap, and exact length.
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, ProtocolError> {
    let header = FrameHeader::decode(bytes)?;
    let max = max_payload_for(header.msg_type)
        .ok_or(ProtocolError::InvalidMessageType(header.msg_type))?;
    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| ProtocolError::InvalidLength)?;
    if payload_len > max {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload_len,
            max,
        });
    }
    let expected_total = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(ProtocolError::InvalidLength)?;
    if bytes.len() < expected_total {
        return Err(ProtocolError::UnexpectedEof);
    }
    if bytes.len() > expected_total {
        return Err(ProtocolError::TrailingBytes);
    }

    let payload = &bytes[HEADER_LEN..expected_total];
    let mut pr = Reader::new(payload);
    let message = Message::decode_payload(header.msg_type, &mut pr)?;
    pr.finish()?;

    Ok(Frame {
        session_epoch: header.session_epoch,
        message,
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::messages::*;

    fn all_messages() -> Vec<Message> {
        vec![
            Message::Hello {
                device_id: "device-abc".into(),
                versions: vec![1, 2],
            },
            Message::HelloAck { accepted: true },
            Message::AuthChallenge { nonce: [7u8; 32] },
            Message::AuthResponse {
                response: vec![1, 2, 3],
                signature: vec![9, 9],
            },
            Message::SessionGrant(SessionGrantPayload {
                session_id: [3u8; 16],
                session_epoch: 42,
                permissions: Permissions::all(),
                issued_at_ms: 1000,
                expires_at_ms: 2000,
            }),
            Message::PermissionUpdate {
                permissions: Permissions::view_only(),
                expires_at_ms: 5000,
            },
            Message::Heartbeat { seq: 99 },
            Message::Goodbye { reason: 7 },
            Message::KeyEvent {
                seq: 1,
                scan_code: 30,
                key_down: true,
            },
            Message::MouseMove {
                seq: 2,
                x: -5,
                y: 1234,
            },
            Message::MouseButton {
                seq: 3,
                button: 1,
                down: false,
            },
            Message::MouseWheel {
                seq: 4,
                delta_x: -1,
                delta_y: 120,
            },
            Message::InputReset { seq: 5 },
            Message::VideoDatagram(VideoHeader {
                frame_id: 10,
                ref_frame_id: 9,
                fragment_idx: 0,
                fragment_count: 1,
                is_keyframe: true,
                timestamp_us: 123456,
            }),
            Message::AudioDatagram(AudioHeader {
                stream: 0,
                seq: 6,
                timestamp_us: 654321,
                opus_len: 240,
            }),
            Message::VideoConfig {
                codec: 2,
                width: 1920,
                height: 1080,
                fps: 30,
            },
            Message::RequestKeyframe { reason: 1 },
            Message::MediaState {
                user_audio: true,
                user_mic: false,
                admin_audio: true,
                admin_mic: false,
            },
            Message::ClipboardText {
                text: "clipboard ✓".into(),
            },
            Message::FileOffer {
                transfer_id: 5,
                name: "report.pdf".into(),
                total_len: 1000,
                chunk_size: 256,
                chunk_count: 4,
                checksum: 0xDEAD_BEEF,
            },
            Message::FileChunk {
                transfer_id: 5,
                index: 2,
                data: vec![1, 2, 3],
            },
            Message::FileComplete { transfer_id: 5 },
            Message::FileResult {
                transfer_id: 5,
                ok: true,
                detail: "saved".into(),
            },
            Message::TcpTunnelOpen {
                tunnel_id: 9,
                host: "example.com".into(),
                port: 443,
            },
            Message::TcpTunnelData {
                tunnel_id: 9,
                data: vec![4, 5, 6],
            },
            Message::TcpTunnelClose { tunnel_id: 9 },
            Message::ChatText {
                text: "hello".into(),
            },
        ]
    }

    #[test]
    fn roundtrip_every_message() {
        for msg in all_messages() {
            let bytes = encode_frame(0xDEAD_BEEF, &msg).expect("encode");
            assert!(bytes.len() >= HEADER_LEN);
            let frame = decode_frame(&bytes).expect("decode");
            assert_eq!(frame.session_epoch, 0xDEAD_BEEF);
            assert_eq!(frame.message, msg);
        }
    }

    #[test]
    fn rejects_wrong_version() {
        let mut bytes = encode_frame(1, &Message::Heartbeat { seq: 1 }).unwrap();
        bytes[0] = 3; // bump version byte (LE low byte)
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::UnsupportedVersion(3))
        );
    }

    #[test]
    fn rejects_oversized_declared_payload() {
        let mut bytes = encode_frame(1, &Message::Heartbeat { seq: 1 }).unwrap();
        // Overwrite payload_len (bytes 12..16) with a huge value.
        bytes[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        match decode_frame(&bytes) {
            Err(ProtocolError::PayloadTooLarge { .. }) => {}
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn rejects_truncated_and_trailing() {
        let bytes = encode_frame(1, &Message::MouseMove { seq: 1, x: 1, y: 2 }).unwrap();
        assert!(decode_frame(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(decode_frame(&extra), Err(ProtocolError::TrailingBytes));
    }

    #[test]
    fn header_total_len_checked() {
        let bytes = encode_frame(5, &Message::Heartbeat { seq: 1 }).unwrap();
        let h = FrameHeader::decode(&bytes).unwrap();
        assert_eq!(h.version, PROTOCOL_VERSION);
        assert_eq!(h.session_epoch, 5);
        assert_eq!(h.total_len().unwrap(), bytes.len());
    }
}
