//! Fragmentation/reassembly of encoded video frames over QUIC DATAGRAMs.
//!
//! Wire layout of one video datagram:
//!
//! ```text
//! [ protocol frame: 16-byte header + encoded VideoDatagram(VideoHeader) ]
//! [ raw fragment bytes (<= VIDEO_FRAGMENT_PAYLOAD)                       ]
//! ```
//!
//! The protocol frame part is decoded with the normal versioned framing rules
//! (version check, per-channel cap, exact header length); the remaining bytes
//! are the fragment payload. Fragmentation is bounded by
//! [`MAX_VIDEO_FRAME_BYTES`] and [`MAX_FRAGMENT_COUNT`].

use crate::error::ProtocolError;
use crate::framing::{decode_frame, encode_frame, FrameHeader};
use crate::messages::{
    AudioHeader, Message, VideoHeader, MAX_AUDIO_PAYLOAD, MAX_MEDIA_DATAGRAM, MAX_VIDEO_FRAME_BYTES,
};

/// Maximum raw encoded bytes carried in one QUIC DATAGRAM. Keeps the whole
/// datagram comfortably below the common 1200-byte QUIC minimum MTU.
pub const VIDEO_FRAGMENT_PAYLOAD: usize = 1100;
/// Hard cap on fragment count for a single frame.
pub const MAX_FRAGMENT_COUNT: u16 = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioDatagram {
    pub session_epoch: u64,
    pub header: AudioHeader,
    pub payload: Vec<u8>,
}

/// Encode one Opus audio packet as a QUIC DATAGRAM:
/// `[protocol frame: AudioDatagram(header)][raw Opus bytes]`.
pub fn encode_audio_datagram(
    session_epoch: u64,
    stream: u8,
    seq: u32,
    timestamp_us: u64,
    opus: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if opus.is_empty() {
        return Err(ProtocolError::InvalidLength);
    }
    if stream > 1 {
        return Err(ProtocolError::InvalidLength);
    }
    if opus.len() > MAX_AUDIO_PAYLOAD {
        return Err(ProtocolError::PayloadTooLarge {
            len: opus.len(),
            max: MAX_AUDIO_PAYLOAD,
        });
    }
    let opus_len = u16::try_from(opus.len()).map_err(|_| ProtocolError::InvalidLength)?;
    let header = AudioHeader {
        stream,
        seq,
        timestamp_us,
        opus_len,
    };
    let mut out = encode_frame(session_epoch, &Message::AudioDatagram(header))?;
    if out.len() + opus.len() > MAX_MEDIA_DATAGRAM {
        return Err(ProtocolError::PayloadTooLarge {
            len: out.len() + opus.len(),
            max: MAX_MEDIA_DATAGRAM,
        });
    }
    out.extend_from_slice(opus);
    Ok(out)
}

/// Decode one datagram produced by [`encode_audio_datagram`], validating the
/// protocol frame, epoch binding and declared Opus length.
pub fn decode_audio_datagram(bytes: &[u8]) -> Result<AudioDatagram, ProtocolError> {
    if bytes.len() > MAX_MEDIA_DATAGRAM {
        return Err(ProtocolError::PayloadTooLarge {
            len: bytes.len(),
            max: MAX_MEDIA_DATAGRAM,
        });
    }
    let frame_header = FrameHeader::decode(bytes)?;
    let header_len = frame_header.total_len()?;
    if bytes.len() < header_len {
        return Err(ProtocolError::UnexpectedEof);
    }
    let frame = decode_frame(&bytes[..header_len])?;
    let header = match frame.message {
        Message::AudioDatagram(h) => h,
        _ => return Err(ProtocolError::InvalidMessageType(frame_header.msg_type)),
    };
    if header.stream > 1 {
        return Err(ProtocolError::InvalidLength);
    }
    let payload = &bytes[header_len..];
    if payload.is_empty() {
        return Err(ProtocolError::InvalidLength);
    }
    if payload.len() > MAX_AUDIO_PAYLOAD {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_AUDIO_PAYLOAD,
        });
    }
    if header.opus_len as usize != payload.len() {
        return Err(ProtocolError::InvalidLength);
    }
    Ok(AudioDatagram {
        session_epoch: frame.session_epoch,
        header,
        payload: payload.to_vec(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoDatagram {
    pub session_epoch: u64,
    pub header: VideoHeader,
    pub payload: Vec<u8>,
}

/// Build one datagram carrying `payload` as fragment `header.fragment_idx` of
/// `header.fragment_count`.
pub fn encode_video_datagram(
    session_epoch: u64,
    header: &VideoHeader,
    payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if header.fragment_count == 0
        || header.fragment_count > MAX_FRAGMENT_COUNT
        || header.fragment_idx >= header.fragment_count
    {
        return Err(ProtocolError::InvalidLength);
    }
    if payload.len() > VIDEO_FRAGMENT_PAYLOAD {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload.len(),
            max: VIDEO_FRAGMENT_PAYLOAD,
        });
    }
    let mut out = encode_frame(session_epoch, &Message::VideoDatagram(*header))?;
    if out.len() + payload.len() > MAX_MEDIA_DATAGRAM {
        return Err(ProtocolError::PayloadTooLarge {
            len: out.len() + payload.len(),
            max: MAX_MEDIA_DATAGRAM,
        });
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one datagram produced by [`encode_video_datagram`].
pub fn decode_video_datagram(bytes: &[u8]) -> Result<VideoDatagram, ProtocolError> {
    if bytes.len() > MAX_MEDIA_DATAGRAM {
        return Err(ProtocolError::PayloadTooLarge {
            len: bytes.len(),
            max: MAX_MEDIA_DATAGRAM,
        });
    }
    let frame_header = FrameHeader::decode(bytes)?;
    let header_len = frame_header.total_len()?;
    if bytes.len() < header_len {
        return Err(ProtocolError::UnexpectedEof);
    }
    // decode_frame enforces exact length, so feed it only the protocol frame.
    let frame = decode_frame(&bytes[..header_len])?;
    let header = match frame.message {
        Message::VideoDatagram(h) => h,
        _ => return Err(ProtocolError::InvalidMessageType(frame_header.msg_type)),
    };
    if header.fragment_count == 0
        || header.fragment_count > MAX_FRAGMENT_COUNT
        || header.fragment_idx >= header.fragment_count
    {
        return Err(ProtocolError::InvalidLength);
    }
    let payload = &bytes[header_len..];
    if payload.len() > VIDEO_FRAGMENT_PAYLOAD {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload.len(),
            max: VIDEO_FRAGMENT_PAYLOAD,
        });
    }
    Ok(VideoDatagram {
        session_epoch: frame.session_epoch,
        header,
        payload: payload.to_vec(),
    })
}

/// Split `data` into datagrams carrying `VideoHeader` fragments. Returns the
/// datagrams (never more than [`MAX_FRAGMENT_COUNT`]).
pub fn fragment_video_frame(
    session_epoch: u64,
    frame_id: u32,
    ref_frame_id: u32,
    is_keyframe: bool,
    timestamp_us: u64,
    data: &[u8],
) -> Result<Vec<Vec<u8>>, ProtocolError> {
    if data.is_empty() {
        return Err(ProtocolError::InvalidLength);
    }
    if data.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            len: data.len(),
            max: MAX_VIDEO_FRAME_BYTES,
        });
    }
    let chunks: Vec<&[u8]> = data.chunks(VIDEO_FRAGMENT_PAYLOAD).collect();
    let count = u16::try_from(chunks.len()).map_err(|_| ProtocolError::InvalidLength)?;
    if count > MAX_FRAGMENT_COUNT {
        return Err(ProtocolError::PayloadTooLarge {
            len: chunks.len(),
            max: MAX_FRAGMENT_COUNT as usize,
        });
    }
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let header = VideoHeader {
            frame_id,
            ref_frame_id,
            fragment_idx: idx as u16,
            fragment_count: count,
            is_keyframe,
            timestamp_us,
        };
        out.push(encode_video_datagram(session_epoch, &header, chunk)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_and_decode_roundtrip() {
        let data: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
        let datagrams = fragment_video_frame(9, 42, 41, false, 123_456, &data).unwrap();
        assert_eq!(datagrams.len(), 5);
        let mut reconstructed = Vec::new();
        for (i, dg) in datagrams.iter().enumerate() {
            assert!(dg.len() <= 1200, "datagram {i} is {} bytes", dg.len());
            let decoded = decode_video_datagram(dg).unwrap();
            assert_eq!(decoded.session_epoch, 9);
            assert_eq!(decoded.header.frame_id, 42);
            assert_eq!(decoded.header.ref_frame_id, 41);
            assert_eq!(decoded.header.fragment_idx, i as u16);
            assert_eq!(decoded.header.fragment_count, 5);
            assert!(!decoded.header.is_keyframe);
            assert_eq!(decoded.header.timestamp_us, 123_456);
            reconstructed.extend_from_slice(&decoded.payload);
        }
        assert_eq!(reconstructed, data);
    }

    #[test]
    fn rejects_invalid_fragment_metadata_and_oversize() {
        let header = VideoHeader {
            frame_id: 1,
            ref_frame_id: 0,
            fragment_idx: 1,
            fragment_count: 1,
            is_keyframe: true,
            timestamp_us: 0,
        };
        assert!(encode_video_datagram(0, &header, b"x").is_err());
        let header0 = VideoHeader {
            fragment_idx: 0,
            fragment_count: 0,
            ..header
        };
        assert!(encode_video_datagram(0, &header0, b"x").is_err());
        let too_big = vec![0u8; VIDEO_FRAGMENT_PAYLOAD + 1];
        let ok_header = VideoHeader {
            fragment_idx: 0,
            fragment_count: 1,
            ..header
        };
        assert!(encode_video_datagram(0, &ok_header, &too_big).is_err());
        assert!(fragment_video_frame(0, 1, 0, true, 0, &[]).is_err());
        assert!(
            fragment_video_frame(0, 1, 0, true, 0, &vec![0u8; MAX_VIDEO_FRAME_BYTES + 1]).is_err()
        );
    }

    #[test]
    fn decode_rejects_truncated_header_and_payload() {
        assert!(decode_video_datagram(&[0u8; 4]).is_err());
        let header = VideoHeader {
            frame_id: 7,
            ref_frame_id: 0,
            fragment_idx: 0,
            fragment_count: 1,
            is_keyframe: true,
            timestamp_us: 1,
        };
        let dg = encode_video_datagram(3, &header, b"hello").unwrap();
        assert!(
            decode_video_datagram(&dg[..dg.len() - 1]).is_ok(),
            "shorter payload is still a valid fragment"
        );
        assert!(decode_video_datagram(&dg[..20]).is_err());
        // Corrupting msg_type inside the protocol frame must fail.
        let mut bad = dg.clone();
        bad[10] = 30; // AUDIO_DATAGRAM instead of VIDEO_DATAGRAM
        assert!(decode_video_datagram(&bad).is_err());
    }

    #[test]
    fn audio_datagram_roundtrip_and_bounds() {
        let dg = encode_audio_datagram(9, 1, 42, 1_234_567, b"opus-packet").unwrap();
        let dec = decode_audio_datagram(&dg).unwrap();
        assert_eq!(dec.session_epoch, 9);
        assert_eq!(dec.header.stream, 1);
        assert_eq!(dec.header.seq, 42);
        assert_eq!(dec.header.timestamp_us, 1_234_567);
        assert_eq!(dec.header.opus_len as usize, 11);
        assert_eq!(dec.payload, b"opus-packet");
        // Empty and oversize packets are rejected before framing.
        assert!(encode_audio_datagram(9, 0, 1, 0, &[]).is_err());
        assert!(encode_audio_datagram(9, 2, 1, 0, b"x").is_err());
        assert!(encode_audio_datagram(9, 0, 1, 0, &vec![0u8; MAX_AUDIO_PAYLOAD + 1]).is_err());
        // Truncated opus payload / mismatched opus_len rejected on decode.
        assert!(decode_audio_datagram(&dg[..dg.len() - 1]).is_err());
        assert!(decode_audio_datagram(&[0u8; 4]).is_err());
        // Wrong message type (video frame) rejected.
        let vh = VideoHeader {
            frame_id: 1,
            ref_frame_id: 0,
            fragment_idx: 0,
            fragment_count: 1,
            is_keyframe: true,
            timestamp_us: 0,
        };
        let vdg = encode_video_datagram(9, &vh, b"x").unwrap();
        assert!(decode_audio_datagram(&vdg).is_err());
    }
}
