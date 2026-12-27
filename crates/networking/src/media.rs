//! QUIC DATAGRAM media transport helpers: video frame fragmentation on send
//! and bounded reassembly on receive (stale frames dropped, never buffered
//! without limit).

use crate::error::NetworkingError;
use protocol::{
    decode_video_datagram, fragment_video_frame, VideoHeader, MAX_FRAGMENT_COUNT,
    MAX_VIDEO_FRAME_BYTES, VIDEO_FRAGMENT_PAYLOAD,
};
use quinn::Connection;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyError {
    InvalidFragment,
    FragmentTooLarge { len: usize },
    FrameTooLarge { len: usize },
    FragmentCountMismatch { expected: u16, got: u16 },
    StaleFrame { frame_id: u32 },
}

impl core::fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReassemblyError::InvalidFragment => write!(f, "invalid fragment index/count"),
            ReassemblyError::FragmentTooLarge { len } => {
                write!(
                    f,
                    "fragment of {len} bytes exceeds max {VIDEO_FRAGMENT_PAYLOAD}"
                )
            }
            ReassemblyError::FrameTooLarge { len } => {
                write!(
                    f,
                    "frame of {len} bytes exceeds max {MAX_VIDEO_FRAME_BYTES}"
                )
            }
            ReassemblyError::FragmentCountMismatch { expected, got } => {
                write!(
                    f,
                    "fragment_count changed mid-frame: expected {expected}, got {got}"
                )
            }
            ReassemblyError::StaleFrame { frame_id } => write!(f, "stale frame {frame_id}"),
        }
    }
}

impl std::error::Error for ReassemblyError {}

/// A complete encoded video frame reassembled from QUIC DATAGRAM fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledVideoFrame {
    pub header: VideoHeader,
    pub data: Vec<u8>,
}

#[derive(Debug)]
struct PartialFrame {
    header: VideoHeader,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
}

/// Bounded in-order video frame reassembler. At most one partial frame is
/// buffered; total buffered bytes are capped at `MAX_VIDEO_FRAME_BYTES`.
#[derive(Debug, Default)]
pub struct VideoReassembler {
    current: Option<PartialFrame>,
    last_delivered: Option<u32>,
    dropped_incomplete: u64,
    dropped_stale: u64,
    duplicate_fragments: u64,
    completed: u64,
}

fn is_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

impl VideoReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn dropped_incomplete(&self) -> u64 {
        self.dropped_incomplete
    }

    pub fn dropped_stale(&self) -> u64 {
        self.dropped_stale
    }

    pub fn duplicate_fragments(&self) -> u64 {
        self.duplicate_fragments
    }

    pub fn completed(&self) -> u64 {
        self.completed
    }

    pub fn last_delivered(&self) -> Option<u32> {
        self.last_delivered
    }

    pub fn buffered_bytes(&self) -> usize {
        self.current.as_ref().map(|p| p.bytes).unwrap_or(0)
    }

    /// Feed one fragment. Returns `Ok(Some(frame))` when the frame completes.
    pub fn push(
        &mut self,
        header: VideoHeader,
        payload: &[u8],
    ) -> Result<Option<AssembledVideoFrame>, ReassemblyError> {
        if header.fragment_count == 0
            || header.fragment_count > MAX_FRAGMENT_COUNT
            || header.fragment_idx >= header.fragment_count
        {
            return Err(ReassemblyError::InvalidFragment);
        }
        if payload.len() > VIDEO_FRAGMENT_PAYLOAD {
            return Err(ReassemblyError::FragmentTooLarge { len: payload.len() });
        }
        if let Some(last) = self.last_delivered {
            if header.frame_id == last || !is_newer(header.frame_id, last) {
                self.dropped_stale += 1;
                return Err(ReassemblyError::StaleFrame {
                    frame_id: header.frame_id,
                });
            }
        }
        if let Some(cur) = &self.current {
            if cur.header.frame_id != header.frame_id {
                // A newer frame started before the previous one completed:
                // stale frames are worse than dropped frames.
                self.dropped_incomplete += 1;
                self.current = None;
            }
        }
        let start_new = self.current.is_none();
        if start_new {
            let count = header.fragment_count as usize;
            self.current = Some(PartialFrame {
                header,
                fragments: vec![None; count],
                received: 0,
                bytes: 0,
            });
        }
        let cur = self.current.as_mut().expect("partial frame initialized");
        if cur.header.fragment_count != header.fragment_count
            || cur.header.is_keyframe != header.is_keyframe
            || cur.header.timestamp_us != header.timestamp_us
        {
            let expected = cur.header.fragment_count;
            self.current = None;
            return Err(ReassemblyError::FragmentCountMismatch {
                expected,
                got: header.fragment_count,
            });
        }
        let idx = header.fragment_idx as usize;
        if cur.fragments[idx].is_some() {
            self.duplicate_fragments += 1;
            return Ok(None);
        }
        let new_bytes = cur
            .bytes
            .checked_add(payload.len())
            .ok_or(ReassemblyError::FrameTooLarge { len: usize::MAX })?;
        if new_bytes > MAX_VIDEO_FRAME_BYTES {
            self.current = None;
            return Err(ReassemblyError::FrameTooLarge { len: new_bytes });
        }
        cur.bytes = new_bytes;
        cur.fragments[idx] = Some(payload.to_vec());
        cur.received += 1;
        if cur.received == cur.fragments.len() {
            let done = self.current.take().expect("partial frame present");
            let mut data = Vec::with_capacity(done.bytes);
            for frag in done.fragments {
                data.extend_from_slice(frag.as_deref().unwrap_or(&[]));
            }
            let frame = AssembledVideoFrame {
                header: done.header,
                data,
            };
            self.last_delivered = Some(done.header.frame_id);
            self.completed += 1;
            return Ok(Some(frame));
        }
        Ok(None)
    }
}

/// Fragment and send one encoded video frame over QUIC DATAGRAMs.
/// Returns the number of datagrams sent.
pub fn send_video_frame(
    conn: &Connection,
    session_epoch: u64,
    frame_id: u32,
    ref_frame_id: u32,
    is_keyframe: bool,
    timestamp_us: u64,
    data: &[u8],
) -> Result<usize, NetworkingError> {
    let datagrams = fragment_video_frame(
        session_epoch,
        frame_id,
        ref_frame_id,
        is_keyframe,
        timestamp_us,
        data,
    )?;
    let mut sent = 0usize;
    for dg in &datagrams {
        conn.send_datagram(bytes::Bytes::copy_from_slice(dg))
            .map_err(|e| NetworkingError::Stream(format!("send_datagram(video): {e}")))?;
        sent += 1;
    }
    Ok(sent)
}

/// Receive one QUIC DATAGRAM and decode it as a video fragment.
pub fn recv_video_datagram(bytes: &[u8]) -> Result<protocol::VideoDatagram, NetworkingError> {
    decode_video_datagram(bytes).map_err(NetworkingError::Protocol)
}

/// Encode and send one Opus audio packet as a QUIC DATAGRAM.
pub fn send_audio_packet(
    conn: &Connection,
    session_epoch: u64,
    seq: u32,
    timestamp_us: u64,
    opus: &[u8],
) -> Result<(), NetworkingError> {
    let datagram = protocol::encode_audio_datagram(session_epoch, seq, timestamp_us, opus)?;
    conn.send_datagram(bytes::Bytes::copy_from_slice(&datagram))
        .map_err(|e| NetworkingError::Stream(format!("send_datagram(audio): {e}")))
}

/// Receive one QUIC DATAGRAM and decode it as an Opus audio packet.
pub fn recv_audio_datagram(bytes: &[u8]) -> Result<protocol::AudioDatagram, NetworkingError> {
    protocol::decode_audio_datagram(bytes).map_err(NetworkingError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(frame_id: u32, idx: u16, count: u16) -> VideoHeader {
        VideoHeader {
            frame_id,
            ref_frame_id: frame_id.saturating_sub(1),
            fragment_idx: idx,
            fragment_count: count,
            is_keyframe: frame_id == 1,
            timestamp_us: frame_id as u64 * 33_333,
        }
    }

    #[test]
    fn reassembles_out_of_order_fragments() {
        let mut r = VideoReassembler::new();
        assert_eq!(r.push(header(1, 2, 3), b"cc").unwrap(), None);
        assert_eq!(r.push(header(1, 0, 3), b"aa").unwrap(), None);
        assert_eq!(r.buffered_bytes(), 4);
        let done = r.push(header(1, 1, 3), b"bb").unwrap().unwrap();
        assert_eq!(done.data, b"aabbcc");
        assert_eq!(done.header.frame_id, 1);
        assert_eq!(r.buffered_bytes(), 0);

        // A fragment count change mid-frame discards the partial frame.
        assert_eq!(r.push(header(2, 0, 3), b"aa").unwrap(), None);
        let mismatch = r.push(header(2, 3, 4), b"dd");
        assert!(matches!(
            mismatch,
            Err(ReassemblyError::FragmentCountMismatch {
                expected: 3,
                got: 4
            })
        ));
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn completes_frame_and_drops_duplicates_and_stale() {
        let mut r = VideoReassembler::new();
        r.push(header(5, 0, 2), b"ab").unwrap();
        assert_eq!(r.push(header(5, 0, 2), b"ab").unwrap(), None);
        assert_eq!(r.duplicate_fragments(), 1);
        let frame = r.push(header(5, 1, 2), b"cd").unwrap().unwrap();
        assert_eq!(frame.data, b"abcd");
        assert_eq!(frame.header.frame_id, 5);
        assert_eq!(r.completed(), 1);
        assert!(matches!(
            r.push(header(4, 0, 1), b"x"),
            Err(ReassemblyError::StaleFrame { .. })
        ));
        assert!(matches!(
            r.push(header(5, 0, 1), b"x"),
            Err(ReassemblyError::StaleFrame { .. })
        ));
        assert_eq!(r.dropped_stale(), 2);
    }

    #[test]
    fn newer_frame_discards_incomplete_previous() {
        let mut r = VideoReassembler::new();
        r.push(header(1, 0, 3), b"aa").unwrap();
        // Frame 2 starts before frame 1 completed (e.g. keyframe request).
        assert_eq!(r.push(header(2, 0, 1), b"zz").unwrap().unwrap().data, b"zz");
        assert_eq!(r.dropped_incomplete(), 1);
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_malformed_fragments_and_oversize() {
        let mut r = VideoReassembler::new();
        assert_eq!(
            r.push(header(1, 3, 3), b"x"),
            Err(ReassemblyError::InvalidFragment)
        );
        assert_eq!(
            r.push(header(1, 0, 0), b"x"),
            Err(ReassemblyError::InvalidFragment)
        );
        assert!(matches!(
            r.push(header(1, 0, 1), &vec![0u8; VIDEO_FRAGMENT_PAYLOAD + 1]),
            Err(ReassemblyError::FragmentTooLarge { .. })
        ));
        // Declared count larger than max is rejected before allocating.
        assert_eq!(
            r.push(header(1, 0, MAX_FRAGMENT_COUNT + 1), b"x"),
            Err(ReassemblyError::InvalidFragment)
        );
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn bounded_by_max_frame_bytes() {
        let mut r = VideoReassembler::new();
        // MAX_FRAGMENT_COUNT=2048 fragments of 1100 bytes would exceed 1 MiB,
        // which must be rejected once the byte cap is crossed.
        let count = ((MAX_VIDEO_FRAME_BYTES / VIDEO_FRAGMENT_PAYLOAD) + 2) as u16;
        assert!(count <= MAX_FRAGMENT_COUNT);
        let mut hit_cap = false;
        for idx in 0..count {
            match r.push(header(1, idx, count), &vec![7u8; VIDEO_FRAGMENT_PAYLOAD]) {
                Ok(_) => {}
                Err(ReassemblyError::FrameTooLarge { .. }) => {
                    hit_cap = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(hit_cap);
        assert_eq!(r.buffered_bytes(), 0);
    }
}
