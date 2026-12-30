//! Audio plane: Opus codec, bounded jitter buffer and WASAPI capture/playback.
//!
//! Audio uses lossy QUIC DATAGRAMs framed with `protocol::AudioHeader`
//! (`seq`, `timestamp_us`, `opus_len`). The codec (`codec`) and jitter buffer
//! are pure Rust and unit-tested; `wasapi` (Windows only) integrates shared
//! mode loopback/microphone capture and default-endpoint playback. Every
//! packet is bounded by [`MAX_OPUS_PACKET`], and codec/device failures surface
//! as `Result` errors rather than panics.

use core::fmt;

pub mod codec;
#[cfg(windows)]
pub mod player;
pub mod playout;
#[cfg(windows)]
pub mod receiver;
#[cfg(windows)]
pub mod wasapi;

pub use codec::{
    AudioDecoder, AudioEncoder, AUDIO_CHANNELS, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE,
};
#[cfg(windows)]
pub use player::{AudioPlayer, PLAYBACK_QUEUE_FRAMES};
pub use playout::{AudioPlayout, JITTER_HOLD_MS, MAX_CONCEAL_FRAMES};
#[cfg(windows)]
pub use receiver::{AudioReceiver, RECEIVE_STREAMS};
#[cfg(windows)]
pub use wasapi::{WasapiCapture, WasapiPlayback};

/// Mirrors `protocol::MAX_AUDIO_PAYLOAD` (16 KiB per packet).
pub const MAX_OPUS_PACKET: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioPacket {
    pub seq: u32,
    pub timestamp_us: u64,
    pub opus: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioError {
    PacketTooLarge { len: usize, max: usize },
    EmptyPacket,
    OutOfWindow { seq: u32, next_seq: u32 },
    InvalidPcmLength { expected: usize, actual: usize },
    Codec(String),
    Wasapi(String),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AudioError::PacketTooLarge { len, max } => {
                write!(f, "audio packet of {len} bytes exceeds max {max}")
            }
            AudioError::EmptyPacket => write!(f, "empty Opus packet"),
            AudioError::OutOfWindow { seq, next_seq } => {
                write!(f, "audio seq {seq} is behind next_seq {next_seq}")
            }
            AudioError::InvalidPcmLength { expected, actual } => {
                write!(
                    f,
                    "PCM frame length mismatch: expected {expected} samples, got {actual}"
                )
            }
            AudioError::Codec(msg) => write!(f, "Opus codec error: {msg}"),
            AudioError::Wasapi(msg) => write!(f, "WASAPI error: {msg}"),
        }
    }
}

impl std::error::Error for AudioError {}

/// Serial-number comparison (RFC 1982-style) for 32-bit sequence numbers.
fn seq_before(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < 0x8000_0000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Buffered,
    Duplicate,
    EvictedOldest,
}

#[derive(Debug, Clone)]
pub struct JitterBuffer {
    capacity: usize,
    next_seq: Option<u32>,
    /// Sorted ascending by sequence number.
    packets: Vec<AudioPacket>,
    dropped_stale: u64,
    dropped_duplicate: u64,
    dropped_overflow: u64,
}

impl JitterBuffer {
    /// `capacity` is clamped into `1..=256` packets.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, 256),
            next_seq: None,
            packets: Vec::new(),
            dropped_stale: 0,
            dropped_duplicate: 0,
            dropped_overflow: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn dropped_stale(&self) -> u64 {
        self.dropped_stale
    }

    pub fn dropped_duplicate(&self) -> u64 {
        self.dropped_duplicate
    }

    pub fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    /// Insert a packet, rejecting packets larger than `MAX_OPUS_PACKET`.
    pub fn push(&mut self, packet: AudioPacket) -> Result<PushOutcome, AudioError> {
        if packet.opus.is_empty() {
            return Err(AudioError::EmptyPacket);
        }
        if packet.opus.len() > MAX_OPUS_PACKET {
            return Err(AudioError::PacketTooLarge {
                len: packet.opus.len(),
                max: MAX_OPUS_PACKET,
            });
        }
        match self.next_seq {
            None => self.next_seq = Some(packet.seq),
            Some(next) => {
                if seq_before(packet.seq, next) {
                    return Err(AudioError::OutOfWindow {
                        seq: packet.seq,
                        next_seq: next,
                    });
                }
            }
        }
        if self.packets.iter().any(|p| p.seq == packet.seq) {
            self.dropped_duplicate += 1;
            return Ok(PushOutcome::Duplicate);
        }
        let pos = self
            .packets
            .iter()
            .position(|p| seq_before(packet.seq, p.seq))
            .unwrap_or(self.packets.len());
        self.packets.insert(pos, packet);
        if self.packets.len() > self.capacity {
            self.packets.remove(0);
            self.dropped_overflow += 1;
            return Ok(PushOutcome::EvictedOldest);
        }
        Ok(PushOutcome::Buffered)
    }

    /// Pop the next in-order packet, or `None` if the next sequence number has
    /// not arrived yet.
    pub fn pop_next(&mut self) -> Option<AudioPacket> {
        let next = self.next_seq?;
        if self.packets.first().map(|p| p.seq) == Some(next) {
            let p = self.packets.remove(0);
            self.next_seq = Some(next.wrapping_add(1));
            Some(p)
        } else {
            None
        }
    }

    /// Conceal a gap: advance `next_seq` past missing packets to the oldest
    /// buffered packet and return how many sequence numbers were skipped.
    pub fn conceal_gap(&mut self) -> u32 {
        let Some(next) = self.next_seq else {
            return 0;
        };
        let Some(first) = self.packets.first() else {
            return 0;
        };
        if seq_before(next, first.seq) {
            let skipped = first.seq.wrapping_sub(next);
            self.dropped_stale += skipped as u64;
            self.next_seq = Some(first.seq);
            skipped
        } else {
            0
        }
    }

    /// Discard all buffered audio (e.g. on session teardown).
    pub fn clear(&mut self) {
        self.packets.clear();
        self.next_seq = None;
    }
}

impl Default for JitterBuffer {
    fn default() -> Self {
        Self::new(8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(seq: u32, len: usize) -> AudioPacket {
        AudioPacket {
            seq,
            timestamp_us: seq as u64 * 20_000,
            opus: vec![seq as u8; len],
        }
    }

    #[test]
    fn in_order_packets_pop() {
        let mut jb = JitterBuffer::new(4);
        assert_eq!(jb.push(pkt(10, 5)).unwrap(), PushOutcome::Buffered);
        assert_eq!(jb.push(pkt(11, 5)).unwrap(), PushOutcome::Buffered);
        assert_eq!(jb.pop_next().unwrap().seq, 10);
        assert_eq!(jb.pop_next().unwrap().seq, 11);
        assert!(jb.pop_next().is_none());
    }

    #[test]
    fn reordered_packets_are_restored_to_sequence() {
        let mut jb = JitterBuffer::new(8);
        jb.push(pkt(1, 3)).unwrap();
        jb.push(pkt(3, 3)).unwrap();
        jb.push(pkt(2, 3)).unwrap();
        assert_eq!(jb.pop_next().unwrap().seq, 1);
        assert_eq!(jb.pop_next().unwrap().seq, 2);
        assert_eq!(jb.pop_next().unwrap().seq, 3);
    }

    #[test]
    fn gap_holds_until_concealed() {
        let mut jb = JitterBuffer::new(8);
        jb.push(pkt(1, 3)).unwrap();
        assert_eq!(jb.pop_next().unwrap().seq, 1);
        jb.push(pkt(4, 3)).unwrap();
        // seq 2,3 missing so nothing is ready in order.
        assert!(jb.pop_next().is_none());
        assert_eq!(jb.conceal_gap(), 2);
        assert_eq!(jb.pop_next().unwrap().seq, 4);
    }

    #[test]
    fn duplicates_are_dropped() {
        let mut jb = JitterBuffer::new(8);
        jb.push(pkt(5, 3)).unwrap();
        assert_eq!(jb.push(pkt(5, 3)).unwrap(), PushOutcome::Duplicate);
        assert_eq!(jb.dropped_duplicate(), 1);
        assert_eq!(jb.len(), 1);
    }

    #[test]
    fn stale_sequence_rejected() {
        let mut jb = JitterBuffer::new(8);
        jb.push(pkt(5, 3)).unwrap();
        assert_eq!(jb.pop_next().unwrap().seq, 5);
        let err = jb.push(pkt(4, 3)).unwrap_err();
        assert!(matches!(err, AudioError::OutOfWindow { .. }));
        assert_eq!(jb.dropped_stale(), 0); // handled by conceal_gap only
    }

    #[test]
    fn oversize_and_empty_packets_rejected() {
        let mut jb = JitterBuffer::new(8);
        let err = jb.push(pkt(1, MAX_OPUS_PACKET + 1)).unwrap_err();
        assert!(matches!(err, AudioError::PacketTooLarge { .. }));
        assert!(matches!(
            jb.push(pkt(1, 0)).unwrap_err(),
            AudioError::EmptyPacket
        ));
        assert!(jb.is_empty());
        // Exactly at the cap succeeds.
        assert!(jb.push(pkt(1, MAX_OPUS_PACKET)).is_ok());
    }

    #[test]
    fn capacity_evicts_oldest() {
        let mut jb = JitterBuffer::new(2);
        jb.push(pkt(1, 2)).unwrap();
        jb.push(pkt(2, 2)).unwrap();
        assert_eq!(jb.push(pkt(3, 2)).unwrap(), PushOutcome::EvictedOldest);
        assert_eq!(jb.dropped_overflow(), 1);
        assert_eq!(jb.len(), 2);
        // Packet 1 was evicted, so conceal_gap advances to 2.
        assert_eq!(jb.conceal_gap(), 1);
        assert_eq!(jb.pop_next().unwrap().seq, 2);
        assert_eq!(jb.pop_next().unwrap().seq, 3);
    }

    #[test]
    fn sequence_wraparound_is_ordered() {
        let mut jb = JitterBuffer::new(8);
        jb.push(pkt(u32::MAX, 2)).unwrap();
        jb.push(pkt(1, 2)).unwrap();
        jb.push(pkt(0, 2)).unwrap();
        assert_eq!(jb.pop_next().unwrap().seq, u32::MAX);
        assert_eq!(jb.pop_next().unwrap().seq, 0);
        assert_eq!(jb.pop_next().unwrap().seq, 1);
    }

    #[test]
    fn clear_resets_state() {
        let mut jb = JitterBuffer::new(4);
        jb.push(pkt(9, 2)).unwrap();
        jb.clear();
        assert!(jb.is_empty());
        assert!(jb.pop_next().is_none());
        // Fresh stream can start at any sequence.
        jb.push(pkt(1, 2)).unwrap();
        assert_eq!(jb.pop_next().unwrap().seq, 1);
    }
}
