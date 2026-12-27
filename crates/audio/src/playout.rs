//! Bounded jitter buffer + Opus decoding playout pipeline.
//!
//! Packets are inserted into a bounded [`JitterBuffer`] and decoded in
//! sequence order. A gap is held for up to [`JITTER_HOLD_MS`] so a late packet
//! can still be played; after that the gap is concealed with Opus packet-loss
//! concealment (capped at [`MAX_CONCEAL_FRAMES`] frames per gap so a hostile
//! sequence jump cannot force unbounded decoding work). All failures are
//! counted and never panic.

use crate::{
    AudioDecoder, AudioError, AudioPacket, JitterBuffer, PushOutcome, AUDIO_FRAME_SAMPLES,
};

pub const JITTER_HOLD_MS: u64 = 60;
pub const MAX_CONCEAL_FRAMES: u32 = 4;

pub struct AudioPlayout {
    decoder: AudioDecoder,
    jitter: JitterBuffer,
    last_push_ms: Option<u64>,
    packets: u64,
    frames: u64,
    held_gaps: u64,
    concealed_frames: u64,
    decode_errors: u64,
}

impl AudioPlayout {
    pub fn new(jitter_capacity: usize) -> Result<Self, AudioError> {
        Ok(Self {
            decoder: AudioDecoder::new()?,
            jitter: JitterBuffer::new(jitter_capacity),
            last_push_ms: None,
            packets: 0,
            frames: 0,
            held_gaps: 0,
            concealed_frames: 0,
            decode_errors: 0,
        })
    }

    pub fn packets(&self) -> u64 {
        self.packets
    }

    pub fn frames(&self) -> u64 {
        self.frames
    }

    pub fn held_gaps(&self) -> u64 {
        self.held_gaps
    }

    pub fn concealed_frames(&self) -> u64 {
        self.concealed_frames
    }

    pub fn decode_errors(&self) -> u64 {
        self.decode_errors
    }

    pub fn duplicate_packets(&self) -> u64 {
        self.jitter.dropped_duplicate()
    }

    pub fn overflow_packets(&self) -> u64 {
        self.jitter.dropped_overflow()
    }

    pub fn buffered_packets(&self) -> usize {
        self.jitter.len()
    }

    pub fn clear(&mut self) {
        self.jitter.clear();
        self.last_push_ms = None;
    }

    /// Insert one Opus packet and return any PCM frames now ready in order.
    /// Out-of-window packets return `OutOfWindow`; duplicate/late handling is
    /// reported through the counters.
    pub fn push_packet(
        &mut self,
        packet: AudioPacket,
        now_ms: u64,
    ) -> Result<Vec<Vec<i16>>, AudioError> {
        match self.jitter.push(packet)? {
            PushOutcome::Duplicate | PushOutcome::EvictedOldest => {}
            PushOutcome::Buffered => {}
        }
        self.packets += 1;
        self.last_push_ms = Some(now_ms);
        self.drain()
    }

    /// Periodic playout tick: conceals a still-missing gap once the jitter
    /// hold window elapsed, then drains any newly playable packets.
    pub fn tick(&mut self, now_ms: u64) -> Result<Vec<Vec<i16>>, AudioError> {
        if self.jitter.is_empty() {
            return Ok(Vec::new());
        }
        let held_for = self
            .last_push_ms
            .map(|at| now_ms.saturating_sub(at))
            .unwrap_or(JITTER_HOLD_MS);
        if held_for < JITTER_HOLD_MS {
            return Ok(Vec::new());
        }
        let skipped = self.jitter.conceal_gap();
        let mut out = Vec::new();
        if skipped > 0 {
            self.held_gaps += 1;
            let conceal_count = skipped.min(MAX_CONCEAL_FRAMES);
            for _ in 0..conceal_count {
                match self.decoder.decode_loss() {
                    Ok(frame) => {
                        self.concealed_frames += 1;
                        self.frames += 1;
                        out.push(frame);
                    }
                    Err(_) => {
                        self.decode_errors += 1;
                        break;
                    }
                }
            }
        }
        self.last_push_ms = Some(now_ms);
        let mut ready = self.drain()?;
        out.append(&mut ready);
        Ok(out)
    }

    fn drain(&mut self) -> Result<Vec<Vec<i16>>, AudioError> {
        let mut out = Vec::new();
        while let Some(packet) = self.jitter.pop_next() {
            match self.decoder.decode(&packet.opus) {
                Ok(mut frame) => {
                    if frame.len() != AUDIO_FRAME_SAMPLES {
                        // Never emit wrongly sized frames to the renderer.
                        self.decode_errors += 1;
                        frame = self.decoder.decode_loss()?;
                    }
                    self.frames += 1;
                    out.push(frame);
                }
                Err(_) => {
                    self.decode_errors += 1;
                    let frame = self.decoder.decode_loss()?;
                    self.frames += 1;
                    out.push(frame);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AudioEncoder, AUDIO_FRAME_SAMPLES};

    fn encoded(enc: &mut AudioEncoder, phase: usize) -> Vec<u8> {
        let pcm: Vec<i16> = (0..AUDIO_FRAME_SAMPLES)
            .map(|i| {
                let t = (phase * AUDIO_FRAME_SAMPLES + i) as f32;
                ((t * 440.0 * 2.0 * core::f32::consts::PI / 48_000.0).sin() * 8_000.0) as i16
            })
            .collect();
        enc.encode(&pcm).unwrap()
    }

    fn packet(seq: u32, opus: Vec<u8>) -> AudioPacket {
        AudioPacket {
            seq,
            timestamp_us: seq as u64 * 20_000,
            opus,
        }
    }

    #[test]
    fn in_order_packets_decode_immediately() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut playout = AudioPlayout::new(8).unwrap();
        let f0 = playout
            .push_packet(packet(1, encoded(&mut enc, 0)), 0)
            .unwrap();
        assert_eq!(f0.len(), 1);
        assert_eq!(f0[0].len(), AUDIO_FRAME_SAMPLES);
        let f1 = playout
            .push_packet(packet(2, encoded(&mut enc, 1)), 20)
            .unwrap();
        assert_eq!(f1.len(), 1);
        assert_eq!(playout.frames(), 2);
        assert_eq!(playout.buffered_packets(), 0);
        assert_eq!(playout.decode_errors(), 0);
    }

    #[test]
    fn out_of_order_packet_waits_for_gap_hold() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut playout = AudioPlayout::new(8).unwrap();
        assert_eq!(
            playout
                .push_packet(packet(1, encoded(&mut enc, 0)), 0)
                .unwrap()
                .len(),
            1
        );
        // seq 2 missing; seq 3 buffered but not playable yet.
        assert!(playout
            .push_packet(packet(3, encoded(&mut enc, 2)), 20)
            .unwrap()
            .is_empty());
        assert_eq!(playout.buffered_packets(), 1);
        // Before the hold expires nothing is emitted.
        assert!(playout.tick(50).unwrap().is_empty());
        // After hold: conceal seq 2 (1 frame) and play seq 3 (1 frame).
        let frames = playout.tick(80).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(playout.held_gaps(), 1);
        assert_eq!(playout.concealed_frames(), 1);
        assert_eq!(playout.buffered_packets(), 0);
    }

    #[test]
    fn late_packet_arriving_before_hold_fills_gap() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut playout = AudioPlayout::new(8).unwrap();
        playout
            .push_packet(packet(1, encoded(&mut enc, 0)), 0)
            .unwrap();
        assert!(playout
            .push_packet(packet(3, encoded(&mut enc, 2)), 10)
            .unwrap()
            .is_empty());
        // seq 2 arrives before the hold window expires -> both decode, no conceal.
        let frames = playout
            .push_packet(packet(2, encoded(&mut enc, 1)), 30)
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(playout.concealed_frames(), 0);
        assert_eq!(playout.held_gaps(), 0);
    }

    #[test]
    fn giant_sequence_jump_concealment_is_capped() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut playout = AudioPlayout::new(8).unwrap();
        playout
            .push_packet(packet(1, encoded(&mut enc, 0)), 0)
            .unwrap();
        playout
            .push_packet(packet(100_000, encoded(&mut enc, 1)), 10)
            .unwrap();
        let frames = playout.tick(100).unwrap();
        // At most MAX_CONCEAL_FRAMES concealment frames plus the buffered packet.
        assert_eq!(frames.len(), MAX_CONCEAL_FRAMES as usize + 1);
        assert_eq!(playout.concealed_frames(), MAX_CONCEAL_FRAMES as u64);
        assert!(frames.iter().all(|f| f.len() == AUDIO_FRAME_SAMPLES));
    }

    #[test]
    fn stale_and_duplicate_packets_are_rejected_without_panic() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut playout = AudioPlayout::new(4).unwrap();
        playout
            .push_packet(packet(1, encoded(&mut enc, 0)), 0)
            .unwrap();
        // Seq 3 is held behind the missing seq 2; a duplicate of seq 3 is
        // detected while buffered, and a stale seq 1 is out of window.
        assert!(playout
            .push_packet(packet(3, encoded(&mut enc, 2)), 10)
            .unwrap()
            .is_empty());
        assert!(playout
            .push_packet(packet(3, encoded(&mut enc, 3)), 20)
            .unwrap()
            .is_empty());
        assert_eq!(playout.duplicate_packets(), 1);
        assert!(matches!(
            playout.push_packet(packet(1, encoded(&mut enc, 1)), 25),
            Err(AudioError::OutOfWindow { .. })
        ));
        // Seq 2 fills the gap and both remaining packets drain in order.
        let frames = playout
            .push_packet(packet(2, encoded(&mut enc, 1)), 30)
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(playout.concealed_frames(), 0);
    }

    #[test]
    fn malformed_opus_packet_is_concealed_not_fatal() {
        let mut playout = AudioPlayout::new(8).unwrap();
        // 0xFF is not a valid TOC/packet; decode must fail and fall back to
        // packet-loss concealment without panicking.
        let frames = playout.push_packet(packet(1, vec![0xFF]), 0).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), AUDIO_FRAME_SAMPLES);
        assert_eq!(playout.decode_errors(), 1);
        // Oversize packets are rejected before buffering.
        assert!(matches!(
            playout.push_packet(packet(2, vec![0u8; crate::MAX_OPUS_PACKET + 1]), 20),
            Err(AudioError::PacketTooLarge { .. })
        ));
        assert!(matches!(
            playout.push_packet(packet(3, Vec::new()), 40),
            Err(AudioError::EmptyPacket)
        ));
    }
}
