//! Paced playback receiver that mixes up to two independent Opus streams
//! (system audio + microphone) into the single default render endpoint.
//!
//! Each incoming stream has its own jitter buffer/decoder so sequence numbers
//! stay independent. Decoded 20 ms frames are queued per stream and a 20 ms
//! tick pops at most one frame per active stream, sums them sample-by-sample
//! (clamped) and hands the result to the bounded [`AudioPlayer`] queue. This
//! keeps playback latency bounded and prevents bursty packet arrival (or
//! concealment after a loss) from flooding the render device.

use crate::{AudioError, AudioPacket, AudioPlayout, AUDIO_FRAME_SAMPLES};
use std::collections::VecDeque;

#[cfg(windows)]
use crate::AudioPlayer;

pub const RECEIVE_STREAMS: usize = 2;
/// Per-stream decoded frame backlog before the oldest frame is dropped.
const MAX_QUEUED_FRAMES: usize = 8;

pub struct AudioReceiver {
    playouts: [AudioPlayout; RECEIVE_STREAMS],
    queues: [VecDeque<Vec<i16>>; RECEIVE_STREAMS],
    #[cfg(windows)]
    player: Option<AudioPlayer>,
    frames_mixed: u64,
    frames_dropped: u64,
}

impl AudioReceiver {
    pub fn new() -> Result<Self, AudioError> {
        Ok(Self {
            playouts: [AudioPlayout::new(8)?, AudioPlayout::new(8)?],
            queues: [VecDeque::new(), VecDeque::new()],
            #[cfg(windows)]
            player: None,
            frames_mixed: 0,
            frames_dropped: 0,
        })
    }

    /// Lazily open the default render endpoint. Idempotent while running.
    #[cfg(windows)]
    pub fn ensure_playback(&mut self) -> Result<(), AudioError> {
        if self.player.is_some() {
            return Ok(());
        }
        let player = AudioPlayer::start()?;
        self.player = Some(player);
        Ok(())
    }

    /// Stop playback and discard all buffered audio.
    pub fn stop_playback(&mut self) {
        #[cfg(windows)]
        if let Some(player) = self.player.take() {
            player.stop();
        }
        self.clear();
    }

    pub fn clear(&mut self) {
        for stream in 0..RECEIVE_STREAMS {
            self.reset_stream(stream);
        }
    }

    /// Discard one stream's decoder/jitter state and queued frames (e.g. when
    /// that stream is toggled off so it never resumes with stale audio).
    pub fn reset_stream(&mut self, stream: usize) {
        if let Some(queue) = self.queues.get_mut(stream) {
            queue.clear();
        }
        if let Some(playout) = self.playouts.get_mut(stream) {
            if let Ok(fresh) = AudioPlayout::new(8) {
                *playout = fresh;
            }
        }
    }

    /// Insert one packet for `stream`, decoding everything now playable into
    /// that stream's queue. Frames are emitted to the device on the next tick.
    pub fn push_packet(
        &mut self,
        stream: usize,
        packet: AudioPacket,
        now_ms: u64,
    ) -> Result<usize, AudioError> {
        let playout = match self.playouts.get_mut(stream) {
            Some(p) => p,
            None => return Err(AudioError::EmptyPacket),
        };
        let frames = playout.push_packet(packet, now_ms)?;
        let count = frames.len();
        if let Some(queue) = self.queues.get_mut(stream) {
            for frame in frames {
                Self::enqueue(queue, frame, &mut self.frames_dropped);
            }
        }
        Ok(count)
    }

    fn enqueue(queue: &mut VecDeque<Vec<i16>>, frame: Vec<i16>, dropped: &mut u64) {
        if frame.len() != AUDIO_FRAME_SAMPLES {
            return;
        }
        if queue.len() >= MAX_QUEUED_FRAMES {
            queue.pop_front();
            *dropped += 1;
        }
        queue.push_back(frame);
    }

    /// Called on a 20 ms cadence: conceal stalled gaps in active streams, then
    /// mix and push at most one 20 ms frame. Returns the number of frames sent
    /// to the playback queue (0 or 1).
    pub fn tick(&mut self, now_ms: u64, active: [bool; RECEIVE_STREAMS]) -> usize {
        for (idx, &is_active) in active.iter().enumerate() {
            if !is_active {
                continue;
            }
            if let Ok(frames) = self.playouts[idx].tick(now_ms) {
                for frame in frames {
                    Self::enqueue(&mut self.queues[idx], frame, &mut self.frames_dropped);
                }
            }
        }
        let first = if active[0] {
            self.queues[0].pop_front()
        } else {
            None
        };
        let second = if active[1] {
            self.queues[1].pop_front()
        } else {
            None
        };
        let mixed = match (first, second) {
            (Some(a), Some(b)) => {
                let mut out = Vec::with_capacity(AUDIO_FRAME_SAMPLES);
                for i in 0..AUDIO_FRAME_SAMPLES {
                    let sum = a[i] as i32 + b[i] as i32;
                    out.push(sum.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
                }
                Some(out)
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(frame) = mixed else {
            return 0;
        };
        #[cfg(windows)]
        if let Some(player) = self.player.as_mut() {
            if player.try_push(frame) {
                self.frames_mixed += 1;
                return 1;
            }
            return 0;
        }
        0
    }

    pub fn buffered(&self, stream: usize) -> usize {
        self.queues.get(stream).map(|q| q.len()).unwrap_or(0)
    }

    pub fn frames_mixed(&self) -> u64 {
        self.frames_mixed
    }

    pub fn frames_dropped(&self) -> u64 {
        self.frames_dropped
    }

    pub fn decode_errors(&self) -> u64 {
        self.playouts.iter().map(|p| p.decode_errors()).sum()
    }

    pub fn concealed_frames(&self) -> u64 {
        self.playouts.iter().map(|p| p.concealed_frames()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AudioEncoder;

    fn encoded(enc: &mut AudioEncoder, phase: usize, amp: f32) -> Vec<u8> {
        let pcm: Vec<i16> = (0..AUDIO_FRAME_SAMPLES)
            .map(|i| {
                let t = (phase * AUDIO_FRAME_SAMPLES + i) as f32;
                ((t * 440.0 * 2.0 * core::f32::consts::PI / 48_000.0).sin() * amp) as i16
            })
            .collect();
        enc.encode(&pcm).unwrap()
    }

    #[test]
    fn mixes_two_streams_and_drops_stale_frames_on_reset() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut receiver = AudioReceiver::new().unwrap();
        // No render endpoint needed: push + tick without ensure_playback just
        // exercises decode/queue/mix logic (tick returns 0 without a player).
        for phase in 0..4 {
            let pkt = AudioPacket {
                seq: phase as u32,
                timestamp_us: phase as u64 * 20_000,
                opus: encoded(&mut enc, phase, 8_000.0),
            };
            receiver.push_packet(0, pkt, 0).unwrap();
            let pkt = AudioPacket {
                seq: phase as u32,
                timestamp_us: phase as u64 * 20_000,
                opus: encoded(&mut enc, phase, 4_000.0),
            };
            receiver.push_packet(1, pkt, 0).unwrap();
        }
        // 4 decoded frames queue on each stream.
        assert_eq!(receiver.buffered(0), 4);
        assert_eq!(receiver.buffered(1), 4);
        for _ in 0..4 {
            let _ = receiver.tick(100, [true, true]);
        }
        assert_eq!(receiver.buffered(0), 0);
        assert_eq!(receiver.buffered(1), 0);
        // Pushing while the stream is reset discards buffered frames.
        let pkt = AudioPacket {
            seq: 10,
            timestamp_us: 0,
            opus: encoded(&mut enc, 10, 8_000.0),
        };
        receiver.push_packet(0, pkt, 0).unwrap();
        receiver.reset_stream(0);
        assert_eq!(receiver.buffered(0), 0);
    }
}
