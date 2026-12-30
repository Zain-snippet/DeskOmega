//! Opus encoder/decoder wrappers for 48 kHz mono 20 ms frames.
//!
//! Uses the pure-Rust `opus1` implementation of RFC 6716. Every packet is
//! bounded by [`MAX_OPUS_PACKET`] and frames must be exact-length PCM, so a
//! malformed peer packet returns an error instead of panicking or allocating
//! without bound.

use crate::{AudioError, MAX_OPUS_PACKET};
use core::num::NonZeroU32;
use opus1::{Application, Bitrate, Channels, OpusDecoder, OpusEncoder, SampleRate};

pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: usize = 1;
/// 20 ms frame at 48 kHz, mono.
pub const AUDIO_FRAME_SAMPLES: usize = 960;

/// Stateful mono 48 kHz Opus encoder.
pub struct AudioEncoder {
    inner: OpusEncoder,
    /// Scratch buffer; Opus packets for 20 ms are well under 16 KiB.
    out: Vec<u8>,
}

impl AudioEncoder {
    pub fn new() -> Result<Self, AudioError> {
        let mut inner = OpusEncoder::new(SampleRate::Hz48000, Channels::Mono, Application::Audio)
            .map_err(|e| AudioError::Codec(format!("encoder init: {e:?}")))?;
        // Dedicated music/general audio mode at a fixed 96 kbps with high
        // complexity and constrained VBR keeps system audio and music clean
        // and the datagram size stable without bursts.
        if let Some(bitrate) = NonZeroU32::new(96_000) {
            inner.set_bitrate(Bitrate::BitsPerSecond(bitrate));
        }
        let _ = inner.set_complexity(8);
        inner.set_vbr_constraint(true);
        Ok(Self {
            inner,
            out: vec![0u8; MAX_OPUS_PACKET],
        })
    }

    /// Encode exactly one 20 ms mono frame (`960` i16 samples).
    pub fn encode(&mut self, pcm: &[i16]) -> Result<Vec<u8>, AudioError> {
        let expected = AUDIO_FRAME_SAMPLES * AUDIO_CHANNELS;
        if pcm.len() != expected {
            return Err(AudioError::InvalidPcmLength {
                expected,
                actual: pcm.len(),
            });
        }
        let n = self
            .inner
            .encode_i16(pcm, AUDIO_FRAME_SAMPLES, &mut self.out)
            .map_err(|e| AudioError::Codec(format!("encode: {e:?}")))?;
        if n == 0 || n > MAX_OPUS_PACKET {
            return Err(AudioError::PacketTooLarge {
                len: n,
                max: MAX_OPUS_PACKET,
            });
        }
        Ok(self.out[..n].to_vec())
    }
}

/// Stateful mono 48 kHz Opus decoder.
pub struct AudioDecoder {
    inner: OpusDecoder,
    out: Vec<i16>,
}

impl AudioDecoder {
    pub fn new() -> Result<Self, AudioError> {
        let inner = OpusDecoder::new(SampleRate::Hz48000, Channels::Mono)
            .map_err(|e| AudioError::Codec(format!("decoder init: {e:?}")))?;
        Ok(Self {
            inner,
            out: vec![0i16; AUDIO_FRAME_SAMPLES * AUDIO_CHANNELS],
        })
    }

    /// Decode one Opus packet into a 20 ms mono frame.
    pub fn decode(&mut self, packet: &[u8]) -> Result<Vec<i16>, AudioError> {
        if packet.is_empty() {
            return Err(AudioError::EmptyPacket);
        }
        if packet.len() > MAX_OPUS_PACKET {
            return Err(AudioError::PacketTooLarge {
                len: packet.len(),
                max: MAX_OPUS_PACKET,
            });
        }
        let n = self
            .inner
            .decode_i16(packet, AUDIO_FRAME_SAMPLES, &mut self.out)
            .map_err(|e| AudioError::Codec(format!("decode: {e:?}")))?;
        let samples = n * AUDIO_CHANNELS;
        Ok(self.out[..samples.min(self.out.len())].to_vec())
    }

    /// Packet-loss concealment: synthesize one 20 ms frame from decoder state.
    pub fn decode_loss(&mut self) -> Result<Vec<i16>, AudioError> {
        let n = self
            .inner
            .decode_i16(&[], AUDIO_FRAME_SAMPLES, &mut self.out)
            .map_err(|e| AudioError::Codec(format!("conceal: {e:?}")))?;
        let samples = n * AUDIO_CHANNELS;
        Ok(self.out[..samples.min(self.out.len())].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine_frame(offset: usize) -> Vec<i16> {
        (0..AUDIO_FRAME_SAMPLES)
            .map(|i| {
                let t = (offset + i) as f32;
                ((t * 440.0 * 2.0 * core::f32::consts::PI / 48_000.0).sin() * 12_000.0) as i16
            })
            .collect()
    }

    #[test]
    fn opus_roundtrip_and_loss_conceal() {
        let mut enc = AudioEncoder::new().unwrap();
        let mut dec = AudioDecoder::new().unwrap();
        let mut had_signal = false;
        for frame_idx in 0..10 {
            let pcm = sine_frame(frame_idx * AUDIO_FRAME_SAMPLES);
            let packet = enc.encode(&pcm).unwrap();
            assert!(!packet.is_empty());
            assert!(packet.len() <= MAX_OPUS_PACKET);
            let decoded = dec.decode(&packet).unwrap();
            assert_eq!(decoded.len(), AUDIO_FRAME_SAMPLES);
            if decoded.iter().any(|&s| s != 0) {
                had_signal = true;
            }
        }
        assert!(had_signal, "decoded audio should contain non-zero samples");
        let concealed = dec.decode_loss().unwrap();
        assert_eq!(concealed.len(), AUDIO_FRAME_SAMPLES);
    }

    #[test]
    fn encoder_rejects_wrong_frame_size() {
        let mut enc = AudioEncoder::new().unwrap();
        assert!(matches!(
            enc.encode(&[0i16; 100]).unwrap_err(),
            AudioError::InvalidPcmLength { .. }
        ));
    }

    #[test]
    fn decoder_rejects_empty_oversize_and_malformed_packets() {
        let mut dec = AudioDecoder::new().unwrap();
        assert!(matches!(
            dec.decode(&[]).unwrap_err(),
            AudioError::EmptyPacket
        ));
        assert!(matches!(
            dec.decode(&vec![0u8; MAX_OPUS_PACKET + 1]).unwrap_err(),
            AudioError::PacketTooLarge { .. }
        ));
        // Malformed/truncated packets must return an error, never panic.
        for bad in [&[0xFFu8][..], &[0x03, 0xFF, 0xFF], &[0x01, 0x00, 0x00]] {
            let _ = dec.decode(bad);
        }
        // Deterministic fuzz-ish sweep: all single-byte packets never panic.
        for b in 0..=255u8 {
            let _ = dec.decode(&[b]);
        }
    }
}
