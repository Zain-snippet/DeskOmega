//! Simulated deterministic encoder for hardware-independent pipeline tests.

use crate::{Codec, EncodedFrame, EncoderError, RawFrame, VideoEncoder};

pub struct SimulatedEncoder {
    codec: Codec,
    frame_id: u32,
    keyframe_requested: bool,
    keyframe_interval: u32,
}

impl SimulatedEncoder {
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
            frame_id: 0,
            keyframe_requested: false,
            keyframe_interval: 30,
        }
    }

    pub fn with_keyframe_interval(codec: Codec, interval: u32) -> Self {
        Self {
            codec,
            frame_id: 0,
            keyframe_requested: false,
            keyframe_interval: interval.max(1),
        }
    }
}

impl VideoEncoder for SimulatedEncoder {
    fn codec(&self) -> Codec {
        self.codec
    }

    fn request_keyframe(&mut self) {
        self.keyframe_requested = true;
    }

    fn encode(
        &mut self,
        frame: &RawFrame,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, EncoderError> {
        self.frame_id = self.frame_id.wrapping_add(1);
        let is_keyframe = force_keyframe
            || self.keyframe_requested
            || self.frame_id == 1
            || self.frame_id.is_multiple_of(self.keyframe_interval);
        self.keyframe_requested = false;
        // Tiny deterministic synthetic payload (not a real codec bitstream).
        let mut data = Vec::with_capacity(16);
        data.extend_from_slice(&self.frame_id.to_le_bytes());
        data.extend_from_slice(&frame.width.to_le_bytes());
        data.extend_from_slice(&frame.height.to_le_bytes());
        data.extend_from_slice(&[u8::from(is_keyframe); 4]);
        Ok(EncodedFrame {
            codec: self.codec,
            frame_id: self.frame_id,
            is_keyframe,
            data,
            timestamp_us: frame.timestamp_us,
            width: frame.width,
            height: frame.height,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw(ts: u64) -> RawFrame {
        let width = 640u32;
        let height = 360u32;
        RawFrame::nv12(
            width,
            height,
            ts,
            vec![128u8; (width * height * 3 / 2) as usize],
        )
    }

    #[test]
    fn simulated_encoder_produces_keyframes_on_request() {
        let mut enc = SimulatedEncoder::new(Codec::Av1);
        let f1 = enc.encode(&raw(1), false).unwrap();
        assert!(f1.is_keyframe);
        let f2 = enc.encode(&raw(2), false).unwrap();
        assert!(!f2.is_keyframe);
        enc.request_keyframe();
        let f3 = enc.encode(&raw(3), false).unwrap();
        assert!(f3.is_keyframe);
        let f4 = enc.encode(&raw(4), true).unwrap();
        assert!(f4.is_keyframe);
        assert_eq!(f4.codec, Codec::Av1);
    }
}
