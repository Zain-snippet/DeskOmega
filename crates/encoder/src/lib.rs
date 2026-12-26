//! Encoder trait, codec capability selection and errors.

pub mod aqc;
pub mod mft;
pub mod simulated;

pub use aqc::{AdaptiveQualityController, AqcConfig, AqcSample, QualitySettings};
pub use mft::{probe_mft_runtime, MftEncoder};
pub use simulated::SimulatedEncoder;

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    Av1,
    Hevc,
    H264,
}

impl Codec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Codec::Av1 => "AV1",
            Codec::Hevc => "HEVC",
            Codec::H264 => "H.264",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Nv12,
    Bgra8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub pixel_format: PixelFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
    pub codec: Codec,
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub data: Vec<u8>,
    pub timestamp_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncoderError {
    Unsupported(String),
    HardwareUnavailable(String),
    Config(String),
}

impl fmt::Display for EncoderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncoderError::Unsupported(s) => write!(f, "codec unsupported: {s}"),
            EncoderError::HardwareUnavailable(s) => write!(f, "encoder hardware unavailable: {s}"),
            EncoderError::Config(s) => write!(f, "encoder config error: {s}"),
        }
    }
}

impl std::error::Error for EncoderError {}

/// Hardware/software video encoder abstraction.
pub trait VideoEncoder {
    fn codec(&self) -> Codec;

    /// Request that the next encoded frame be a keyframe.
    fn request_keyframe(&mut self);

    fn encode(
        &mut self,
        frame: &RawFrame,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, EncoderError>;

    /// Convenience alias required by the plan: force a keyframe on loss.
    fn force_keyframe(&mut self) {
        self.request_keyframe();
    }
}

/// Runtime codec capability flags and the selection order AV1 -> HEVC -> H.264.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EncoderCapabilities {
    pub av1: bool,
    pub hevc: bool,
    pub h264: bool,
}

impl EncoderCapabilities {
    pub const fn all() -> Self {
        Self {
            av1: true,
            hevc: true,
            h264: true,
        }
    }

    pub fn select(&self) -> Option<Codec> {
        if self.av1 {
            Some(Codec::Av1)
        } else if self.hevc {
            Some(Codec::Hevc)
        } else if self.h264 {
            Some(Codec::H264)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_selection_order() {
        assert_eq!(EncoderCapabilities::all().select(), Some(Codec::Av1));
        assert_eq!(
            EncoderCapabilities {
                av1: false,
                hevc: true,
                h264: true
            }
            .select(),
            Some(Codec::Hevc)
        );
        assert_eq!(
            EncoderCapabilities {
                av1: false,
                hevc: false,
                h264: true
            }
            .select(),
            Some(Codec::H264)
        );
        assert_eq!(EncoderCapabilities::default().select(), None);
    }
}
