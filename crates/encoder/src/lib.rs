//! Encoder trait, codec capability selection and errors.

pub mod aqc;
pub mod convert;
pub mod mft;
pub mod simulated;

pub use aqc::{AdaptiveQualityController, AqcConfig, AqcSample, QualitySettings};
pub use convert::{align16, align2, bgra_to_nv12, repack_nv12, Nv12Frame};
pub use mft::{
    probe_mft_codecs, probe_mft_runtime, MftCodecProbe, MftEncoder, MftEncoderOptions,
};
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

    /// Stable wire identifier used by `Message::VideoConfig`.
    pub const fn wire_id(self) -> u8 {
        match self {
            Codec::H264 => 1,
            Codec::Hevc => 2,
            Codec::Av1 => 3,
        }
    }

    /// Parse a `Message::VideoConfig` codec identifier.
    pub fn from_wire(id: u8) -> Option<Self> {
        match id {
            1 => Some(Codec::H264),
            2 => Some(Codec::Hevc),
            3 => Some(Codec::Av1),
            _ => None,
        }
    }
}

/// Pixel layout of an uncompressed input frame handed to the encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// Planar YUV 4:2:0 with interleaved U/V chroma (Y plane then UV plane).
    Nv12,
    /// Packed 32-bit BGRA8 (as produced by `capture` / DXGI).
    Bgra8,
}

/// An uncompressed source frame.
///
/// `data` contains the pixel buffer described by `pixel_format` and `stride`
/// (row stride in bytes; `0` means tightly packed for the format: `width * 4`
/// for `Bgra8`, `width` for `Nv12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub pixel_format: PixelFormat,
    pub stride: u32,
    pub data: Vec<u8>,
}

impl RawFrame {
    /// Build a tightly packed BGRA8 frame.
    pub fn bgra8(width: u32, height: u32, timestamp_us: u64, data: Vec<u8>) -> Self {
        Self {
            width,
            height,
            timestamp_us,
            pixel_format: PixelFormat::Bgra8,
            stride: width.saturating_mul(4),
            data,
        }
    }

    /// Build a tightly packed NV12 frame.
    pub fn nv12(width: u32, height: u32, timestamp_us: u64, data: Vec<u8>) -> Self {
        Self {
            width,
            height,
            timestamp_us,
            pixel_format: PixelFormat::Nv12,
            stride: width,
            data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
    pub codec: Codec,
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub data: Vec<u8>,
    pub timestamp_us: u64,
    /// Encoded picture width (16-pixel aligned for real MFT output).
    pub width: u32,
    /// Encoded picture height (16-pixel aligned for real MFT output).
    pub height: u32,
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
