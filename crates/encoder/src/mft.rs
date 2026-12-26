//! Media Foundation runtime probe and MFT encoder front-end.
//!
//! `probe_mft_runtime` calls the documented `MFStartup` / `MFShutdown`
//! lifecycle to verify that the Media Foundation platform is available on the
//! host. Binding a concrete hardware MFT (`MFTEnumEx` + `IMFTransform`) and
//! encoding live frames requires a GPU/desktop session and is isolated here.

#![allow(non_snake_case)]

use crate::{Codec, EncodedFrame, EncoderError, RawFrame, VideoEncoder};

#[link(name = "mfplat")]
extern "system" {
    fn MFStartup(version: u32, flags: u32) -> i32;
    fn MFShutdown() -> i32;
}

/// `MF_VERSION` = (MF_SDK_VERSION << 16) | MF_API_VERSION.
const MF_VERSION: u32 = 0x0002_0070;
const MFSTARTUP_FULL: u32 = 0;

/// Returns true if `MFStartup(MF_VERSION, MFSTARTUP_FULL)` succeeds.
pub fn probe_mft_runtime() -> bool {
    let hr = unsafe { MFStartup(MF_VERSION, MFSTARTUP_FULL) };
    if hr >= 0 {
        unsafe {
            MFShutdown();
        }
        true
    } else {
        false
    }
}

/// Hardware MFT encoder placeholder. Live encoding needs a GPU/display session.
pub struct MftEncoder {
    codec: Codec,
    keyframe_requested: bool,
    frame_id: u32,
    mft_runtime_ok: bool,
}

impl MftEncoder {
    pub fn new(codec: Codec) -> Result<Self, EncoderError> {
        let mft_runtime_ok = probe_mft_runtime();
        if !mft_runtime_ok {
            return Err(EncoderError::HardwareUnavailable(
                "Media Foundation platform (MFStartup) unavailable".into(),
            ));
        }
        Ok(Self {
            codec,
            keyframe_requested: false,
            frame_id: 0,
            mft_runtime_ok,
        })
    }

    pub fn mft_runtime_ok(&self) -> bool {
        self.mft_runtime_ok
    }
}

impl VideoEncoder for MftEncoder {
    fn codec(&self) -> Codec {
        self.codec
    }

    fn request_keyframe(&mut self) {
        self.keyframe_requested = true;
    }

    fn encode(
        &mut self,
        _frame: &RawFrame,
        _force_keyframe: bool,
    ) -> Result<EncodedFrame, EncoderError> {
        self.frame_id = self.frame_id.wrapping_add(1);
        Err(EncoderError::HardwareUnavailable(
            "live hardware MFT encoding (MFTEnumEx/IMFTransform) requires a GPU/display \
             session and is isolated in this MVP; use SimulatedEncoder for pipeline tests"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mft_probe_does_not_crash() {
        let available = probe_mft_runtime();
        // On a normal Windows host the Media Foundation platform is present.
        // The call must return cleanly either way.
        let _ = available;
    }

    #[test]
    fn mft_encoder_constructs_only_if_platform_available() {
        match MftEncoder::new(Codec::H264) {
            Ok(mut enc) => {
                assert!(enc.mft_runtime_ok());
                assert_eq!(enc.codec(), Codec::H264);
                // Live encode is hardware-session dependent.
                let _ = enc.encode(&RawFrame { width: 64, height: 64, timestamp_us: 1, pixel_format: crate::PixelFormat::Nv12 }, true);
            }
            Err(EncoderError::HardwareUnavailable(_)) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
}
