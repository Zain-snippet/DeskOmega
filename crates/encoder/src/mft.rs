//! Media Foundation MFT encoder: hardware-first (AV1 → HEVC → H.264) with
//! software MFT fallback.
//!
//! Pipeline per frame:
//!   `RawFrame` (BGRA8 or NV12) → padded tightly-packed NV12 → `IMFSample`
//!   → `IMFTransform::ProcessInput` → `ProcessOutput` → ANNEX-B/OBU bitstream
//!   → `EncodedFrame` (keyframe flag from `MFSampleExtension_CleanPoint`).
//!
//! Both synchronous and asynchronous MFTs are supported. Hardware encoders on
//! Windows are commonly asynchronous MFTs: they must be unlocked with
//! `MF_TRANSFORM_ASYNC_UNLOCK` and driven by `IMFMediaEventGenerator` events
//! (`METransformNeedInput`, `METransformHaveOutput`, `METransformDrainComplete`).
//! Rate control / low-latency / force-keyframe are configured through
//! `ICodecAPI` when the MFT supports them.
//!
//! Any failing Media Foundation call surfaces the exact HRESULT and a source
//! marker in the error text; no mock/no-op backend replaces a failing call.

use crate::convert::{align16, bgra_to_nv12, repack_nv12};
use crate::{Codec, EncodedFrame, EncoderError, PixelFormat, RawFrame, VideoEncoder};
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use windows::core::{Interface, GUID, HRESULT};
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::Media::MediaFoundation::{
    eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Main, eAVEncH265VProfile_Main_420_8,
    CODECAPI_AVEncCommonLowLatency, CODECAPI_AVEncCommonMeanBitRate,
    CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncMPVDefaultBPictureCount,
    CODECAPI_AVEncMPVGOPSize, CODECAPI_AVEncVideoForceKeyFrame, ICodecAPI, IMFActivate,
    IMFAttributes, IMFMediaBuffer, IMFMediaEventGenerator, IMFMediaType, IMFSample, IMFTransform,
    MEError, METransformDrainComplete, METransformHaveOutput, METransformNeedInput,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video,
    MFSampleExtension_CleanPoint, MFShutdown, MFStartup, MFTEnumEx,
    MFT_ENUM_HARDWARE_URL_Attribute, MFT_FRIENDLY_NAME_Attribute, MFVideoFormat_ARGB32,
    MFVideoFormat_AV1, MFVideoFormat_H264, MFVideoFormat_HEVC, MFVideoFormat_NV12,
    MFVideoFormat_RGB32, MFVideoFormat_YUY2, MFVideoInterlace_Progressive, MFSTARTUP_FULL,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_LOCALMFT, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
    MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT,
    MF_E_NOTACCEPTING, MF_E_NO_EVENTS_AVAILABLE, MF_E_NO_MORE_TYPES,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY,
    MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG2_PROFILE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC,
    MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::{VARIANT, VT_BOOL, VT_UI4};

const MAX_DIMENSION: u32 = 16_384;
const ASYNC_TIMEOUT_MS: u64 = 2_000;
const MAX_OUTPUT_ITERATIONS: u32 = 64;

fn hr_hex(hr: HRESULT) -> String {
    format!("0x{:08X}", hr.0 as u32)
}

fn debug_enabled() -> bool {
    std::env::var_os("DESKOMEGA_MFT_DEBUG").is_some()
}

fn e_hex(e: &windows::core::Error) -> String {
    hr_hex(e.code())
}

/// Per-thread COM initialization (MTA), released automatically at thread exit.
struct ComGuard {
    owned: bool,
}

impl ComGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self { owned: hr.0 >= 0 }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.owned {
            unsafe { CoUninitialize() };
        }
    }
}

thread_local! {
    static COM_GUARD: ComGuard = ComGuard::init();
}

fn ensure_com() {
    COM_GUARD.with(|_| ());
}

/// Balanced `MFStartup` / `MFShutdown` platform lifetime guard.
struct MfPlatform;

impl MfPlatform {
    fn new() -> Result<Self, EncoderError> {
        ensure_com();
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_FULL) }.map_err(|e| {
            EncoderError::HardwareUnavailable(format!(
                "MFStartup(MF_VERSION={:#x}) failed hr={} at crates/encoder/src/mft.rs::MfPlatform::new",
                MF_VERSION,
                e_hex(&e)
            ))
        })?;
        Ok(Self)
    }
}

impl Drop for MfPlatform {
    fn drop(&mut self) {
        let _ = unsafe { MFShutdown() };
    }
}

/// Returns true if `MFStartup(MF_VERSION, MFSTARTUP_FULL)` succeeds.
pub fn probe_mft_runtime() -> bool {
    MfPlatform::new().is_ok()
}

fn codec_subtype(codec: Codec) -> GUID {
    match codec {
        Codec::Av1 => MFVideoFormat_AV1,
        Codec::Hevc => MFVideoFormat_HEVC,
        Codec::H264 => MFVideoFormat_H264,
    }
}

fn guid_name(g: &GUID) -> String {
    if *g == MFVideoFormat_NV12 {
        "NV12".into()
    } else if *g == MFVideoFormat_RGB32 {
        "RGB32".into()
    } else if *g == MFVideoFormat_ARGB32 {
        "ARGB32".into()
    } else if *g == MFVideoFormat_YUY2 {
        "YUY2".into()
    } else if *g == MFVideoFormat_H264 {
        "H.264".into()
    } else if *g == MFVideoFormat_HEVC {
        "HEVC".into()
    } else if *g == MFVideoFormat_AV1 {
        "AV1".into()
    } else {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7]
        )
    }
}

fn friendly_name(activate: &IMFActivate) -> String {
    let mut buf = [0u16; 256];
    match unsafe {
        activate.GetString(
            &MFT_FRIENDLY_NAME_Attribute as *const GUID,
            &mut buf[..],
            None,
        )
    } {
        Ok(()) => {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let s = String::from_utf16_lossy(&buf[..len]);
            if s.is_empty() {
                "<unnamed MFT>".into()
            } else {
                s
            }
        }
        Err(_) => "<unnamed MFT>".into(),
    }
}

fn activate_is_hardware(activate: &IMFActivate) -> bool {
    let mut buf = [0u16; 8];
    unsafe {
        activate.GetString(
            &MFT_ENUM_HARDWARE_URL_Attribute as *const GUID,
            &mut buf[..],
            None,
        )
    }
    .is_ok()
}

fn enum_mfts(codec: Codec, hardware: bool) -> Result<Vec<IMFActivate>, EncoderError> {
    ensure_com();
    let input = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: MFVideoFormat_NV12,
    };
    let output = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: codec_subtype(codec),
    };
    let flags = if hardware {
        MFT_ENUM_FLAG(MFT_ENUM_FLAG_HARDWARE.0 | MFT_ENUM_FLAG_SORTANDFILTER.0)
    } else {
        MFT_ENUM_FLAG(
            MFT_ENUM_FLAG_SYNCMFT.0
                | MFT_ENUM_FLAG_ASYNCMFT.0
                | MFT_ENUM_FLAG_LOCALMFT.0
                | MFT_ENUM_FLAG_SORTANDFILTER.0,
        )
    };
    let mut ptr: *mut Option<IMFActivate> = core::ptr::null_mut();
    let mut count: u32 = 0;
    unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            flags,
            Some(&input as *const MFT_REGISTER_TYPE_INFO),
            Some(&output as *const MFT_REGISTER_TYPE_INFO),
            &mut ptr,
            &mut count,
        )
    }
    .map_err(|e| {
        EncoderError::HardwareUnavailable(format!(
            "MFTEnumEx(codec={}, hardware={hardware}) failed hr={} at crates/encoder/src/mft.rs::enum_mfts",
            codec.as_str(),
            e_hex(&e)
        ))
    })?;

    let mut out = Vec::with_capacity(count as usize);
    if !ptr.is_null() {
        for i in 0..count as usize {
            // Move ownership of each interface pointer out of the CoTaskMem array.
            let item = unsafe { ptr.add(i).read() };
            if let Some(act) = item {
                if hardware || !activate_is_hardware(&act) {
                    out.push(act);
                }
            }
        }
        unsafe { CoTaskMemFree(Some(ptr as *const c_void)) };
    }
    Ok(out)
}

/// Diagnostic result of enumerating registered encoder MFTs per codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftCodecProbe {
    pub codec: Codec,
    pub hardware_mfts: Vec<String>,
    pub software_mfts: Vec<String>,
}

/// Enumerate registered hardware and software encoder MFTs for AV1/HEVC/H.264.
pub fn probe_mft_codecs() -> Vec<MftCodecProbe> {
    let mut probes = Vec::new();
    for codec in [Codec::Av1, Codec::Hevc, Codec::H264] {
        let collect = |hardware: bool| -> Vec<String> {
            enum_mfts(codec, hardware)
                .map(|list| {
                    list.iter()
                        .map(|act| {
                            let name = friendly_name(act);
                            let _ = unsafe { act.ShutdownObject() };
                            name
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let hardware_mfts = collect(true);
        let software_mfts = collect(false);
        probes.push(MftCodecProbe {
            codec,
            hardware_mfts,
            software_mfts,
        });
    }
    probes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MftEncoderOptions {
    pub fps: u32,
    pub bitrate_bps: u32,
    pub prefer_hardware: bool,
}

impl Default for MftEncoderOptions {
    fn default() -> Self {
        Self {
            fps: 30,
            // 12 Mbps CBR keeps 1080p desktop text sharp over LAN/VPN.
            bitrate_bps: 12_000_000,
            prefer_hardware: true,
        }
    }
}

struct Activated {
    transform: IMFTransform,
    generator: Option<IMFMediaEventGenerator>,
    codec_api: Option<ICodecAPI>,
    is_async: bool,
    force_keyframe_supported: bool,
}

fn activate_transform(activate: &IMFActivate) -> Result<Activated, EncoderError> {
    let transform: IMFTransform = unsafe { activate.ActivateObject() }.map_err(|e| {
        EncoderError::HardwareUnavailable(format!(
            "IMFActivate::ActivateObject(IMFTransform) failed hr={} at crates/encoder/src/mft.rs::activate_transform",
            e_hex(&e)
        ))
    })?;
    let attrs: IMFAttributes = unsafe { transform.GetAttributes() }.map_err(|e| {
        EncoderError::HardwareUnavailable(format!(
            "IMFTransform::GetAttributes failed hr={} at crates/encoder/src/mft.rs::activate_transform",
            e_hex(&e)
        ))
    })?;
    let is_async = unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC as *const GUID) }
        .map(|v| v != 0)
        .unwrap_or(false);
    if is_async {
        unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK as *const GUID, 1) }.map_err(|e| {
            EncoderError::HardwareUnavailable(format!(
                "setting MF_TRANSFORM_ASYNC_UNLOCK on async MFT failed hr={} at crates/encoder/src/mft.rs::activate_transform",
                e_hex(&e)
            ))
        })?;
    }
    // Best-effort low-latency hint; not all MFTs expose/allow it.
    let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY as *const GUID, 1) };
    if debug_enabled() {
        let d3d11_aware = unsafe {
            attrs.GetUINT32(
                &windows::Win32::Media::MediaFoundation::MF_SA_D3D11_AWARE as *const GUID,
            )
        }
        .unwrap_or(0);
        let d3d_aware = unsafe {
            attrs.GetUINT32(&windows::Win32::Media::MediaFoundation::MF_SA_D3D_AWARE as *const GUID)
        }
        .unwrap_or(0);
        eprintln!(
            "[mft-debug] activated attrs: async={is_async} d3d11_aware={d3d11_aware} d3d_aware={d3d_aware}"
        );
    }
    let generator = if is_async {
        Some(transform.cast::<IMFMediaEventGenerator>().map_err(|e| {
            EncoderError::HardwareUnavailable(format!(
                "async MFT does not expose IMFMediaEventGenerator hr={} at crates/encoder/src/mft.rs::activate_transform",
                e_hex(&e)
            ))
        })?)
    } else {
        None
    };
    let codec_api = transform.cast::<ICodecAPI>().ok();
    let force_keyframe_supported = codec_api
        .as_ref()
        .map(|api| codec_api_supported(api, &CODECAPI_AVEncVideoForceKeyFrame))
        .unwrap_or(false);
    Ok(Activated {
        transform,
        generator,
        codec_api,
        is_async,
        force_keyframe_supported,
    })
}

fn activate_first(
    codec: Codec,
    hardware: bool,
) -> Result<(IMFActivate, String, Activated), EncoderError> {
    let activates = enum_mfts(codec, hardware)?;
    if activates.is_empty() {
        return Err(EncoderError::Unsupported(format!(
            "no {kind} MFT encoder registered for {codec} (NV12 input) at crates/encoder/src/mft.rs::activate_first",
            kind = if hardware { "hardware" } else { "software" },
            codec = codec.as_str()
        )));
    }
    let mut errors = Vec::new();
    for act in activates {
        let name = friendly_name(&act);
        match activate_transform(&act) {
            Ok(activated) => return Ok((act, name, activated)),
            Err(e) => {
                let _ = unsafe { act.ShutdownObject() };
                errors.push(format!("{name}: {e}"));
            }
        }
    }
    Err(EncoderError::HardwareUnavailable(format!(
        "all {} MFT candidates for {} failed activation: {} at crates/encoder/src/mft.rs::activate_first",
        if hardware { "hardware" } else { "software" },
        codec.as_str(),
        errors.join(" | ")
    )))
}

fn variant_u32(value: u32) -> VARIANT {
    let mut var = VARIANT::default();
    unsafe {
        (*var.Anonymous.Anonymous).vt = VT_UI4;
        (*var.Anonymous.Anonymous).Anonymous.ulVal = value;
    }
    var
}

fn variant_bool(value: bool) -> VARIANT {
    let mut var = VARIANT::default();
    unsafe {
        (*var.Anonymous.Anonymous).vt = VT_BOOL;
        (*var.Anonymous.Anonymous).Anonymous.boolVal = if value {
            VARIANT_TRUE
        } else {
            windows::Win32::Foundation::VARIANT_FALSE
        };
    }
    var
}

fn codec_api_supported(api: &ICodecAPI, key: &GUID) -> bool {
    unsafe { api.IsSupported(key as *const GUID) }.is_ok()
}

fn codec_api_set_u32(api: &ICodecAPI, key: &GUID, value: u32) -> bool {
    if !codec_api_supported(api, key) {
        return false;
    }
    let var = variant_u32(value);
    unsafe { api.SetValue(key as *const GUID, &var as *const VARIANT) }.is_ok()
}

fn codec_api_set_bool(api: &ICodecAPI, key: &GUID, value: bool) -> bool {
    if !codec_api_supported(api, key) {
        return false;
    }
    let var = variant_bool(value);
    unsafe { api.SetValue(key as *const GUID, &var as *const VARIANT) }.is_ok()
}

fn make_video_type(
    subtype: GUID,
    width: u32,
    height: u32,
    fps: u32,
    bitrate: Option<u32>,
) -> Result<IMFMediaType, EncoderError> {
    let mt = unsafe { MFCreateMediaType() }.map_err(|e| {
        EncoderError::HardwareUnavailable(format!(
            "MFCreateMediaType failed hr={} at crates/encoder/src/mft.rs::make_video_type",
            e_hex(&e)
        ))
    })?;
    let set = |res: windows::core::Result<()>, what: &str| -> Result<(), EncoderError> {
        res.map_err(|e| {
            EncoderError::Config(format!(
                "IMFMediaType::{what} failed hr={} at crates/encoder/src/mft.rs::make_video_type",
                e_hex(&e)
            ))
        })
    };
    set(
        unsafe { mt.SetGUID(&MF_MT_MAJOR_TYPE as *const GUID, &MFMediaType_Video) },
        "SetGUID(MAJOR_TYPE)",
    )?;
    set(
        unsafe { mt.SetGUID(&MF_MT_SUBTYPE as *const GUID, &subtype) },
        "SetGUID(SUBTYPE)",
    )?;
    set(
        unsafe {
            mt.SetUINT64(
                &MF_MT_FRAME_SIZE as *const GUID,
                ((width as u64) << 32) | height as u64,
            )
        },
        "SetUINT64(FRAME_SIZE)",
    )?;
    set(
        unsafe {
            mt.SetUINT64(
                &MF_MT_FRAME_RATE as *const GUID,
                ((fps as u64) << 32) | 1u64,
            )
        },
        "SetUINT64(FRAME_RATE)",
    )?;
    set(
        unsafe {
            mt.SetUINT64(
                &MF_MT_PIXEL_ASPECT_RATIO as *const GUID,
                (1u64 << 32) | 1u64,
            )
        },
        "SetUINT64(PIXEL_ASPECT_RATIO)",
    )?;
    set(
        unsafe {
            mt.SetUINT32(
                &MF_MT_INTERLACE_MODE as *const GUID,
                MFVideoInterlace_Progressive.0 as u32,
            )
        },
        "SetUINT32(INTERLACE_MODE)",
    )?;
    if let Some(br) = bitrate {
        set(
            unsafe { mt.SetUINT32(&MF_MT_AVG_BITRATE as *const GUID, br) },
            "SetUINT32(AVG_BITRATE)",
        )?;
    }
    Ok(mt)
}

fn apply_type_attrs(mt: &IMFMediaType, width: u32, height: u32, fps: u32, bitrate: Option<u32>) {
    let _ = unsafe {
        mt.SetUINT64(
            &MF_MT_FRAME_SIZE as *const GUID,
            ((width as u64) << 32) | height as u64,
        )
    };
    let _ = unsafe {
        mt.SetUINT64(
            &MF_MT_FRAME_RATE as *const GUID,
            ((fps as u64) << 32) | 1u64,
        )
    };
    let _ = unsafe {
        mt.SetUINT64(
            &MF_MT_PIXEL_ASPECT_RATIO as *const GUID,
            (1u64 << 32) | 1u64,
        )
    };
    let _ = unsafe {
        mt.SetUINT32(
            &MF_MT_INTERLACE_MODE as *const GUID,
            MFVideoInterlace_Progressive.0 as u32,
        )
    };
    if let Some(br) = bitrate {
        let _ = unsafe { mt.SetUINT32(&MF_MT_AVG_BITRATE as *const GUID, br) };
    }
}

/// Live Media Foundation MFT encoder (hardware first, software fallback).
pub struct MftEncoder {
    codec: Codec,
    options: MftEncoderOptions,
    hardware_filter: bool,
    is_hardware: bool,
    mft_name: String,
    platform: MfPlatform,
    activate: Option<IMFActivate>,
    transform: Option<IMFTransform>,
    generator: Option<IMFMediaEventGenerator>,
    codec_api: Option<ICodecAPI>,
    is_async: bool,
    configured: bool,
    width: u32,
    height: u32,
    output_provides_samples: bool,
    output_buffer_size: u32,
    force_keyframe_supported: bool,
    keyframe_requested: bool,
    frame_id: u32,
    pending_inputs: VecDeque<PendingInput>,
    ready_outputs: VecDeque<EncodedFrame>,
}

struct PendingInput {
    sample: IMFSample,
    force_key: bool,
}

impl MftEncoder {
    /// Create an encoder for `codec`, preferring a hardware MFT and falling
    /// back to a software MFT when no hardware encoder succeeds.
    pub fn new(codec: Codec) -> Result<Self, EncoderError> {
        Self::new_with_options(codec, MftEncoderOptions::default())
    }

    pub fn new_with_options(
        codec: Codec,
        options: MftEncoderOptions,
    ) -> Result<Self, EncoderError> {
        if options.fps == 0 || options.bitrate_bps == 0 {
            return Err(EncoderError::Config(
                "fps and bitrate_bps must be non-zero at crates/encoder/src/mft.rs::new_with_options"
                    .into(),
            ));
        }
        if options.prefer_hardware {
            match Self::new_filtered(codec, true, options) {
                Ok(enc) => return Ok(enc),
                Err(hw_err) => match Self::new_filtered(codec, false, options) {
                    Ok(enc) => return Ok(enc),
                    Err(sw_err) => {
                        return Err(EncoderError::HardwareUnavailable(format!(
                            "no usable {codec} MFT encoder: hardware: {hw_err}; software: {sw_err}",
                            codec = codec.as_str()
                        )))
                    }
                },
            }
        }
        Self::new_filtered(codec, false, options)
    }

    /// Create an encoder restricted to hardware MFTs.
    pub fn new_hardware(codec: Codec) -> Result<Self, EncoderError> {
        Self::new_filtered(codec, true, MftEncoderOptions::default())
    }

    /// Create an encoder restricted to software (non-hardware) MFTs.
    pub fn new_software(codec: Codec) -> Result<Self, EncoderError> {
        Self::new_filtered(codec, false, MftEncoderOptions::default())
    }

    /// Select the best available encoder in blueprint priority order:
    /// hardware AV1 → HEVC → H.264, then software AV1 → HEVC → H.264.
    pub fn select_best() -> Result<Self, EncoderError> {
        let options = MftEncoderOptions::default();
        let mut errors = Vec::new();
        for hardware in [true, false] {
            for codec in [Codec::Av1, Codec::Hevc, Codec::H264] {
                match Self::new_filtered(codec, hardware, options) {
                    Ok(enc) => return Ok(enc),
                    Err(e) => errors.push(format!(
                        "{}{}: {e}",
                        codec.as_str(),
                        if hardware { " (hw)" } else { " (sw)" }
                    )),
                }
            }
        }
        Err(EncoderError::Unsupported(format!(
            "no MFT encoder available: {}",
            errors.join(" | ")
        )))
    }

    fn new_filtered(
        codec: Codec,
        hardware: bool,
        options: MftEncoderOptions,
    ) -> Result<Self, EncoderError> {
        let platform = MfPlatform::new()?;
        let (activate, mft_name, activated) = activate_first(codec, hardware)?;
        Ok(Self {
            codec,
            options,
            hardware_filter: hardware,
            is_hardware: hardware,
            mft_name,
            platform,
            activate: Some(activate),
            transform: Some(activated.transform),
            generator: activated.generator,
            codec_api: activated.codec_api,
            is_async: activated.is_async,
            configured: false,
            width: 0,
            height: 0,
            output_provides_samples: false,
            output_buffer_size: 0,
            force_keyframe_supported: activated.force_keyframe_supported,
            keyframe_requested: false,
            frame_id: 0,
            pending_inputs: VecDeque::new(),
            ready_outputs: VecDeque::new(),
        })
    }

    pub fn mft_runtime_ok(&self) -> bool {
        let _ = &self.platform;
        true
    }

    pub fn mft_name(&self) -> &str {
        &self.mft_name
    }

    pub fn is_hardware(&self) -> bool {
        self.is_hardware
    }

    pub fn is_async(&self) -> bool {
        self.is_async
    }

    pub fn force_keyframe_supported(&self) -> bool {
        self.force_keyframe_supported
    }

    /// Dimensions (16-pixel padded) of the configured encoder media types.
    pub fn configured_dimensions(&self) -> Option<(u32, u32)> {
        if self.configured {
            Some((self.width, self.height))
        } else {
            None
        }
    }

    /// Update the target bitrate. Takes effect on the next configuration
    /// (initial or resolution-change rebuild); applies immediately through
    /// `ICodecAPI` when already configured.
    pub fn set_bitrate(&mut self, bitrate_bps: u32) {
        self.options.bitrate_bps = bitrate_bps.max(1);
        if self.configured {
            if let Some(api) = &self.codec_api {
                let _ = codec_api_set_u32(
                    api,
                    &CODECAPI_AVEncCommonMeanBitRate,
                    self.options.bitrate_bps,
                );
            }
        }
    }

    pub fn set_fps(&mut self, fps: u32) {
        if fps > 0 {
            self.options.fps = fps;
        }
    }

    pub fn bitrate_bps(&self) -> u32 {
        self.options.bitrate_bps
    }

    pub fn fps(&self) -> u32 {
        self.options.fps
    }

    fn hw_err(&self, call: &str, hr: HRESULT) -> EncoderError {
        EncoderError::HardwareUnavailable(format!(
            "MFT '{}' ({}): {call} failed hr={} at crates/encoder/src/mft.rs",
            self.mft_name,
            self.codec.as_str(),
            hr_hex(hr)
        ))
    }

    fn configure_media_types(&mut self, width: u32, height: u32) -> Result<(), EncoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            EncoderError::Config(
                "MFT transform not activated at crates/encoder/src/mft.rs::configure_media_types"
                    .into(),
            )
        })?;
        let subtype = codec_subtype(self.codec);
        let fps = self.options.fps.max(1);
        let bitrate = self.options.bitrate_bps.max(100_000);

        // ---- Output type ----
        let out_type = make_video_type(subtype, width, height, fps, Some(bitrate))?;
        if self.codec == Codec::H264 {
            let _ = unsafe {
                out_type.SetUINT32(
                    &MF_MT_MPEG2_PROFILE as *const GUID,
                    eAVEncH264VProfile_Main.0 as u32,
                )
            };
        } else if self.codec == Codec::Hevc {
            let _ = unsafe {
                out_type.SetUINT32(
                    &MF_MT_MPEG2_PROFILE as *const GUID,
                    eAVEncH265VProfile_Main_420_8.0 as u32,
                )
            };
        }
        let mut last_out_err: Option<HRESULT> = None;
        let mut out_ok = false;
        match unsafe { transform.SetOutputType(0, &out_type, 0) } {
            Ok(()) => out_ok = true,
            Err(e) => last_out_err = Some(e.code()),
        }
        if !out_ok {
            // Try the MFT's own advertised output types, modifying the
            // matching one with our frame size / rate / bitrate.
            for idx in 0..32u32 {
                match unsafe { transform.GetOutputAvailableType(0, idx) } {
                    Ok(avail) => {
                        let sub = unsafe { avail.GetGUID(&MF_MT_SUBTYPE as *const GUID) };
                        if sub.map(|g| g == subtype).unwrap_or(false) {
                            apply_type_attrs(&avail, width, height, fps, Some(bitrate));
                            match unsafe { transform.SetOutputType(0, &avail, 0) } {
                                Ok(()) => {
                                    out_ok = true;
                                    break;
                                }
                                Err(e) => last_out_err = Some(e.code()),
                            }
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                    Err(e) => {
                        last_out_err = Some(e.code());
                        break;
                    }
                }
            }
        }
        if !out_ok {
            return Err(EncoderError::Config(format!(
                "MFT '{}' rejected output type {} {}x{} fps={} bitrate={} hr={} at crates/encoder/src/mft.rs::configure_media_types",
                self.mft_name,
                self.codec.as_str(),
                width,
                height,
                fps,
                bitrate,
                last_out_err.map(hr_hex).unwrap_or_else(|| "none".into())
            )));
        }

        // ---- Input type (NV12) ----
        let in_type = make_video_type(MFVideoFormat_NV12, width, height, fps, None)?;
        let mut in_ok = false;
        let mut last_in_err: Option<HRESULT> = None;
        let mut offered = Vec::new();
        match unsafe { transform.SetInputType(0, &in_type, 0) } {
            Ok(()) => in_ok = true,
            Err(e) => last_in_err = Some(e.code()),
        }
        if !in_ok {
            for idx in 0..32u32 {
                match unsafe { transform.GetInputAvailableType(0, idx) } {
                    Ok(avail) => {
                        let sub = unsafe { avail.GetGUID(&MF_MT_SUBTYPE as *const GUID) }
                            .unwrap_or(GUID::from_u128(0));
                        offered.push(guid_name(&sub));
                        if sub == MFVideoFormat_NV12 {
                            apply_type_attrs(&avail, width, height, fps, None);
                            match unsafe { transform.SetInputType(0, &avail, 0) } {
                                Ok(()) => {
                                    in_ok = true;
                                    break;
                                }
                                Err(e) => last_in_err = Some(e.code()),
                            }
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                    Err(e) => {
                        last_in_err = Some(e.code());
                        break;
                    }
                }
            }
        }
        if !in_ok {
            return Err(EncoderError::Config(format!(
                "MFT '{}' rejected NV12 input type {}x{} fps={} hr={} (offered subtypes: [{}]) at crates/encoder/src/mft.rs::configure_media_types",
                self.mft_name,
                width,
                height,
                fps,
                last_in_err.map(hr_hex).unwrap_or_else(|| "none".into()),
                offered.join(", ")
            )));
        }

        // ---- Output stream info ----
        let info = unsafe { transform.GetOutputStreamInfo(0) }
            .map_err(|e| self.hw_err("IMFTransform::GetOutputStreamInfo", e.code()))?;
        self.output_provides_samples =
            (info.dwFlags as i32 & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0) != 0;
        let fallback_size = width.saturating_mul(height).saturating_mul(2);
        self.output_buffer_size = info.cbSize.max(fallback_size).max(64 * 1024);
        if debug_enabled() {
            eprintln!(
                "[mft-debug] configured '{}' {}x{} fps={} async={} out_flags=0x{:X} cbSize={} provides_samples={} in_ok={} out_ok={}",
                self.mft_name, width, height, fps, self.is_async, info.dwFlags, info.cbSize, self.output_provides_samples, in_ok, out_ok
            );
        }

        // ---- ICodecAPI tuning ----
        self.force_keyframe_supported = false;
        if let Some(api) = self.codec_api.clone() {
            // No B-frames / reordering for low-latency interactive streaming.
            let _ = codec_api_set_u32(&api, &CODECAPI_AVEncMPVDefaultBPictureCount, 0);
            let _ = codec_api_set_bool(&api, &CODECAPI_AVEncCommonLowLatency, true);
            let _ = codec_api_set_u32(
                &api,
                &CODECAPI_AVEncCommonRateControlMode,
                eAVEncCommonRateControlMode_CBR.0 as u32,
            );
            let _ = codec_api_set_u32(&api, &CODECAPI_AVEncCommonMeanBitRate, bitrate);
            let _ = codec_api_set_u32(&api, &CODECAPI_AVEncMPVGOPSize, fps.saturating_mul(2));
            // Breaks dependency chains cleanly on stream start; harmless if unsupported.
            self.force_keyframe_supported =
                codec_api_supported(&api, &CODECAPI_AVEncVideoForceKeyFrame);
            if debug_enabled() {
                let fk = codec_api_supported(&api, &CODECAPI_AVEncVideoForceKeyFrame);
                let br = codec_api_supported(&api, &CODECAPI_AVEncCommonMeanBitRate);
                let rc = codec_api_supported(&api, &CODECAPI_AVEncCommonRateControlMode);
                let ll = codec_api_supported(&api, &CODECAPI_AVEncCommonLowLatency);
                let bp = codec_api_supported(&api, &CODECAPI_AVEncMPVDefaultBPictureCount);
                let gop = codec_api_supported(&api, &CODECAPI_AVEncMPVGOPSize);
                eprintln!(
                    "[mft-debug] ICodecAPI support: force_key={fk} bitrate={br} rate_control={rc} low_latency={ll} bframes={bp} gop={gop}"
                );
            }
        }

        // ---- Start streaming ----
        unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0) }
            .map_err(|e| self.hw_err("IMFTransform::ProcessMessage(BEGIN_STREAMING)", e.code()))?;
        unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0) }
            .map_err(|e| self.hw_err("IMFTransform::ProcessMessage(START_OF_STREAM)", e.code()))?;

        self.configured = true;
        self.width = width;
        self.height = height;
        Ok(())
    }

    fn teardown_transform(&mut self) {
        self.generator = None;
        self.codec_api = None;
        if let Some(transform) = self.transform.take() {
            if self.configured {
                let _ = unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0) };
                let _ = unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0) };
            }
            drop(transform);
        }
        if let Some(activate) = self.activate.take() {
            let _ = unsafe { activate.ShutdownObject() };
        }
        self.configured = false;
        self.pending_inputs.clear();
        self.ready_outputs.clear();
        self.force_keyframe_supported = false;
    }

    fn rebuild_for_dims(&mut self, width: u32, height: u32) -> Result<(), EncoderError> {
        let hardware = self.hardware_filter;
        let codec = self.codec;
        self.teardown_transform();
        let (activate, mft_name, activated) = activate_first(codec, hardware)?;
        self.activate = Some(activate);
        self.mft_name = mft_name;
        self.transform = Some(activated.transform);
        self.generator = activated.generator;
        self.codec_api = activated.codec_api;
        self.is_async = activated.is_async;
        self.force_keyframe_supported = activated.force_keyframe_supported;
        let _ = self.is_hardware;
        self.configure_media_types(width, height)
    }

    fn request_keyframe_now(&self) -> bool {
        if !self.force_keyframe_supported {
            return false;
        }
        if let Some(api) = &self.codec_api {
            return codec_api_set_u32(api, &CODECAPI_AVEncVideoForceKeyFrame, 1);
        }
        false
    }

    fn prepare_nv12(
        frame: &RawFrame,
        out_width: u32,
        out_height: u32,
    ) -> Result<crate::convert::Nv12Frame, EncoderError> {
        match frame.pixel_format {
            PixelFormat::Bgra8 => bgra_to_nv12(
                &frame.data,
                frame.width,
                frame.height,
                frame.stride,
                out_width,
                out_height,
            )
            .map_err(EncoderError::Config),
            PixelFormat::Nv12 => repack_nv12(
                &frame.data,
                frame.width,
                frame.height,
                frame.stride,
                out_width,
                out_height,
            )
            .map_err(EncoderError::Config),
        }
    }

    fn build_sample(
        &self,
        nv12: &crate::convert::Nv12Frame,
        timestamp_us: u64,
    ) -> Result<IMFSample, EncoderError> {
        let buffer = unsafe { MFCreateMemoryBuffer(nv12.data.len() as u32) }
            .map_err(|e| self.hw_err("MFCreateMemoryBuffer", e.code()))?;
        let mut ptr: *mut u8 = core::ptr::null_mut();
        unsafe { buffer.Lock(&mut ptr, None, None) }
            .map_err(|e| self.hw_err("IMFMediaBuffer::Lock", e.code()))?;
        if ptr.is_null() {
            let _ = unsafe { buffer.Unlock() };
            return Err(EncoderError::HardwareUnavailable(
                "IMFMediaBuffer::Lock returned null pointer at crates/encoder/src/mft.rs::build_sample"
                    .to_string(),
            ));
        }
        unsafe { core::ptr::copy_nonoverlapping(nv12.data.as_ptr(), ptr, nv12.data.len()) };
        unsafe { buffer.Unlock() }.map_err(|e| self.hw_err("IMFMediaBuffer::Unlock", e.code()))?;
        unsafe { buffer.SetCurrentLength(nv12.data.len() as u32) }
            .map_err(|e| self.hw_err("IMFMediaBuffer::SetCurrentLength", e.code()))?;

        let sample =
            unsafe { MFCreateSample() }.map_err(|e| self.hw_err("MFCreateSample", e.code()))?;
        unsafe { sample.AddBuffer(&buffer) }
            .map_err(|e| self.hw_err("IMFSample::AddBuffer", e.code()))?;
        unsafe { sample.SetSampleTime((timestamp_us as i64).saturating_mul(10)) }
            .map_err(|e| self.hw_err("IMFSample::SetSampleTime", e.code()))?;
        let dur = 10_000_000i64 / (self.options.fps.max(1) as i64);
        unsafe { sample.SetSampleDuration(dur) }
            .map_err(|e| self.hw_err("IMFSample::SetSampleDuration", e.code()))?;
        Ok(sample)
    }

    fn make_output_sample(&self) -> Result<IMFSample, EncoderError> {
        let buffer = unsafe { MFCreateMemoryBuffer(self.output_buffer_size) }
            .map_err(|e| self.hw_err("MFCreateMemoryBuffer(output)", e.code()))?;
        let sample = unsafe { MFCreateSample() }
            .map_err(|e| self.hw_err("MFCreateSample(output)", e.code()))?;
        unsafe { sample.AddBuffer(&buffer) }
            .map_err(|e| self.hw_err("IMFSample::AddBuffer(output)", e.code()))?;
        Ok(sample)
    }

    fn extract_frame(
        &mut self,
        sample: &IMFSample,
        fallback_timestamp_us: u64,
    ) -> Result<EncodedFrame, EncoderError> {
        let count = unsafe { sample.GetBufferCount() }
            .map_err(|e| self.hw_err("IMFSample::GetBufferCount", e.code()))?;
        let mut data = Vec::new();
        for i in 0..count {
            let buffer: IMFMediaBuffer = unsafe { sample.GetBufferByIndex(i) }
                .map_err(|e| self.hw_err("IMFSample::GetBufferByIndex", e.code()))?;
            let len = unsafe { buffer.GetCurrentLength() }
                .map_err(|e| self.hw_err("IMFMediaBuffer::GetCurrentLength", e.code()))?
                as usize;
            if len == 0 {
                continue;
            }
            let mut ptr: *mut u8 = core::ptr::null_mut();
            let mut max_len = 0u32;
            let mut cur_len = 0u32;
            unsafe { buffer.Lock(&mut ptr, Some(&mut max_len), Some(&mut cur_len)) }
                .map_err(|e| self.hw_err("IMFMediaBuffer::Lock(output)", e.code()))?;
            if ptr.is_null() {
                let _ = unsafe { buffer.Unlock() };
                return Err(EncoderError::HardwareUnavailable(
                    "IMFMediaBuffer::Lock(output) returned null pointer at crates/encoder/src/mft.rs::extract_frame"
                        .into(),
                ));
            }
            let avail = if cur_len > 0 { cur_len as usize } else { len };
            let copy_len = len.min(avail).min(max_len as usize);
            let slice = unsafe { core::slice::from_raw_parts(ptr, copy_len) };
            data.extend_from_slice(slice);
            unsafe { buffer.Unlock() }
                .map_err(|e| self.hw_err("IMFMediaBuffer::Unlock(output)", e.code()))?;
        }
        let clean_point = unsafe { sample.GetUINT32(&MFSampleExtension_CleanPoint as *const GUID) }
            .map(|v| v != 0)
            .unwrap_or(false);
        let sample_ts_us = unsafe { sample.GetSampleTime() }
            .ok()
            .and_then(|t| if t >= 0 { Some((t / 10) as u64) } else { None })
            .unwrap_or(fallback_timestamp_us);
        let first = self.frame_id == 0;
        self.frame_id = self.frame_id.wrapping_add(1);
        Ok(EncodedFrame {
            codec: self.codec,
            frame_id: self.frame_id,
            is_keyframe: clean_point || first,
            data,
            timestamp_us: sample_ts_us,
            width: self.width,
            height: self.height,
        })
    }

    fn process_output(&mut self) -> Result<OutputOutcome, EncoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            EncoderError::Config(
                "MFT transform not activated at crates/encoder/src/mft.rs::process_output".into(),
            )
        })?;
        let provides = self.output_provides_samples;
        let mut buf = MFT_OUTPUT_DATA_BUFFER {
            dwStreamID: 0,
            pSample: ManuallyDrop::new(None),
            dwStatus: 0,
            pEvents: ManuallyDrop::new(None),
        };
        if !provides {
            let sample = self.make_output_sample()?;
            buf.pSample = ManuallyDrop::new(Some(sample));
        }
        let mut status = 0u32;
        let res =
            unsafe { transform.ProcessOutput(0, core::slice::from_mut(&mut buf), &mut status) };
        if debug_enabled() {
            eprintln!(
                "[mft-debug] ProcessOutput res={:?} status={} dwStatus=0x{:X} has_sample={}",
                res.as_ref().map(|_| ()).map_err(|e| hr_hex(e.code())),
                status,
                buf.dwStatus,
                buf.pSample.is_some()
            );
        }
        // Always take ownership of the pointers the MFT returned/stored.
        let out_sample = unsafe { ManuallyDrop::take(&mut buf.pSample) };
        let events = unsafe { ManuallyDrop::take(&mut buf.pEvents) };
        drop(events);
        match res {
            Ok(()) => {
                let sample = out_sample.ok_or_else(|| {
                    EncoderError::HardwareUnavailable(format!(
                        "MFT '{}' ProcessOutput returned S_OK without a sample at crates/encoder/src/mft.rs::process_output",
                        self.mft_name
                    ))
                })?;
                let frame = self.extract_frame(&sample, 0)?;
                Ok(OutputOutcome::Frame(frame))
            }
            Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                Ok(OutputOutcome::NeedMoreInput)
            }
            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => Ok(OutputOutcome::StreamChange),
            Err(e) => Err(self.hw_err("IMFTransform::ProcessOutput", e.code())),
        }
    }

    fn handle_stream_change(&mut self) -> Result<(), EncoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            EncoderError::Config(
                "MFT transform not activated at crates/encoder/src/mft.rs::handle_stream_change"
                    .into(),
            )
        })?;
        let subtype = codec_subtype(self.codec);
        for idx in 0..32u32 {
            match unsafe { transform.GetOutputAvailableType(0, idx) } {
                Ok(mt) => {
                    let sub = unsafe { mt.GetGUID(&MF_MT_SUBTYPE as *const GUID) };
                    if debug_enabled() {
                        let fs =
                            unsafe { mt.GetUINT64(&MF_MT_FRAME_SIZE as *const GUID) }.unwrap_or(0);
                        let fr =
                            unsafe { mt.GetUINT64(&MF_MT_FRAME_RATE as *const GUID) }.unwrap_or(0);
                        eprintln!(
                            "[mft-debug] stream-change available out[{idx}] subtype={} size={}x{} fps={}/{}",
                            sub.as_ref().map(guid_name).unwrap_or_else(|_| "?".into()),
                            (fs >> 32) as u32, fs as u32, (fr >> 32) as u32, fr as u32
                        );
                    }
                    if sub.map(|g| g == subtype).unwrap_or(false) {
                        let set = unsafe { transform.SetOutputType(0, &mt, 0) };
                        if debug_enabled() {
                            eprintln!(
                                "[mft-debug] stream-change SetOutputType idx={idx} result={:?}",
                                set.as_ref().map(|_| ()).map_err(|e| hr_hex(e.code()))
                            );
                        }
                        if set.is_ok() {
                            return Ok(());
                        }
                    }
                }
                Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                Err(e) => {
                    return Err(self.hw_err(
                        "IMFTransform::GetOutputAvailableType(stream change)",
                        e.code(),
                    ))
                }
            }
        }
        Err(EncoderError::Config(format!(
            "MFT '{}' signalled stream change but no matching {} output type was accepted at crates/encoder/src/mft.rs::handle_stream_change",
            self.mft_name,
            self.codec.as_str()
        )))
    }

    fn drain_sync_outputs(&mut self) -> Result<(), EncoderError> {
        for _ in 0..MAX_OUTPUT_ITERATIONS {
            match self.process_output()? {
                OutputOutcome::NeedMoreInput => return Ok(()),
                OutputOutcome::StreamChange => self.handle_stream_change()?,
                OutputOutcome::Frame(frame) => self.ready_outputs.push_back(frame),
            }
        }
        Err(EncoderError::Config(format!(
            "MFT '{}' ProcessOutput did not reach NEED_MORE_INPUT within {MAX_OUTPUT_ITERATIONS} iterations at crates/encoder/src/mft.rs::drain_sync_outputs",
            self.mft_name
        )))
    }

    fn encode_sync(
        &mut self,
        sample: IMFSample,
        want_key: bool,
        timestamp_us: u64,
    ) -> Result<EncodedFrame, EncoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            EncoderError::Config(
                "MFT transform not activated at crates/encoder/src/mft.rs::encode_sync".into(),
            )
        })?;
        if want_key {
            let _ = self.request_keyframe_now();
        }
        match unsafe { transform.ProcessInput(0, &sample, 0) } {
            Ok(()) => {}
            Err(e) if e.code() == MF_E_NOTACCEPTING => {
                // Drain pending output first, then retry the input once.
                self.drain_sync_outputs()?;
                unsafe { transform.ProcessInput(0, &sample, 0) }
                    .map_err(|e2| self.hw_err("IMFTransform::ProcessInput(retry)", e2.code()))?;
            }
            Err(e) => return Err(self.hw_err("IMFTransform::ProcessInput", e.code())),
        }
        self.drain_sync_outputs()?;
        if let Some(frame) = self.ready_outputs.pop_front() {
            return Ok(frame);
        }
        // Some encoders deliver the output on a subsequent ProcessOutput call.
        self.drain_sync_outputs()?;
        if let Some(frame) = self.ready_outputs.pop_front() {
            return Ok(frame);
        }
        // No output yet: return a deferred marker is not supported by the
        // trait, so surface a concrete diagnostic instead of fabricating data.
        let _ = timestamp_us;
        Err(EncoderError::Config(format!(
            "MFT '{}' (sync) accepted input but produced no output at crates/encoder/src/mft.rs::encode_sync",
            self.mft_name
        )))
    }

    fn drain_events(&mut self) -> Result<bool, EncoderError> {
        // Returns true when the MFT currently wants input and we have exhausted
        // the pending input queue (so we should stop blocking on it).
        let mut starved_for_input = false;
        for _ in 0..MAX_OUTPUT_ITERATIONS {
            let generator = match &self.generator {
                Some(g) => g.clone(),
                None => {
                    return Err(EncoderError::Config(
                        "async MFT has no IMFMediaEventGenerator at crates/encoder/src/mft.rs::drain_events"
                            .into(),
                    ))
                }
            };
            let event = match unsafe { generator.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
                Ok(ev) => ev,
                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                Err(e) => return Err(self.hw_err("IMFMediaEventGenerator::GetEvent", e.code())),
            };
            let ev_type = unsafe { event.GetType() }
                .map_err(|e| self.hw_err("IMFMediaEvent::GetType", e.code()))?;
            let status = unsafe { event.GetStatus() }.unwrap_or(HRESULT(0));
            if debug_enabled() {
                eprintln!(
                    "[mft-debug] event type={ev_type} status=0x{:08X} pending_inputs={} ready_outputs={}",
                    status.0 as u32,
                    self.pending_inputs.len(),
                    self.ready_outputs.len()
                );
            }
            if status.0 < 0 {
                return Err(EncoderError::HardwareUnavailable(format!(
                    "MFT '{}' event type {ev_type} failed hr={} at crates/encoder/src/mft.rs::drain_events",
                    self.mft_name,
                    hr_hex(status)
                )));
            }
            if ev_type == METransformNeedInput.0 as u32 {
                if let Some(pending) = self.pending_inputs.pop_front() {
                    if pending.force_key {
                        let _ = self.request_keyframe_now();
                    }
                    let transform = match &self.transform {
                        Some(t) => t.clone(),
                        None => {
                            return Err(EncoderError::Config(
                                "async MFT transform missing at crates/encoder/src/mft.rs::drain_events".into(),
                            ))
                        }
                    };
                    match unsafe { transform.ProcessInput(0, &pending.sample, 0) } {
                        Ok(()) => {}
                        Err(e) if e.code() == MF_E_NOTACCEPTING => {
                            // Put it back; a HaveOutput event should be pending.
                            self.pending_inputs.push_front(pending);
                        }
                        Err(e) => {
                            return Err(self.hw_err("IMFTransform::ProcessInput(async)", e.code()))
                        }
                    }
                } else {
                    starved_for_input = true;
                }
            } else if ev_type == METransformHaveOutput.0 as u32 {
                // Asynchronous MFTs (notably Intel QSV) expect one ProcessOutput
                // per METransformHaveOutput event. Looping until
                // MF_E_TRANSFORM_NEED_MORE_INPUT makes them return E_FAIL with
                // dwStatus FORMAT_CHANGE|STREAM_END on the extra call.
                match self.process_output()? {
                    OutputOutcome::Frame(f) => self.ready_outputs.push_back(f),
                    OutputOutcome::NeedMoreInput => {}
                    OutputOutcome::StreamChange => {
                        // Renegotiate the output type and resume on the next
                        // event. Intel's H.264 QSV MFT returns E_FAIL with
                        // dwStatus FORMAT_CHANGE|STREAM_END if ProcessOutput
                        // is retried immediately inside the same HaveOutput
                        // event; after SetOutputType it expects further
                        // ProcessInput/ProcessOutput driven by new events.
                        self.handle_stream_change()?;
                    }
                }
            } else if ev_type == METransformDrainComplete.0 as u32 {
                // End-of-stream marker; nothing to do for live encoding.
            } else if ev_type == MEError.0 as u32 {
                return Err(EncoderError::HardwareUnavailable(format!(
                    "MFT '{}' reported MEError hr={} at crates/encoder/src/mft.rs::drain_events",
                    self.mft_name,
                    hr_hex(status)
                )));
            }
            // Stop draining as soon as an encoded frame is ready so we do not
            // consume the next METransformNeedInput event (which would leave
            // the following encode() call waiting forever with no event).
            if !self.ready_outputs.is_empty() {
                break;
            }
        }
        Ok(starved_for_input)
    }

    fn encode_async(
        &mut self,
        sample: IMFSample,
        want_key: bool,
        timestamp_us: u64,
    ) -> Result<EncodedFrame, EncoderError> {
        let _ = timestamp_us;
        self.pending_inputs.push_back(PendingInput {
            sample,
            force_key: want_key,
        });
        let deadline = Instant::now() + Duration::from_millis(ASYNC_TIMEOUT_MS);
        loop {
            let _starved = self.drain_events()?;
            if let Some(frame) = self.ready_outputs.pop_front() {
                return Ok(frame);
            }
            if Instant::now() >= deadline {
                return Err(EncoderError::Config(format!(
                    "MFT '{}' (async) produced no output within {ASYNC_TIMEOUT_MS} ms (pending_inputs={}, ready_outputs=0) at crates/encoder/src/mft.rs::encode_async",
                    self.mft_name,
                    self.pending_inputs.len()
                )));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for MftEncoder {
    fn drop(&mut self) {
        self.teardown_transform();
    }
}

enum OutputOutcome {
    Frame(EncodedFrame),
    NeedMoreInput,
    StreamChange,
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
        frame: &RawFrame,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, EncoderError> {
        if frame.width == 0 || frame.height == 0 {
            return Err(EncoderError::Config(
                "RawFrame has zero dimensions at crates/encoder/src/mft.rs::encode".into(),
            ));
        }
        if frame.width > MAX_DIMENSION || frame.height > MAX_DIMENSION {
            return Err(EncoderError::Config(format!(
                "RawFrame dimensions {}x{} exceed MAX_DIMENSION {MAX_DIMENSION} at crates/encoder/src/mft.rs::encode",
                frame.width, frame.height
            )));
        }
        let out_w = align16(frame.width);
        let out_h = align16(frame.height);
        if out_w > MAX_DIMENSION || out_h > MAX_DIMENSION {
            return Err(EncoderError::Config(format!(
                "padded dimensions {out_w}x{out_h} exceed MAX_DIMENSION {MAX_DIMENSION} at crates/encoder/src/mft.rs::encode"
            )));
        }
        if !self.configured {
            self.configure_media_types(out_w, out_h)?;
        } else if self.width != out_w || self.height != out_h {
            self.rebuild_for_dims(out_w, out_h)?;
        }

        let nv12 = Self::prepare_nv12(frame, out_w, out_h)?;
        let sample = self.build_sample(&nv12, frame.timestamp_us)?;
        let want_key = force_keyframe || self.keyframe_requested || self.frame_id == 0;
        if want_key {
            self.keyframe_requested = false;
        }
        if self.is_async {
            self.encode_async(sample, want_key, frame.timestamp_us)
        } else {
            self.encode_sync(sample, want_key, frame.timestamp_us)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient_bgra(width: u32, height: u32, shift: u8) -> Vec<u8> {
        let mut data = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                data.push(((x + shift as u32) & 0xFF) as u8);
                data.push(((y + shift as u32) & 0xFF) as u8);
                data.push(((x ^ y) & 0xFF) as u8);
                data.push(0xFF);
            }
        }
        data
    }

    #[test]
    fn mft_probe_does_not_crash() {
        let available = probe_mft_runtime();
        let _ = available;
    }

    #[test]
    fn mf_codec_enumeration_prints_registered_mfts() {
        let probes = probe_mft_codecs();
        assert_eq!(probes.len(), 3);
        for p in &probes {
            eprintln!(
                "MFT probe {}: hardware={:?} software={:?}",
                p.codec.as_str(),
                p.hardware_mfts,
                p.software_mfts
            );
        }
        // Windows always ships the Microsoft H.264 encoder MFT; on hosts with
        // an inbox encoder this list must be non-empty for H.264.
        let h264 = probes.iter().find(|p| p.codec == Codec::H264).unwrap();
        assert!(
            !h264.software_mfts.is_empty() || !h264.hardware_mfts.is_empty(),
            "expected at least one registered H.264 encoder MFT"
        );
    }

    #[test]
    fn mft_encoder_live_h264_roundtrip_and_force_keyframe() {
        let mut enc = match MftEncoder::new(Codec::H264) {
            Ok(e) => e,
            Err(EncoderError::Unsupported(msg)) | Err(EncoderError::HardwareUnavailable(msg)) => {
                eprintln!("SKIP live MFT encode: {msg}");
                return;
            }
            Err(other) => panic!("unexpected encoder error: {other}"),
        };
        eprintln!(
            "live MFT encoder: name='{}' hardware={} async={}",
            enc.mft_name(),
            enc.is_hardware(),
            enc.is_async()
        );
        let w = 320u32;
        let h = 240u32;
        let mut last_id = 0u32;
        for i in 0..4u8 {
            let frame = RawFrame::bgra8(
                w,
                h,
                1_000_000 + i as u64 * 33_333,
                gradient_bgra(w, h, i * 40),
            );
            let out = enc.encode(&frame, false).unwrap_or_else(|e| {
                panic!(
                    "encode frame {i} failed on MFT '{}' (hw={} async={}): {e}",
                    enc.mft_name(),
                    enc.is_hardware(),
                    enc.is_async()
                );
            });
            assert!(!out.data.is_empty(), "frame {i} produced empty bitstream");
            assert_eq!(out.codec, Codec::H264);
            assert_eq!(out.frame_id, last_id + 1);
            last_id = out.frame_id;
            if i == 0 {
                assert!(out.is_keyframe, "first frame must be a keyframe");
                eprintln!(
                    "first encoded frame: {} bytes, keyframe={} ts_us={}",
                    out.data.len(),
                    out.is_keyframe,
                    out.timestamp_us
                );
            }
            eprintln!(
                "frame {i}: {} bytes keyframe={} ts_us={}",
                out.data.len(),
                out.is_keyframe,
                out.timestamp_us
            );
        }
        // Force a keyframe via the trait method.
        let frame = RawFrame::bgra8(w, h, 2_000_000, gradient_bgra(w, h, 200));
        assert!(
            enc.force_keyframe_supported(),
            "MFT '{}' should support CODECAPI_AVEncVideoForceKeyFrame",
            enc.mft_name()
        );
        enc.request_keyframe();
        let forced = enc.encode(&frame, false).unwrap();
        eprintln!(
            "forced keyframe frame: {} bytes keyframe={} ts_us={}",
            forced.data.len(),
            forced.is_keyframe,
            forced.timestamp_us
        );
        assert!(
            forced.is_keyframe,
            "request_keyframe() did not produce a keyframe on MFT '{}'",
            enc.mft_name()
        );
        assert_eq!(enc.configured_dimensions(), Some((w, h)));
        assert_eq!(enc.codec(), Codec::H264);
        let _ = last_id;
    }

    #[test]
    fn mft_encoder_software_h264_live_roundtrip() {
        let mut enc = match MftEncoder::new_software(Codec::H264) {
            Ok(e) => e,
            Err(EncoderError::Unsupported(msg)) | Err(EncoderError::HardwareUnavailable(msg)) => {
                eprintln!("SKIP software MFT encode: {msg}");
                return;
            }
            Err(other) => panic!("unexpected encoder error: {other}"),
        };
        eprintln!(
            "software MFT encoder: name='{}' hardware={} async={}",
            enc.mft_name(),
            enc.is_hardware(),
            enc.is_async()
        );
        assert!(!enc.is_hardware());
        let w = 320u32;
        let h = 240u32;
        let mut first = None;
        for i in 0..5u8 {
            let frame = RawFrame::bgra8(
                w,
                h,
                1_000_000 + i as u64 * 33_333,
                gradient_bgra(w, h, i * 50),
            );
            let force = i == 4;
            let out = enc.encode(&frame, force).unwrap_or_else(|e| {
                panic!(
                    "software encode frame {i} failed on '{}': {e}",
                    enc.mft_name()
                );
            });
            assert!(!out.data.is_empty());
            if i == 0 {
                assert!(out.is_keyframe);
                first = Some(out.data.len());
            }
            if i == 4 {
                assert!(
                    out.is_keyframe,
                    "force_keyframe on software MFT '{}' did not yield a keyframe",
                    enc.mft_name()
                );
            }
            if i == 1 {
                assert!(!out.is_keyframe, "second frame should not be a keyframe");
            }
            eprintln!(
                "software frame {i}: {} bytes keyframe={} ts_us={} first_bytes={:02X?}",
                out.data.len(),
                out.is_keyframe,
                out.timestamp_us,
                &out.data[..out.data.len().min(8)]
            );
        }
        assert!(first.unwrap_or(0) > 0);
        assert!(enc.force_keyframe_supported());
    }

    #[test]
    fn hardware_mft_encodes_each_available_codec() {
        for codec in [Codec::Hevc, Codec::H264] {
            match MftEncoder::new_hardware(codec) {
                Ok(mut enc) => {
                    let w = 640u32;
                    let h = 480u32;
                    let mut encoded = 0usize;
                    for i in 0..3u8 {
                        let frame =
                            RawFrame::bgra8(w, h, i as u64 * 33_333, gradient_bgra(w, h, i * 7));
                        let out = enc.encode(&frame, false).unwrap_or_else(|e| {
                            panic!(
                                "hardware MFT '{}' ({}) failed on frame {i}: {e}",
                                enc.mft_name(),
                                codec.as_str()
                            )
                        });
                        assert!(!out.data.is_empty());
                        if i == 0 {
                            assert!(out.is_keyframe, "first hardware frame must be keyframe");
                        }
                        encoded = out.data.len();
                    }
                    eprintln!(
                        "HW probe {}: '{}' async={} last_frame_bytes={encoded}",
                        codec.as_str(),
                        enc.mft_name(),
                        enc.is_async()
                    );
                }
                Err(EncoderError::Unsupported(msg))
                | Err(EncoderError::HardwareUnavailable(msg)) => {
                    eprintln!(
                        "HW probe {}: unavailable on this host: {msg}",
                        codec.as_str()
                    );
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
    }

    #[test]
    fn select_best_encoder_encodes_a_real_frame() {
        let mut enc = match MftEncoder::select_best() {
            Ok(e) => e,
            Err(EncoderError::Unsupported(msg)) => {
                eprintln!("SKIP select_best: {msg}");
                return;
            }
            Err(other) => panic!("unexpected error: {other}"),
        };
        eprintln!(
            "select_best(): codec={} mft='{}' hardware={} async={}",
            enc.codec().as_str(),
            enc.mft_name(),
            enc.is_hardware(),
            enc.is_async()
        );
        let frame = RawFrame::bgra8(320, 240, 500_000, gradient_bgra(320, 240, 13));
        let out = enc.encode(&frame, false).unwrap();
        assert!(!out.data.is_empty());
        assert!(out.is_keyframe);
        assert_eq!(out.codec, enc.codec());
        // Second frame without force must not crash and must produce data.
        let frame2 = RawFrame::bgra8(320, 240, 533_333, gradient_bgra(320, 240, 77));
        let out2 = enc.encode(&frame2, false).unwrap();
        assert!(!out2.data.is_empty());
        assert_eq!(out2.frame_id, out.frame_id + 1);
    }

    #[test]
    fn mft_encoder_new_reports_selected_backend() {
        match MftEncoder::new(Codec::H264) {
            Ok(enc) => {
                assert!(enc.mft_runtime_ok());
                assert_eq!(enc.codec(), Codec::H264);
                eprintln!(
                    "MftEncoder::new(H264) selected '{}' hardware={} async={}",
                    enc.mft_name(),
                    enc.is_hardware(),
                    enc.is_async()
                );
            }
            Err(EncoderError::HardwareUnavailable(_)) | Err(EncoderError::Unsupported(_)) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn mft_encoder_rejects_short_bgra_frame() {
        let mut enc = match MftEncoder::new(Codec::H264) {
            Ok(e) => e,
            Err(EncoderError::Unsupported(_)) | Err(EncoderError::HardwareUnavailable(_)) => return,
            Err(other) => panic!("unexpected encoder error: {other}"),
        };
        let bad = RawFrame::bgra8(320, 240, 0, vec![0u8; 16]);
        let err = enc.encode(&bad, false).unwrap_err();
        assert!(
            matches!(err, EncoderError::Config(_)),
            "unexpected error: {err}"
        );
    }
}
