//! Media Foundation decoder MFT (H.264 / HEVC → NV12 → BGRA).

use crate::convert::nv12_to_bgra;
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use encoder::Codec;
use windows::core::{Interface, GUID, HRESULT};
use windows::Win32::Media::MediaFoundation::{
    IMF2DBuffer, IMFActivate, IMFAttributes, IMFMediaBuffer, IMFMediaType, IMFSample, IMFTransform,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video,
    MFSampleExtension_CleanPoint, MFSampleExtension_Discontinuity, MFShutdown, MFStartup,
    MFTEnumEx, MFT_ENUM_HARDWARE_URL_Attribute, MFT_FRIENDLY_NAME_Attribute, MFVideoFormat_H264,
    MFVideoFormat_HEVC, MFVideoFormat_NV12, MFVideoInterlace_Progressive, MFSTARTUP_FULL,
    MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_LOCALMFT, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
    MFT_INPUT_STREAM_INFO, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
    MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, MF_E_NOTACCEPTING,
    MF_E_NO_MORE_TYPES, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC, MF_VERSION,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED,
};

fn hr_hex(hr: HRESULT) -> String {
    format!("0x{:08X}", hr.0 as u32)
}

fn debug_enabled() -> bool {
    std::env::var_os("DESKOMEGA_DECODER_DEBUG").is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecoderError {
    Unsupported(String),
    HardwareUnavailable(String),
    Config(String),
    Decode(String),
}

impl core::fmt::Display for DecoderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecoderError::Unsupported(s) => write!(f, "decoder unsupported: {s}"),
            DecoderError::HardwareUnavailable(s) => write!(f, "decoder unavailable: {s}"),
            DecoderError::Config(s) => write!(f, "decoder config error: {s}"),
            DecoderError::Decode(s) => write!(f, "decoder error: {s}"),
        }
    }
}

impl std::error::Error for DecoderError {}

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

struct MfPlatform;
impl MfPlatform {
    fn new() -> Result<Self, DecoderError> {
        ensure_com();
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_FULL) }.map_err(|e| {
            DecoderError::HardwareUnavailable(format!(
                "MFStartup failed hr={} at crates/decoder/src/mf.rs::MfPlatform::new",
                hr_hex(e.code())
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

fn codec_subtype(codec: Codec) -> Option<GUID> {
    match codec {
        Codec::H264 => Some(MFVideoFormat_H264),
        Codec::Hevc => Some(MFVideoFormat_HEVC),
        Codec::Av1 => None,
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
                "<unnamed decoder MFT>".into()
            } else {
                s
            }
        }
        Err(_) => "<unnamed decoder MFT>".into(),
    }
}

fn is_hardware(activate: &IMFActivate) -> bool {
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

fn enum_decoders(codec: Codec) -> Result<Vec<IMFActivate>, DecoderError> {
    ensure_com();
    let Some(subtype) = codec_subtype(codec) else {
        return Err(DecoderError::Unsupported(format!(
            "no Media Foundation decoder for {} at crates/decoder/src/mf.rs::enum_decoders",
            codec.as_str()
        )));
    };
    let input = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: subtype,
    };
    let output = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: MFVideoFormat_NV12,
    };
    let flags = MFT_ENUM_FLAG(
        MFT_ENUM_FLAG_HARDWARE.0
            | MFT_ENUM_FLAG_SYNCMFT.0
            | MFT_ENUM_FLAG_ASYNCMFT.0
            | MFT_ENUM_FLAG_LOCALMFT.0
            | MFT_ENUM_FLAG_SORTANDFILTER.0,
    );
    let mut ptr: *mut Option<IMFActivate> = core::ptr::null_mut();
    let mut count: u32 = 0;
    unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_DECODER,
            flags,
            Some(&input as *const MFT_REGISTER_TYPE_INFO),
            Some(&output as *const MFT_REGISTER_TYPE_INFO),
            &mut ptr,
            &mut count,
        )
    }
    .map_err(|e| {
        DecoderError::HardwareUnavailable(format!(
            "MFTEnumEx(decoder, {}) failed hr={} at crates/decoder/src/mf.rs::enum_decoders",
            codec.as_str(),
            hr_hex(e.code())
        ))
    })?;
    let mut out = Vec::with_capacity(count as usize);
    if !ptr.is_null() {
        for i in 0..count as usize {
            if let Some(act) = unsafe { ptr.add(i).read() } {
                out.push(act);
            }
        }
        unsafe { CoTaskMemFree(Some(ptr as *const c_void)) };
    }
    // Hardware decoders first.
    out.sort_by_key(|a| !is_hardware(a));
    Ok(out)
}

/// Extract Annex-B SPS (NAL type 7) and PPS (NAL type 8) NAL units, including
/// their start-code prefixes, for `MF_MT_MPEG_SEQUENCE_HEADER`.
pub fn extract_sequence_header(data: &[u8]) -> Option<Vec<u8>> {
    let mut units: Vec<(usize, usize, u8)> = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let start = if i > 0 && data[i - 1] == 0 { i - 1 } else { i };
            let nal_start = i + 3;
            if nal_start < data.len() {
                units.push((start, nal_start, data[nal_start] & 0x1F));
            }
            i = nal_start + 1;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    for (idx, &(start, _nal_start, nal_type)) in units.iter().enumerate() {
        if nal_type == 7 || nal_type == 8 {
            let end = units.get(idx + 1).map(|&(s, _, _)| s).unwrap_or(data.len());
            if end > start && end <= data.len() {
                out.extend_from_slice(&data[start..end]);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoderProbe {
    pub codec: Codec,
    pub decoders: Vec<String>,
}

pub fn probe_decoders() -> Vec<DecoderProbe> {
    let mut out = Vec::new();
    for codec in [Codec::Hevc, Codec::H264] {
        let decoders = enum_decoders(codec)
            .map(|list| {
                list.iter()
                    .map(|a| {
                        let name = friendly_name(a);
                        let hw = is_hardware(a);
                        let _ = unsafe { a.ShutdownObject() };
                        if hw {
                            format!("{name} [hardware]")
                        } else {
                            name
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(DecoderProbe { codec, decoders });
    }
    out
}

fn make_type(
    subtype: GUID,
    width: u32,
    height: u32,
    fps: u32,
) -> Result<IMFMediaType, DecoderError> {
    let mt = unsafe { MFCreateMediaType() }.map_err(|e| {
        DecoderError::Config(format!(
            "MFCreateMediaType failed hr={} at crates/decoder/src/mf.rs::make_type",
            hr_hex(e.code())
        ))
    })?;
    let set = |res: windows::core::Result<()>, what: &str| -> Result<(), DecoderError> {
        res.map_err(|e| {
            DecoderError::Config(format!(
                "IMFMediaType::{what} failed hr={} at crates/decoder/src/mf.rs::make_type",
                hr_hex(e.code())
            ))
        })
    };
    set(
        unsafe { mt.SetGUID(&MF_MT_MAJOR_TYPE as *const GUID, &MFMediaType_Video) },
        "MAJOR_TYPE",
    )?;
    set(
        unsafe { mt.SetGUID(&MF_MT_SUBTYPE as *const GUID, &subtype) },
        "SUBTYPE",
    )?;
    set(
        unsafe {
            mt.SetUINT64(
                &MF_MT_FRAME_SIZE as *const GUID,
                ((width as u64) << 32) | height as u64,
            )
        },
        "FRAME_SIZE",
    )?;
    set(
        unsafe { mt.SetUINT64(&MF_MT_FRAME_RATE as *const GUID, ((fps as u64) << 32) | 1) },
        "FRAME_RATE",
    )?;
    set(
        unsafe { mt.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO as *const GUID, (1u64 << 32) | 1) },
        "PIXEL_ASPECT_RATIO",
    )?;
    set(
        unsafe {
            mt.SetUINT32(
                &MF_MT_INTERLACE_MODE as *const GUID,
                MFVideoInterlace_Progressive.0 as u32,
            )
        },
        "INTERLACE_MODE",
    )?;
    Ok(mt)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub bgra: Vec<u8>,
    pub timestamp_us: u64,
}

pub struct MfVideoDecoder {
    codec: Codec,
    platform: MfPlatform,
    activate: Option<IMFActivate>,
    transform: Option<IMFTransform>,
    configured: bool,
    is_hardware: bool,
    mft_name: String,
    out_width: u32,
    out_height: u32,
    input_width: u32,
    input_height: u32,
    seen_input: bool,
    output_provides_samples: bool,
    output_buffer_size: u32,
}

impl MfVideoDecoder {
    /// Create a decoder for `codec`. Call [`MfVideoDecoder::configure`] before
    /// the first `decode`, or use [`MfVideoDecoder::new_with_size`].
    pub fn new(codec: Codec) -> Result<Self, DecoderError> {
        Self::new_inner(codec, 0, 0)
    }

    /// Create a decoder preconfigured for `width`×`height` decoded pictures.
    pub fn new_with_size(codec: Codec, width: u32, height: u32) -> Result<Self, DecoderError> {
        Self::new_inner(codec, width, height)
    }

    fn new_inner(codec: Codec, width: u32, height: u32) -> Result<Self, DecoderError> {
        let platform = MfPlatform::new()?;
        let activates = enum_decoders(codec)?;
        if activates.is_empty() {
            return Err(DecoderError::Unsupported(format!(
                "no Media Foundation {} decoder MFT registered (NV12 output) at crates/decoder/src/mf.rs::new",
                codec.as_str()
            )));
        }
        let mut errors = Vec::new();
        for act in activates {
            let name = friendly_name(&act);
            let hw = is_hardware(&act);
            match unsafe { act.ActivateObject::<IMFTransform>() } {
                Ok(transform) => {
                    let attrs: Option<IMFAttributes> = unsafe { transform.GetAttributes() }.ok();
                    let is_async = attrs
                        .as_ref()
                        .and_then(|a| {
                            unsafe { a.GetUINT32(&MF_TRANSFORM_ASYNC as *const GUID) }.ok()
                        })
                        .map(|v| v != 0)
                        .unwrap_or(false);
                    if is_async {
                        let _ = unsafe { act.ShutdownObject() };
                        errors.push(format!("{name}: async MFT (handled separately)"));
                        continue;
                    }
                    if debug_enabled() {
                        eprintln!("[decoder-debug] selected '{name}' hardware={hw} async=false");
                    }
                    return Ok(Self {
                        codec,
                        platform,
                        activate: Some(act),
                        transform: Some(transform),
                        configured: false,
                        is_hardware: hw,
                        mft_name: name,
                        out_width: 0,
                        out_height: 0,
                        input_width: width,
                        input_height: height,
                        seen_input: false,
                        output_provides_samples: false,
                        output_buffer_size: 0,
                    });
                }
                Err(e) => {
                    let _ = unsafe { act.ShutdownObject() };
                    errors.push(format!("{name}: ActivateObject hr={}", hr_hex(e.code())));
                }
            }
        }
        Err(DecoderError::HardwareUnavailable(format!(
            "no usable {} decoder MFT: {} at crates/decoder/src/mf.rs::new",
            codec.as_str(),
            errors.join(" | ")
        )))
    }

    pub fn mft_name(&self) -> &str {
        &self.mft_name
    }

    pub fn is_hardware(&self) -> bool {
        self.is_hardware
    }

    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// Explicitly configure the decoder for `width`×`height` decoded pictures.
    /// Media types are installed lazily on the first `decode` call so the
    /// H.264/HEVC sequence header (SPS/PPS) from the first keyframe can be
    /// attached via `MF_MT_MPEG_SEQUENCE_HEADER`.
    pub fn configure(&mut self, width: u32, height: u32) -> Result<(), DecoderError> {
        if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
            return Err(DecoderError::Config(format!(
                "invalid decoder dimensions {width}x{height} at crates/decoder/src/mf.rs::configure"
            )));
        }
        self.input_width = width;
        self.input_height = height;
        Ok(())
    }

    fn configure_types(
        &mut self,
        width: u32,
        height: u32,
        sequence_header: Option<&[u8]>,
    ) -> Result<(), DecoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            DecoderError::Config(
                "decoder transform missing at crates/decoder/src/mf.rs::configure".into(),
            )
        })?;
        let subtype = codec_subtype(self.codec).ok_or_else(|| {
            DecoderError::Unsupported(format!("no decoder for {}", self.codec.as_str()))
        })?;
        // Input type first (decoders require input before output).
        // Note: we intentionally do NOT set MF_MT_MPEG_SEQUENCE_HEADER: the
        // in-band Annex-B SPS/PPS in the first keyframe is sufficient and
        // Microsoft's H.264 MFT rejects duplicate sequence headers.
        // Input interlace hint: mixed/progressive is what the inbox decoder
        // documents for H.264 input types.
        let in_type = make_type(subtype, width, height, 30)?;
        if self.codec == Codec::H264 {
            let _ = unsafe {
                in_type.SetUINT32(
                    &MF_MT_INTERLACE_MODE as *const GUID,
                    windows::Win32::Media::MediaFoundation::MFVideoInterlace_MixedInterlaceOrProgressive.0
                        as u32,
                )
            };
        }
        let _ = sequence_header;
        if let Err(first_error) = unsafe { transform.SetInputType(0, &in_type, 0) } {
            // Try the decoder's own advertised input types.
            let mut ok = false;
            for idx in 0..16u32 {
                match unsafe { transform.GetInputAvailableType(0, idx) } {
                    Ok(avail) => {
                        let sub = unsafe { avail.GetGUID(&MF_MT_SUBTYPE as *const GUID) };
                        if sub.map(|g| g == subtype).unwrap_or(false)
                            && unsafe { transform.SetInputType(0, &avail, 0) }.is_ok()
                        {
                            ok = true;
                            break;
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                    Err(_) => break,
                }
            }
            if !ok {
                return Err(DecoderError::Config(format!(
                    "decoder '{}' rejected {} input type {}x{} hr={} at crates/decoder/src/mf.rs::configure",
                    self.mft_name,
                    self.codec.as_str(),
                    width,
                    height,
                    hr_hex(first_error.code())
                )));
            }
        }
        // Output type NV12.
        let out_type = make_type(MFVideoFormat_NV12, width, height, 30)?;
        let out_ok = match unsafe { transform.SetOutputType(0, &out_type, 0) } {
            Ok(()) => {
                self.out_width = width;
                self.out_height = height;
                true
            }
            Err(_) => false,
        };
        if !out_ok {
            self.negotiate_output_type()?;
        }
        let info = unsafe { transform.GetOutputStreamInfo(0) }.map_err(|e| {
            DecoderError::Config(format!(
                "decoder '{}' GetOutputStreamInfo hr={} at crates/decoder/src/mf.rs::configure",
                self.mft_name,
                hr_hex(e.code())
            ))
        })?;
        let mut in_info = MFT_INPUT_STREAM_INFO::default();
        let in_res = unsafe { transform.GetInputStreamInfo(0, &mut in_info) };
        if debug_enabled() {
            match &in_res {
                Ok(()) => eprintln!(
                    "[decoder-debug] in_info flags=0x{:X} cbSize={} maxLookahead={} | out_info flags=0x{:X} cbSize={}",
                    in_info.dwFlags, in_info.cbSize, in_info.cbMaxLookahead, info.dwFlags, info.cbSize
                ),
                Err(e) => eprintln!("[decoder-debug] GetInputStreamInfo hr={}", hr_hex(e.code())),
            }
        }
        // Ask the Microsoft H.264 decoder for low-latency (no internal GOP
        // buffering) output; otherwise it buffers up to ~1s of frames.
        if let Ok(attrs) = unsafe { transform.GetAttributes() } {
            let r = unsafe {
                attrs.SetUINT32(
                    &windows::Win32::Media::MediaFoundation::CODECAPI_AVLowLatencyMode
                        as *const GUID,
                    1,
                )
            };
            if debug_enabled() {
                eprintln!(
                    "[decoder-debug] Set CODECAPI_AVLowLatencyMode=1 -> {:?}",
                    r.map_err(|e| hr_hex(e.code()))
                );
            }
        }
        self.output_provides_samples =
            (info.dwFlags as i32 & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0) != 0;
        let fallback = self
            .out_width
            .saturating_mul(self.out_height)
            .saturating_mul(3)
            / 2;
        self.output_buffer_size = info.cbSize.max(fallback).max(256 * 1024);
        unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0) }.map_err(
            |e| {
                DecoderError::Config(format!(
                    "decoder '{}' BEGIN_STREAMING hr={} at crates/decoder/src/mf.rs::configure",
                    self.mft_name,
                    hr_hex(e.code())
                ))
            },
        )?;
        unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0) }.map_err(
            |e| {
                DecoderError::Config(format!(
                    "decoder '{}' START_OF_STREAM hr={} at crates/decoder/src/mf.rs::configure",
                    self.mft_name,
                    hr_hex(e.code())
                ))
            },
        )?;
        self.configured = true;
        Ok(())
    }

    fn negotiate_output_type(&mut self) -> Result<(), DecoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            DecoderError::Config(
                "decoder transform missing at crates/decoder/src/mf.rs::negotiate_output_type"
                    .into(),
            )
        })?;
        let mut last_err = None;
        for idx in 0..32u32 {
            match unsafe { transform.GetOutputAvailableType(0, idx) } {
                Ok(mt) => {
                    let sub = unsafe { mt.GetGUID(&MF_MT_SUBTYPE as *const GUID) }.ok();
                    if sub != Some(MFVideoFormat_NV12) {
                        continue;
                    }
                    match unsafe { transform.SetOutputType(0, &mt, 0) } {
                        Ok(()) => {
                            let fs = unsafe { mt.GetUINT64(&MF_MT_FRAME_SIZE as *const GUID) }
                                .unwrap_or(0);
                            let w = (fs >> 32) as u32;
                            let h = fs as u32;
                            if w > 0 && h > 0 {
                                self.out_width = w;
                                self.out_height = h;
                            }
                            if debug_enabled() {
                                eprintln!(
                                    "[decoder-debug] output type negotiated {}x{}",
                                    self.out_width, self.out_height
                                );
                            }
                            return Ok(());
                        }
                        Err(e) => last_err = Some(e.code()),
                    }
                }
                Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                Err(e) => {
                    last_err = Some(e.code());
                    break;
                }
            }
        }
        Err(DecoderError::Config(format!(
            "decoder '{}' could not negotiate an NV12 output type hr={} at crates/decoder/src/mf.rs::negotiate_output_type",
            self.mft_name,
            last_err.map(hr_hex).unwrap_or_else(|| "none".into())
        )))
    }

    fn build_sample(&self, data: &[u8], timestamp_us: u64) -> Result<IMFSample, DecoderError> {
        let buffer = unsafe { MFCreateMemoryBuffer(data.len() as u32) }.map_err(|e| {
            DecoderError::Decode(format!(
                "MFCreateMemoryBuffer hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        let mut ptr: *mut u8 = core::ptr::null_mut();
        unsafe { buffer.Lock(&mut ptr, None, None) }.map_err(|e| {
            DecoderError::Decode(format!(
                "IMFMediaBuffer::Lock hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len()) };
        unsafe { buffer.Unlock() }.map_err(|e| {
            DecoderError::Decode(format!(
                "IMFMediaBuffer::Unlock hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        unsafe { buffer.SetCurrentLength(data.len() as u32) }.map_err(|e| {
            DecoderError::Decode(format!(
                "SetCurrentLength hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        let sample = unsafe { MFCreateSample() }.map_err(|e| {
            DecoderError::Decode(format!(
                "MFCreateSample hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        unsafe { sample.AddBuffer(&buffer) }.map_err(|e| {
            DecoderError::Decode(format!(
                "IMFSample::AddBuffer hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        unsafe { sample.SetSampleTime((timestamp_us as i64).saturating_mul(10)) }.map_err(|e| {
            DecoderError::Decode(format!(
                "SetSampleTime hr={} at crates/decoder/src/mf.rs::build_sample",
                hr_hex(e.code())
            ))
        })?;
        Ok(sample)
    }

    fn make_output_sample(&self) -> Result<IMFSample, DecoderError> {
        let buffer = unsafe { MFCreateMemoryBuffer(self.output_buffer_size) }.map_err(|e| {
            DecoderError::Decode(format!(
                "MFCreateMemoryBuffer(output) hr={} at crates/decoder/src/mf.rs::make_output_sample",
                hr_hex(e.code())
            ))
        })?;
        let sample = unsafe { MFCreateSample() }.map_err(|e| {
            DecoderError::Decode(format!(
                "MFCreateSample(output) hr={} at crates/decoder/src/mf.rs::make_output_sample",
                hr_hex(e.code())
            ))
        })?;
        unsafe { sample.AddBuffer(&buffer) }.map_err(|e| {
            DecoderError::Decode(format!(
                "AddBuffer(output) hr={} at crates/decoder/src/mf.rs::make_output_sample",
                hr_hex(e.code())
            ))
        })?;
        Ok(sample)
    }

    fn extract_decoded(
        &self,
        sample: &IMFSample,
        fallback_ts_us: u64,
    ) -> Result<DecodedFrame, DecoderError> {
        let count = unsafe { sample.GetBufferCount() }.map_err(|e| {
            DecoderError::Decode(format!(
                "GetBufferCount hr={} at crates/decoder/src/mf.rs::extract_decoded",
                hr_hex(e.code())
            ))
        })?;
        if count == 0 {
            return Err(DecoderError::Decode(
                "decoder output sample has no buffers at crates/decoder/src/mf.rs::extract_decoded"
                    .into(),
            ));
        }
        let buffer: IMFMediaBuffer = unsafe { sample.GetBufferByIndex(0) }.map_err(|e| {
            DecoderError::Decode(format!(
                "GetBufferByIndex hr={} at crates/decoder/src/mf.rs::extract_decoded",
                hr_hex(e.code())
            ))
        })?;
        let (w, h) = (self.out_width, self.out_height);
        if w == 0 || h == 0 {
            return Err(DecoderError::Decode(
                "decoded frame before output type negotiation at crates/decoder/src/mf.rs::extract_decoded"
                    .into(),
            ));
        }
        let (nv12, stride) = if let Ok(buf2d) = buffer.cast::<IMF2DBuffer>() {
            let mut ptr: *mut u8 = core::ptr::null_mut();
            let mut pitch = 0i32;
            unsafe { buf2d.Lock2D(&mut ptr, &mut pitch) }.map_err(|e| {
                DecoderError::Decode(format!(
                    "IMF2DBuffer::Lock2D hr={} at crates/decoder/src/mf.rs::extract_decoded",
                    hr_hex(e.code())
                ))
            })?;
            if ptr.is_null() || pitch <= 0 {
                let _ = unsafe { buf2d.Unlock2D() };
                return Err(DecoderError::Decode(
                    "IMF2DBuffer::Lock2D returned null/negative pitch at crates/decoder/src/mf.rs::extract_decoded".into(),
                ));
            }
            let stride = pitch as usize;
            let total = stride * h as usize * 3 / 2;
            let copy = unsafe { core::slice::from_raw_parts(ptr, total) }.to_vec();
            unsafe { buf2d.Unlock2D() }.map_err(|e| {
                DecoderError::Decode(format!(
                    "IMF2DBuffer::Unlock2D hr={} at crates/decoder/src/mf.rs::extract_decoded",
                    hr_hex(e.code())
                ))
            })?;
            (copy, stride)
        } else {
            let len = unsafe { buffer.GetCurrentLength() }.map_err(|e| {
                DecoderError::Decode(format!(
                    "GetCurrentLength hr={} at crates/decoder/src/mf.rs::extract_decoded",
                    hr_hex(e.code())
                ))
            })? as usize;
            let mut ptr: *mut u8 = core::ptr::null_mut();
            unsafe { buffer.Lock(&mut ptr, None, None) }.map_err(|e| {
                DecoderError::Decode(format!(
                    "IMFMediaBuffer::Lock hr={} at crates/decoder/src/mf.rs::extract_decoded",
                    hr_hex(e.code())
                ))
            })?;
            let copy = unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec();
            unsafe { buffer.Unlock() }.map_err(|e| {
                DecoderError::Decode(format!(
                    "IMFMediaBuffer::Unlock hr={} at crates/decoder/src/mf.rs::extract_decoded",
                    hr_hex(e.code())
                ))
            })?;
            let stride = w as usize;
            (copy, stride)
        };
        let bgra = nv12_to_bgra(&nv12, w, h, stride, stride).ok_or_else(|| {
            DecoderError::Decode(format!(
                "decoder '{}' produced a short NV12 buffer ({} bytes, stride {stride}) for {w}x{h} at crates/decoder/src/mf.rs::extract_decoded",
                self.mft_name,
                nv12.len()
            ))
        })?;
        let ts = unsafe { sample.GetSampleTime() }
            .ok()
            .and_then(|t| if t >= 0 { Some((t / 10) as u64) } else { None })
            .unwrap_or(fallback_ts_us);
        Ok(DecodedFrame {
            width: w,
            height: h,
            stride: w * 4,
            bgra,
            timestamp_us: ts,
        })
    }

    /// Decode one access unit / frame of compressed bitstream.
    pub fn decode(
        &mut self,
        data: &[u8],
        timestamp_us: u64,
    ) -> Result<Vec<DecodedFrame>, DecoderError> {
        self.decode_with_keyframe(data, timestamp_us, false)
    }

    /// Decode one access unit. `is_keyframe` marks IDR/clean-point samples so
    /// the decoder can start cleanly (sets `MFSampleExtension_CleanPoint`).
    pub fn decode_with_keyframe(
        &mut self,
        data: &[u8],
        timestamp_us: u64,
        is_keyframe: bool,
    ) -> Result<Vec<DecodedFrame>, DecoderError> {
        if data.is_empty() {
            return Err(DecoderError::Decode(
                "empty bitstream passed to decoder at crates/decoder/src/mf.rs::decode".into(),
            ));
        }
        if !self.configured {
            if self.input_width == 0 || self.input_height == 0 {
                return Err(DecoderError::Config(
                    "decoder dimensions unknown; configure(width,height) first at crates/decoder/src/mf.rs::decode"
                        .into(),
                ));
            }
            let (w, h) = (self.input_width, self.input_height);
            let seq = extract_sequence_header(data);
            if debug_enabled() {
                eprintln!(
                    "[decoder-debug] first bitstream {} bytes, sequence_header={} bytes",
                    data.len(),
                    seq.as_ref().map(|s| s.len()).unwrap_or(0)
                );
                let mut types = Vec::new();
                let mut i = 0usize;
                while i + 3 < data.len() {
                    if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
                        if i + 3 < data.len() {
                            types.push(format!("{}@{}", data[i + 3] & 0x1F, i));
                        }
                        i += 4;
                    } else {
                        i += 1;
                    }
                }
                eprintln!("[decoder-debug] NAL types: {}", types.join(","));
            }
            self.configure_types(w, h, seq.as_deref())?;
        }
        let transform = self.transform.clone().ok_or_else(|| {
            DecoderError::Decode(
                "decoder transform missing at crates/decoder/src/mf.rs::decode".into(),
            )
        })?;
        let sample = self.build_sample(data, timestamp_us)?;
        if is_keyframe {
            let _ = unsafe { sample.SetUINT32(&MFSampleExtension_CleanPoint as *const GUID, 1) };
            if !self.seen_input {
                let _ =
                    unsafe { sample.SetUINT32(&MFSampleExtension_Discontinuity as *const GUID, 1) };
            }
        }
        self.seen_input = true;
        let mut frames = Vec::new();
        match unsafe { transform.ProcessInput(0, &sample, 0) } {
            Ok(()) => {
                if debug_enabled() {
                    eprintln!(
                        "[decoder-debug] ProcessInput ok {} bytes ts={}us key={}",
                        data.len(),
                        timestamp_us,
                        is_keyframe
                    );
                }
            }
            Err(e) if e.code() == MF_E_NOTACCEPTING => {
                self.drain_outputs(&mut frames, timestamp_us)?;
                unsafe { transform.ProcessInput(0, &sample, 0) }.map_err(|e2| {
                    DecoderError::Decode(format!(
                        "decoder '{}' ProcessInput retry hr={} at crates/decoder/src/mf.rs::decode",
                        self.mft_name,
                        hr_hex(e2.code())
                    ))
                })?;
            }
            Err(e) => {
                return Err(DecoderError::Decode(format!(
                    "decoder '{}' ProcessInput hr={} at crates/decoder/src/mf.rs::decode",
                    self.mft_name,
                    hr_hex(e.code())
                )))
            }
        }
        self.drain_outputs(&mut frames, timestamp_us)?;
        Ok(frames)
    }

    fn drain_outputs(
        &mut self,
        frames: &mut Vec<DecodedFrame>,
        timestamp_us: u64,
    ) -> Result<(), DecoderError> {
        let transform = self.transform.clone().ok_or_else(|| {
            DecoderError::Decode(
                "decoder transform missing at crates/decoder/src/mf.rs::drain_outputs".into(),
            )
        })?;
        for _ in 0..16 {
            let provides = self.output_provides_samples;
            let mut buf = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(None),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            };
            if !provides {
                let s = self.make_output_sample()?;
                buf.pSample = ManuallyDrop::new(Some(s));
            }
            let mut status = 0u32;
            let res =
                unsafe { transform.ProcessOutput(0, core::slice::from_mut(&mut buf), &mut status) };
            if debug_enabled() {
                eprintln!(
                    "[decoder-debug] ProcessOutput res={:?} dwStatus=0x{:X} has_sample={} out_dims={}x{}",
                    res.as_ref().map(|_| ()).map_err(|e| hr_hex(e.code())),
                    buf.dwStatus,
                    buf.pSample.is_some(),
                    self.out_width,
                    self.out_height
                );
            }
            let out_sample = unsafe { ManuallyDrop::take(&mut buf.pSample) };
            let events = unsafe { ManuallyDrop::take(&mut buf.pEvents) };
            drop(events);
            match res {
                Ok(()) => {
                    let sample = out_sample.ok_or_else(|| {
                        DecoderError::Decode(format!(
                            "decoder '{}' ProcessOutput returned S_OK without sample at crates/decoder/src/mf.rs::drain_outputs",
                            self.mft_name
                        ))
                    })?;
                    let frame = self.extract_decoded(&sample, timestamp_us)?;
                    frames.push(frame);
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    self.negotiate_output_type()?;
                    continue;
                }
                Err(e) => {
                    return Err(DecoderError::Decode(format!(
                        "decoder '{}' ProcessOutput hr={} dwStatus=0x{:X} at crates/decoder/src/mf.rs::drain_outputs",
                        self.mft_name,
                        hr_hex(e.code()),
                        buf.dwStatus
                    )))
                }
            }
        }
        Ok(())
    }
}

impl Drop for MfVideoDecoder {
    fn drop(&mut self) {
        if let Some(t) = self.transform.take() {
            if self.configured {
                let _ = unsafe { t.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0) };
                let _ = unsafe { t.ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0) };
            }
            drop(t);
        }
        if let Some(a) = self.activate.take() {
            let _ = unsafe { a.ShutdownObject() };
        }
        let _ = &self.platform;
    }
}
