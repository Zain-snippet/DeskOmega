//! WASAPI loopback capture and default-endpoint playback.
//!
//! Capture uses shared-mode loopback on the default render endpoint so remote
//! viewers hear system audio without a virtual cable. Playback writes decoded
//! PCM to the default render endpoint. Both convert between the device mix
//! format and the 48 kHz mono PCM used by the Opus codec using bounded linear
//! resampling. All calls return `Result`; missing devices or non-interactive
//! sessions surface as `AudioError::Wasapi` rather than panicking.

use crate::{AudioError, AUDIO_SAMPLE_RATE};
use core::ffi::c_void;
use core::ptr::null_mut;
use std::time::Duration;
use windows::core::GUID;
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::Media::Audio::{
    eCapture, eConsole, eRender, EDataFlow, IAudioCaptureClient, IAudioClient, IAudioRenderClient,
    IMMDeviceEnumerator, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_LOOPBACK, AUDCLNT_STREAMFLAGS_NOPERSIST, WAVEFORMATEX,
    WAVEFORMATEXTENSIBLE,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_MULTITHREADED,
};

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

const SUBTYPE_PCM: GUID = GUID::from_u128(0x00000001_0000_0010_8000_00aa00389b71);
const SUBTYPE_IEEE_FLOAT: GUID = GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);

/// RAII COM initialiser for the audio thread.
struct ComGuard {
    should_uninitialize: bool,
}

impl ComGuard {
    fn init() -> Result<Self, AudioError> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninitialize: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Another library already initialised this thread with a
            // different apartment model; COM is still usable.
            Ok(Self {
                should_uninitialize: false,
            })
        } else {
            Err(AudioError::Wasapi(format!("CoInitializeEx failed: {hr:?}")))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninitialize {
            unsafe { CoUninitialize() };
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PcmFormat {
    sample_rate: u32,
    channels: u16,
    bits: u16,
    is_float: bool,
    block_align: u16,
}

fn format_from_waveformat_ptr(ptr: *const WAVEFORMATEX) -> Result<PcmFormat, AudioError> {
    if ptr.is_null() {
        return Err(AudioError::Wasapi("null WAVEFORMATEX".into()));
    }
    let base = unsafe { *ptr };
    // WAVEFORMATEX is `repr(packed)`: copy fields to locals before taking
    // references to them (format! borrows its arguments).
    let format_tag = base.wFormatTag;
    let base_bits = base.wBitsPerSample;
    let channels = base.nChannels;
    let block_align = base.nBlockAlign;
    let sample_rate = base.nSamplesPerSec;
    let cb_size = base.cbSize;
    let (tag, bits) = match format_tag {
        WAVE_FORMAT_PCM => (WAVE_FORMAT_PCM, base_bits),
        WAVE_FORMAT_IEEE_FLOAT => (WAVE_FORMAT_IEEE_FLOAT, base_bits),
        WAVE_FORMAT_EXTENSIBLE => {
            if cb_size < 22 {
                return Err(AudioError::Wasapi("truncated WAVEFORMATEXTENSIBLE".into()));
            }
            let ext = unsafe { ptr.cast::<WAVEFORMATEXTENSIBLE>().read_unaligned() };
            let sub = ext.SubFormat;
            let tag = if sub == SUBTYPE_IEEE_FLOAT {
                WAVE_FORMAT_IEEE_FLOAT
            } else if sub == SUBTYPE_PCM {
                WAVE_FORMAT_PCM
            } else {
                return Err(AudioError::Wasapi(
                    "unsupported extensible subformat".into(),
                ));
            };
            (tag, base_bits)
        }
        other => {
            return Err(AudioError::Wasapi(format!(
                "unsupported mix format tag 0x{other:04X}"
            )))
        }
    };
    let is_float = tag == WAVE_FORMAT_IEEE_FLOAT;
    if is_float && bits != 32 {
        return Err(AudioError::Wasapi(format!(
            "unsupported float bit depth {bits}"
        )));
    }
    if !is_float && !matches!(bits, 16 | 24 | 32) {
        return Err(AudioError::Wasapi(format!(
            "unsupported PCM bit depth {bits}"
        )));
    }
    if channels == 0 || channels > 8 {
        return Err(AudioError::Wasapi(format!(
            "unsupported channel count {channels}"
        )));
    }
    let expected_block_align = (channels as u32 * bits as u32) / 8;
    if block_align as u32 != expected_block_align || block_align == 0 {
        return Err(AudioError::Wasapi("inconsistent block alignment".into()));
    }
    if sample_rate == 0 {
        return Err(AudioError::Wasapi("zero sample rate".into()));
    }
    Ok(PcmFormat {
        sample_rate,
        channels,
        bits,
        is_float,
        block_align,
    })
}

#[inline]
fn decode_sample(bytes: &[u8], bits: u16, is_float: bool) -> f32 {
    if is_float {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        f32::from_le_bytes(arr)
    } else {
        match bits {
            16 => {
                let arr = [bytes[0], bytes[1]];
                i16::from_le_bytes(arr) as f32 / 32_768.0
            }
            24 => {
                let mut v =
                    (bytes[0] as i32) | ((bytes[1] as i32) << 8) | ((bytes[2] as i32) << 16);
                if v & 0x0080_0000 != 0 {
                    v |= !0x00FF_FFFF;
                }
                v as f32 / 8_388_608.0
            }
            32 => {
                let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
                i32::from_le_bytes(arr) as f32 / 2_147_483_648.0
            }
            _ => 0.0,
        }
    }
}

#[inline]
fn f32_to_i16(sample: f32) -> i16 {
    (sample.clamp(-1.0, 1.0) * 32_767.0).round() as i16
}

/// Stateful linear resampler from an arbitrary input rate to a target rate.
struct LinearResampler {
    step: f64,
    buf: Vec<f32>,
    pos: f64,
    passthrough: bool,
}

impl LinearResampler {
    fn new(in_rate: u32, out_rate: u32) -> Self {
        Self {
            step: in_rate as f64 / out_rate as f64,
            buf: Vec::new(),
            pos: 0.0,
            passthrough: in_rate == out_rate,
        }
    }

    fn push(&mut self, samples: &[f32], out: &mut Vec<i16>) {
        if self.passthrough {
            out.extend(samples.iter().map(|&s| f32_to_i16(s)));
            return;
        }
        self.buf.extend_from_slice(samples);
        loop {
            let i = self.pos.floor() as usize;
            if i + 1 >= self.buf.len() {
                break;
            }
            let frac = (self.pos - i as f64) as f32;
            let s = self.buf[i] * (1.0 - frac) + self.buf[i + 1] * frac;
            out.push(f32_to_i16(s));
            self.pos += self.step;
        }
        let drop = self.pos.floor() as usize;
        if drop > 0 && drop <= self.buf.len() {
            self.buf.drain(..drop);
            self.pos -= drop as f64;
        }
    }
}

fn mix_format_and_free(
    client: &IAudioClient,
) -> Result<(PcmFormat, *mut WAVEFORMATEX), AudioError> {
    let mix_ptr = unsafe { client.GetMixFormat() }
        .map_err(|e| AudioError::Wasapi(format!("GetMixFormat: {e:?}")))?;
    match format_from_waveformat_ptr(mix_ptr) {
        Ok(format) => Ok((format, mix_ptr)),
        Err(e) => {
            unsafe { CoTaskMemFree(Some(mix_ptr as *const c_void)) };
            Err(e)
        }
    }
}

fn default_endpoint() -> Result<IMMDeviceEnumerator, AudioError> {
    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
        .map_err(|e| AudioError::Wasapi(format!("MMDeviceEnumerator: {e:?}")))
}

/// WASAPI shared-mode loopback capture of the default render endpoint.
pub struct WasapiCapture {
    _com: ComGuard,
    client: IAudioClient,
    capture: IAudioCaptureClient,
    format: PcmFormat,
    resampler: LinearResampler,
    packets: u64,
    silent_packets: u64,
}

impl WasapiCapture {
    pub fn new_loopback() -> Result<Self, AudioError> {
        Self::new_capture(eRender, true)
    }

    /// WASAPI shared-mode capture of the default capture (microphone) endpoint.
    pub fn new_microphone() -> Result<Self, AudioError> {
        Self::new_capture(eCapture, false)
    }

    fn new_capture(flow: EDataFlow, loopback: bool) -> Result<Self, AudioError> {
        let com = ComGuard::init()?;
        let enumerator = default_endpoint()?;
        let device = unsafe { enumerator.GetDefaultAudioEndpoint(flow, eConsole) }
            .map_err(|e| AudioError::Wasapi(format!("GetDefaultAudioEndpoint: {e:?}")))?;
        let client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(format!("Activate(IAudioClient): {e:?}")))?;
        let (format, mix_ptr) = mix_format_and_free(&client)?;
        let stream_flags = AUDCLNT_STREAMFLAGS_NOPERSIST
            | if loopback {
                AUDCLNT_STREAMFLAGS_LOOPBACK
            } else {
                0
            };
        let init_result = unsafe {
            client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                stream_flags,
                2_000_000, // 200 ms shared buffer
                0,
                mix_ptr,
                None,
            )
        };
        unsafe { CoTaskMemFree(Some(mix_ptr as *const c_void)) };
        init_result.map_err(|e| AudioError::Wasapi(format!("Initialize(capture): {e:?}")))?;
        let capture: IAudioCaptureClient = unsafe { client.GetService() }
            .map_err(|e| AudioError::Wasapi(format!("GetService(IAudioCaptureClient): {e:?}")))?;
        unsafe { client.Start() }
            .map_err(|e| AudioError::Wasapi(format!("Start(capture): {e:?}")))?;
        Ok(Self {
            _com: com,
            client,
            capture,
            format,
            resampler: LinearResampler::new(format.sample_rate, AUDIO_SAMPLE_RATE),
            packets: 0,
            silent_packets: 0,
        })
    }

    pub fn device_sample_rate(&self) -> u32 {
        self.format.sample_rate
    }

    pub fn device_channels(&self) -> u16 {
        self.format.channels
    }

    pub fn packets_captured(&self) -> u64 {
        self.packets
    }

    pub fn silent_packets(&self) -> u64 {
        self.silent_packets
    }

    fn packet_to_mono(&self, bytes: &[u8], frames: usize) -> Result<Vec<f32>, AudioError> {
        let channels = self.format.channels as usize;
        let bytes_per_sample = (self.format.bits / 8) as usize;
        let frame_bytes = self.format.block_align as usize;
        let needed = frames
            .checked_mul(frame_bytes)
            .ok_or_else(|| AudioError::Wasapi("packet size overflow".into()))?;
        if bytes.len() < needed {
            return Err(AudioError::Wasapi(format!(
                "capture packet shorter than frames*block_align ({}/{needed})",
                bytes.len()
            )));
        }
        let mut mono = Vec::with_capacity(frames);
        for f in 0..frames {
            let base = f * frame_bytes;
            let mut acc = 0.0f32;
            for c in 0..channels {
                let off = base + c * bytes_per_sample;
                acc += decode_sample(
                    &bytes[off..off + bytes_per_sample],
                    self.format.bits,
                    self.format.is_float,
                );
            }
            mono.push(acc / channels as f32);
        }
        Ok(mono)
    }

    /// Drain all currently available loopback packets and return 48 kHz mono
    /// i16 samples (possibly empty).
    pub fn read_available(&mut self) -> Result<Vec<i16>, AudioError> {
        let mut mono_out = Vec::new();
        loop {
            let packet_frames = unsafe { self.capture.GetNextPacketSize() }
                .map_err(|e| AudioError::Wasapi(format!("GetNextPacketSize: {e:?}")))?;
            if packet_frames == 0 {
                break;
            }
            let mut data: *mut u8 = null_mut();
            let mut frames: u32 = 0;
            let mut flags: u32 = 0;
            let get = unsafe {
                self.capture
                    .GetBuffer(&mut data, &mut frames, &mut flags, None, None)
            };
            if let Err(e) = get {
                return Err(AudioError::Wasapi(format!("GetBuffer(capture): {e:?}")));
            }
            let silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0 || data.is_null();
            let mono = if silent {
                self.silent_packets += 1;
                vec![0.0f32; frames as usize]
            } else {
                let len = frames as usize * self.format.block_align as usize;
                let bytes = unsafe { core::slice::from_raw_parts(data, len) };
                self.packet_to_mono(bytes, frames as usize)?
            };
            let release = unsafe { self.capture.ReleaseBuffer(frames) };
            release.map_err(|e| AudioError::Wasapi(format!("ReleaseBuffer(capture): {e:?}")))?;
            if !mono.is_empty() {
                self.resampler.push(&mono, &mut mono_out);
                self.packets += 1;
            }
        }
        Ok(mono_out)
    }
}

impl Drop for WasapiCapture {
    fn drop(&mut self) {
        let _ = unsafe { self.client.Stop() };
    }
}

/// WASAPI shared-mode render stream to the default playback endpoint.
pub struct WasapiPlayback {
    _com: ComGuard,
    client: IAudioClient,
    render: IAudioRenderClient,
    format: PcmFormat,
    resampler: LinearResampler,
    frames_written: u64,
}

impl WasapiPlayback {
    pub fn new_default() -> Result<Self, AudioError> {
        let com = ComGuard::init()?;
        let enumerator = default_endpoint()?;
        let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
            .map_err(|e| AudioError::Wasapi(format!("GetDefaultAudioEndpoint(render): {e:?}")))?;
        let client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(format!("Activate(IAudioClient): {e:?}")))?;
        let (format, mix_ptr) = mix_format_and_free(&client)?;
        let init_result = unsafe {
            client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_NOPERSIST,
                1_000_000, // 100 ms shared buffer
                0,
                mix_ptr,
                None,
            )
        };
        unsafe { CoTaskMemFree(Some(mix_ptr as *const c_void)) };
        init_result.map_err(|e| AudioError::Wasapi(format!("Initialize(render): {e:?}")))?;
        let render: IAudioRenderClient = unsafe { client.GetService() }
            .map_err(|e| AudioError::Wasapi(format!("GetService(IAudioRenderClient): {e:?}")))?;
        unsafe { client.Start() }
            .map_err(|e| AudioError::Wasapi(format!("Start(render): {e:?}")))?;
        Ok(Self {
            _com: com,
            client,
            render,
            format,
            resampler: LinearResampler::new(AUDIO_SAMPLE_RATE, format.sample_rate),
            frames_written: 0,
        })
    }

    pub fn device_sample_rate(&self) -> u32 {
        self.format.sample_rate
    }

    pub fn device_channels(&self) -> u16 {
        self.format.channels
    }

    pub fn frames_written(&self) -> u64 {
        self.frames_written
    }

    fn encode_frame_samples(&self, samples: &[i16], out: &mut Vec<u8>) {
        let channels = self.format.channels as usize;
        for &sample in samples {
            for _ in 0..channels {
                if self.format.is_float {
                    let f = sample as f32 / 32_768.0;
                    out.extend_from_slice(&f.to_le_bytes());
                } else {
                    match self.format.bits {
                        16 => out.extend_from_slice(&sample.to_le_bytes()),
                        24 => {
                            let v = (sample as i32) << 8;
                            out.extend_from_slice(&v.to_le_bytes()[..3]);
                        }
                        32 => {
                            let v = (sample as i32) << 16;
                            out.extend_from_slice(&v.to_le_bytes());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// Write 48 kHz mono i16 PCM to the default render endpoint, blocking
    /// until the shared buffer accepted all samples.
    pub fn write_pcm(&mut self, mono_48k: &[i16]) -> Result<(), AudioError> {
        if mono_48k.is_empty() {
            return Ok(());
        }
        let input: Vec<f32> = mono_48k.iter().map(|&s| s as f32 / 32_768.0).collect();
        let mut at_device_rate = Vec::new();
        self.resampler.push(&input, &mut at_device_rate);
        if at_device_rate.is_empty() {
            return Ok(());
        }
        let mut bytes = Vec::with_capacity(at_device_rate.len() * self.format.block_align as usize);
        self.encode_frame_samples(&at_device_rate, &mut bytes);

        let frame_bytes = self.format.block_align as usize;
        let total_frames = at_device_rate.len();
        let buffer_frames = unsafe { self.client.GetBufferSize() }
            .map_err(|e| AudioError::Wasapi(format!("GetBufferSize: {e:?}")))?
            as usize;
        if buffer_frames == 0 {
            return Err(AudioError::Wasapi("zero render buffer".into()));
        }
        let mut written_frames = 0usize;
        while written_frames < total_frames {
            let padding = unsafe { self.client.GetCurrentPadding() }
                .map_err(|e| AudioError::Wasapi(format!("GetCurrentPadding: {e:?}")))?
                as usize;
            let available = buffer_frames.saturating_sub(padding);
            if available == 0 {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            let n = available.min(total_frames - written_frames);
            let ptr = unsafe { self.render.GetBuffer(n as u32) }
                .map_err(|e| AudioError::Wasapi(format!("GetBuffer(render): {e:?}")))?;
            if !ptr.is_null() {
                let src = &bytes[written_frames * frame_bytes..(written_frames + n) * frame_bytes];
                unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len()) };
            }
            unsafe { self.render.ReleaseBuffer(n as u32, 0) }
                .map_err(|e| AudioError::Wasapi(format!("ReleaseBuffer(render): {e:?}")))?;
            written_frames += n;
            self.frames_written += n as u64;
        }
        Ok(())
    }
}

impl Drop for WasapiPlayback {
    fn drop(&mut self) {
        let _ = unsafe { self.client.Stop() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampler_preserves_constant_and_length() {
        let mut up = LinearResampler::new(24_000, 48_000);
        let mut out = Vec::new();
        up.push(&vec![0.5f32; 480], &mut out);
        // 480 samples at 24 kHz -> 960 samples at 48 kHz (allowing edge).
        assert!(out.len() >= 950 && out.len() <= 961, "got {}", out.len());
        assert!(out.iter().all(|&s| (s as i32 - 16_384).abs() <= 2));
        let mut same = LinearResampler::new(48_000, 48_000);
        out.clear();
        same.push(&[0.25, -0.25, 1.0, -1.0], &mut out);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0], 8192);
        assert_eq!(out[1], -8192);
        assert_eq!(out[2], 32767);
        assert_eq!(out[3], -32767);
    }

    #[test]
    fn format_parser_rejects_bad_formats() {
        let bad = WAVEFORMATEX {
            wFormatTag: 0x1234,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 0,
            nBlockAlign: 4,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        assert!(format_from_waveformat_ptr(&bad).is_err());
        let good = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 192_000,
            nBlockAlign: 4,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        let f = format_from_waveformat_ptr(&good).unwrap();
        assert_eq!(f.channels, 2);
        assert!(!f.is_float);
        assert_eq!(f.block_align, 4);
    }

    #[test]
    fn wasapi_construction_fails_gracefully_without_device() {
        // On a machine without an audio endpoint these return Err; on a real
        // desktop they succeed. Neither path may panic.
        let _ = WasapiCapture::new_loopback().map(|mut c| {
            let _ = c.read_available();
        });
        let _ = WasapiCapture::new_microphone().map(|mut c| {
            let _ = c.read_available();
        });
        let _ = WasapiPlayback::new_default().map(|mut p| {
            let _ = p.write_pcm(&[0i16; 960]);
        });
    }
}
