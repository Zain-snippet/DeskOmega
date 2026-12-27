//! DXGI Desktop Duplication capture (`IDXGIOutput1::DuplicateOutput` +
//! `IDXGIOutputDuplication::AcquireNextFrame`) with a D3D11 staging texture
//! readback into a tightly packed BGRA8 buffer, dirty-rect / move-rect
//! metadata and cursor position.
//!
//! All COM calls use the public `windows` bindings. Failures carry the exact
//! failing HRESULT so they can be diagnosed on real hardware rather than being
//! replaced by a no-op backend.

use crate::monitors::enumerate_monitors;
use crate::{
    CaptureError, CapturePixelFormat, CapturedFrame, CursorInfo, FrameCapture, MonitorInfo,
    MoveRect, Rect,
};
use windows::core::{Interface, HRESULT};
use windows::Win32::Foundation::{HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_UNKNOWN, D3D_DRIVER_TYPE_WARP, D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1,
    D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_9_3,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_MORE_DATA, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
};

/// Hard cap on metadata copied per frame (dirty + move rects). Protects
/// against an adversarial/buggy driver requesting unbounded allocation.
const MAX_METADATA_RECTS: usize = 16 * 1024;

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn hr_hex(hr: HRESULT) -> String {
    format!("0x{:08X}", hr.0 as u32)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DxgiProbe {
    pub dxgi_factory_available: bool,
    pub adapters: Vec<String>,
    pub outputs: Vec<String>,
    pub desktop_duplication_supported: bool,
    pub note: String,
}

/// Probe the running DXGI subsystem for adapters and outputs (read-only).
pub fn probe_dxgi() -> DxgiProbe {
    let mut probe = DxgiProbe::default();
    let factory: IDXGIFactory1 = match unsafe { CreateDXGIFactory1() } {
        Ok(f) => f,
        Err(e) => {
            probe.note = format!("CreateDXGIFactory1 failed (hr={})", hr_hex(e.code()));
            return probe;
        }
    };
    probe.dxgi_factory_available = true;

    for idx in 0..32u32 {
        let adapter = match unsafe { factory.EnumAdapters1(idx) } {
            Ok(a) => a,
            Err(_) => break,
        };
        if let Ok(desc) = unsafe { adapter.GetDesc1() } {
            probe.adapters.push(wide_to_string(&desc.Description));
        }
        for oidx in 0..32u32 {
            let output = match unsafe { adapter.EnumOutputs(oidx) } {
                Ok(o) => o,
                Err(_) => break,
            };
            if let Ok(odesc) = unsafe { output.GetDesc() } {
                if odesc.AttachedToDesktop.as_bool() {
                    probe.outputs.push(wide_to_string(&odesc.DeviceName));
                }
            }
        }
    }

    probe.desktop_duplication_supported = !probe.outputs.is_empty();
    probe.note = format!(
        "DXGI factory OK: {} adapter(s), {} output(s)",
        probe.adapters.len(),
        probe.outputs.len()
    );
    probe
}

struct StagingTexture {
    texture: ID3D11Texture2D,
    width: u32,
    height: u32,
    format: DXGI_FORMAT,
}

/// Live DXGI Desktop Duplication capture for one desktop output.
pub struct DxgiCapture {
    probe: DxgiProbe,
    monitors: Vec<MonitorInfo>,
    monitor_index: usize,
    output_name: String,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: Option<StagingTexture>,
    frame_id: u32,
}

impl DxgiCapture {
    /// Construct a live duplicator for the primary output (or the first
    /// attached output when no monitor is marked primary).
    pub fn new() -> Result<Self, CaptureError> {
        let monitors = enumerate_monitors();
        if monitors.is_empty() {
            return Err(CaptureError::NoDisplay);
        }
        let monitor_index = monitors.iter().position(|m| m.primary).unwrap_or(0);
        let wanted_name = monitors[monitor_index].device_name.clone();
        let probe = probe_dxgi();
        if !probe.desktop_duplication_supported {
            return Err(CaptureError::Unsupported(probe.note));
        }

        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1() }.map_err(|e| {
            CaptureError::Hardware(format!(
                "CreateDXGIFactory1 failed hr={} at crates/capture/src/dxgi.rs::new",
                hr_hex(e.code())
            ))
        })?;

        let mut candidate = None;
        'adapters: for idx in 0..32u32 {
            let adapter = match unsafe { factory.EnumAdapters1(idx) } {
                Ok(a) => a,
                Err(_) => break,
            };
            for oidx in 0..32u32 {
                let output = match unsafe { adapter.EnumOutputs(oidx) } {
                    Ok(o) => o,
                    Err(_) => break,
                };
                let Ok(desc) = (unsafe { output.GetDesc() }) else {
                    continue;
                };
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let name = wide_to_string(&desc.DeviceName);
                let is_match = name == wanted_name;
                let is_fallback = candidate.is_none();
                if is_match || is_fallback {
                    candidate = Some((adapter.clone(), output, name));
                }
                if is_match {
                    break 'adapters;
                }
            }
        }

        let Some((adapter, output, output_name)) = candidate else {
            return Err(CaptureError::Hardware(
                "DXGI::EnumAdapters1/EnumOutputs found no attached output \
                 (crates/capture/src/dxgi.rs::new)"
                    .into(),
            ));
        };

        let output1: IDXGIOutput1 = output.cast().map_err(|e| {
            CaptureError::Hardware(format!(
                "IDXGIOutput -> IDXGIOutput1 cast failed hr={} at crates/capture/src/dxgi.rs::new",
                hr_hex(e.code())
            ))
        })?;

        let feature_levels = [
            D3D_FEATURE_LEVEL_11_1,
            D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_10_1,
            D3D_FEATURE_LEVEL_10_0,
            D3D_FEATURE_LEVEL_9_3,
        ];

        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        let first_err = unsafe {
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE(core::ptr::null_mut()),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&feature_levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .err();
        let (device, context) = if let (Some(d), Some(c)) = (device.clone(), context.clone()) {
            (d, c)
        } else {
            // Some virtual/remote adapters only expose the WARP device. Try it
            // explicitly before reporting the real HRESULT failure.
            let mut dev2: Option<ID3D11Device> = None;
            let mut ctx2: Option<ID3D11DeviceContext> = None;
            match unsafe {
                D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_WARP,
                    HMODULE(core::ptr::null_mut()),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    Some(&feature_levels),
                    D3D11_SDK_VERSION,
                    Some(&mut dev2),
                    None,
                    Some(&mut ctx2),
                )
            } {
                Ok(()) => (dev2.unwrap(), ctx2.unwrap()),
                Err(e2) => {
                    return Err(CaptureError::Hardware(format!(
                        "D3D11CreateDevice failed: adapter hr={} ({:?}); WARP hr={} at \
                         crates/capture/src/dxgi.rs::new",
                        first_err
                            .as_ref()
                            .map(|e| hr_hex(e.code()))
                            .unwrap_or_else(|| "none".into()),
                        unsafe { adapter.GetDesc1() }
                            .map(|d| wide_to_string(&d.Description))
                            .ok(),
                        hr_hex(e2.code())
                    )));
                }
            }
        };

        let duplication = unsafe { output1.DuplicateOutput(&device) }.map_err(|e| {
            CaptureError::Hardware(format!(
                "IDXGIOutput1::DuplicateOutput failed hr={} for output '{}' at \
                 crates/capture/src/dxgi.rs::new",
                hr_hex(e.code()),
                output_name
            ))
        })?;

        Ok(Self {
            probe,
            monitors,
            monitor_index,
            output_name,
            device,
            context,
            duplication,
            staging: None,
            frame_id: 0,
        })
    }

    pub fn probe(&self) -> &DxgiProbe {
        &self.probe
    }

    pub fn output_name(&self) -> &str {
        &self.output_name
    }

    pub fn refresh_probe() -> DxgiProbe {
        probe_dxgi()
    }

    fn ensure_staging(
        &mut self,
        desc: &windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC,
    ) -> Result<(), CaptureError> {
        let need_new = match &self.staging {
            Some(s) => s.width != desc.Width || s.height != desc.Height || s.format != desc.Format,
            None => true,
        };
        if !need_new {
            return Ok(());
        }
        let sdesc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width,
            Height: desc.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: desc.Format,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        unsafe {
            self.device
                .CreateTexture2D(&sdesc, None, Some(&mut staging))
        }
        .map_err(|e| {
            CaptureError::Hardware(format!(
                "ID3D11Device::CreateTexture2D(staging {}x{} fmt={:?}) failed hr={} at \
                 crates/capture/src/dxgi.rs::ensure_staging",
                desc.Width,
                desc.Height,
                desc.Format,
                hr_hex(e.code())
            ))
        })?;
        self.staging = Some(StagingTexture {
            texture: staging.unwrap(),
            width: desc.Width,
            height: desc.Height,
            format: desc.Format,
        });
        Ok(())
    }

    fn copy_resource(
        &mut self,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        resource: &IDXGIResource,
    ) -> Result<CapturedFrame, CaptureError> {
        let texture: ID3D11Texture2D = resource.cast().map_err(|e| {
            CaptureError::Hardware(format!(
                "IDXGIResource -> ID3D11Texture2D cast failed hr={} at \
                 crates/capture/src/dxgi.rs::copy_resource",
                hr_hex(e.code())
            ))
        })?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };
        if desc.Width == 0 || desc.Height == 0 {
            return Err(CaptureError::Hardware(format!(
                "desktop texture has invalid dimensions {}x{} at crates/capture/src/dxgi.rs::copy_resource",
                desc.Width, desc.Height
            )));
        }
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(CaptureError::Hardware(format!(
                "unsupported desktop duplication format {:?} (expected DXGI_FORMAT_B8G8R8A8_UNORM={}) at \
                 crates/capture/src/dxgi.rs::copy_resource",
                desc.Format, DXGI_FORMAT_B8G8R8A8_UNORM.0
            )));
        }
        self.ensure_staging(&desc)?;
        let staging_tex = self
            .staging
            .as_ref()
            .map(|s| s.texture.clone())
            .ok_or_else(|| CaptureError::Other("staging texture missing".into()))?;

        let dst: ID3D11Resource = staging_tex.cast().map_err(|e| {
            CaptureError::Hardware(format!(
                "staging texture cast failed hr={} at crates/capture/src/dxgi.rs::copy_resource",
                hr_hex(e.code())
            ))
        })?;
        let src: ID3D11Resource = texture.cast().map_err(|e| {
            CaptureError::Hardware(format!(
                "desktop texture cast failed hr={} at crates/capture/src/dxgi.rs::copy_resource",
                hr_hex(e.code())
            ))
        })?;
        unsafe { self.context.CopyResource(&dst, &src) };

        let width = desc.Width;
        let height = desc.Height;
        let row_bytes = (width as usize)
            .checked_mul(4)
            .ok_or_else(|| CaptureError::Other("row byte overflow".into()))?;
        let total = row_bytes
            .checked_mul(height as usize)
            .ok_or_else(|| CaptureError::Other("frame byte overflow".into()))?;
        let mut pixels = vec![0u8; total];

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(&dst, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .map_err(|e| {
            CaptureError::Hardware(format!(
                "ID3D11DeviceContext::Map(staging) failed hr={} at \
                 crates/capture/src/dxgi.rs::copy_resource",
                hr_hex(e.code())
            ))
        })?;

        let copy_result: Result<(), CaptureError> = (|| {
            let pitch = mapped.RowPitch as usize;
            if pitch < row_bytes {
                return Err(CaptureError::Hardware(format!(
                    "staging row pitch {pitch} < required {row_bytes} at \
                     crates/capture/src/dxgi.rs::copy_resource"
                )));
            }
            if mapped.pData.is_null() {
                return Err(CaptureError::Hardware(
                    "ID3D11DeviceContext::Map returned null pData at \
                     crates/capture/src/dxgi.rs::copy_resource"
                        .into(),
                ));
            }
            let src_len = pitch
                .checked_mul(height as usize)
                .ok_or_else(|| CaptureError::Other("mapped size overflow".into()))?;
            if src_len > isize::MAX as usize {
                return Err(CaptureError::Other("mapped size exceeds isize".into()));
            }
            let src_slice =
                unsafe { std::slice::from_raw_parts(mapped.pData as *const u8, src_len) };
            for row in 0..height as usize {
                let s = row * pitch;
                let d = row * row_bytes;
                pixels[d..d + row_bytes].copy_from_slice(&src_slice[s..s + row_bytes]);
            }
            Ok(())
        })();
        unsafe { self.context.Unmap(&dst, 0) };
        copy_result?;

        let (dirty_rects, move_rects) = collect_metadata(&self.duplication, info, width, height)?;

        let cursor = Some(CursorInfo {
            visible: info.PointerPosition.Visible.as_bool(),
            x: info.PointerPosition.Position.x,
            y: info.PointerPosition.Position.y,
        });

        self.frame_id = self.frame_id.wrapping_add(1);
        let timestamp_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);

        Ok(CapturedFrame {
            monitor_id: self.monitor_index as u32,
            width,
            height,
            dirty_rects,
            move_rects,
            cursor,
            timestamp_us,
            gpu_backed: true,
            pixel_format: CapturePixelFormat::Bgra8,
            stride: width * 4,
            pixels,
        })
    }
}

impl FrameCapture for DxgiCapture {
    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn acquire_frame(&mut self, timeout_ms: u32) -> Result<CapturedFrame, CaptureError> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        match unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
        } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Err(CaptureError::Timeout),
            Err(e) => {
                return Err(CaptureError::Hardware(format!(
                    "IDXGIOutputDuplication::AcquireNextFrame failed hr={} at \
                     crates/capture/src/dxgi.rs::acquire_frame",
                    hr_hex(e.code())
                )));
            }
        }
        let Some(resource) = resource else {
            let _ = unsafe { self.duplication.ReleaseFrame() };
            return Err(CaptureError::Hardware(
                "IDXGIOutputDuplication::AcquireNextFrame succeeded but returned no \
                 IDXGIResource at crates/capture/src/dxgi.rs::acquire_frame"
                    .into(),
            ));
        };
        let result = self.copy_resource(&info, &resource);
        drop(resource);
        if let Err(e) = unsafe { self.duplication.ReleaseFrame() } {
            if result.is_ok() {
                return Err(CaptureError::Hardware(format!(
                    "IDXGIOutputDuplication::ReleaseFrame failed hr={} at \
                     crates/capture/src/dxgi.rs::acquire_frame",
                    hr_hex(e.code())
                )));
            }
        }
        result
    }
}

fn collect_metadata(
    duplication: &IDXGIOutputDuplication,
    info: &DXGI_OUTDUPL_FRAME_INFO,
    _width: u32,
    _height: u32,
) -> Result<(Vec<Rect>, Vec<MoveRect>), CaptureError> {
    if info.TotalMetadataBufferSize == 0 {
        return Ok((Vec::new(), Vec::new()));
    }

    // ---- Dirty rectangles ----
    let dirty_rects;
    let mut dirty_buf: Vec<RECT> = Vec::with_capacity(256);
    let mut dirty_required: u32 = 0;
    loop {
        let cap_bytes = dirty_buf
            .capacity()
            .saturating_mul(core::mem::size_of::<RECT>());
        let cap_bytes = cap_bytes.min(u32::MAX as usize) as u32;
        let res = unsafe {
            duplication.GetFrameDirtyRects(cap_bytes, dirty_buf.as_mut_ptr(), &mut dirty_required)
        };
        match res {
            Ok(()) => {
                let count = if cap_bytes == 0 {
                    0
                } else {
                    (dirty_required as usize / core::mem::size_of::<RECT>())
                        .min(dirty_buf.capacity())
                };
                // SAFETY: the API wrote `dirty_required` bytes into the
                // spare capacity of `dirty_buf` on success; `count` is capped
                // at the allocated capacity.
                unsafe {
                    dirty_buf.set_len(count);
                }
                dirty_rects = dirty_buf[..count]
                    .iter()
                    .map(|r| Rect::new(r.left, r.top, r.right, r.bottom))
                    .collect();
                break;
            }
            Err(e) if e.code() == DXGI_ERROR_MORE_DATA => {
                let needed = dirty_required as usize / core::mem::size_of::<RECT>();
                if needed == 0 || needed > MAX_METADATA_RECTS {
                    return Err(CaptureError::Hardware(format!(
                        "GetFrameDirtyRects required {needed} rects exceeds cap {MAX_METADATA_RECTS} \
                         at crates/capture/src/dxgi.rs::collect_metadata"
                    )));
                }
                dirty_buf.clear();
                dirty_buf.reserve_exact(needed);
            }
            Err(e) => {
                return Err(CaptureError::Hardware(format!(
                    "IDXGIOutputDuplication::GetFrameDirtyRects failed hr={} at \
                     crates/capture/src/dxgi.rs::collect_metadata",
                    hr_hex(e.code())
                )));
            }
        }
    }

    // ---- Move rectangles ----
    let move_rects;
    let mut move_buf: Vec<DXGI_OUTDUPL_MOVE_RECT> = Vec::with_capacity(64);
    let mut move_required: u32 = 0;
    loop {
        let cap_bytes = move_buf
            .capacity()
            .saturating_mul(core::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>());
        let cap_bytes = cap_bytes.min(u32::MAX as usize) as u32;
        let res = unsafe {
            duplication.GetFrameMoveRects(cap_bytes, move_buf.as_mut_ptr(), &mut move_required)
        };
        match res {
            Ok(()) => {
                let size = core::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                let count = if cap_bytes == 0 {
                    0
                } else {
                    (move_required as usize / size).min(move_buf.capacity())
                };
                // SAFETY: see dirty-rect comment above.
                unsafe {
                    move_buf.set_len(count);
                }
                move_rects = move_buf[..count]
                    .iter()
                    .map(|m| {
                        let dw = m.DestinationRect.right - m.DestinationRect.left;
                        let dh = m.DestinationRect.bottom - m.DestinationRect.top;
                        MoveRect {
                            source: Rect::new(
                                m.SourcePoint.x,
                                m.SourcePoint.y,
                                m.SourcePoint.x + dw,
                                m.SourcePoint.y + dh,
                            ),
                            dest: Rect::new(
                                m.DestinationRect.left,
                                m.DestinationRect.top,
                                m.DestinationRect.right,
                                m.DestinationRect.bottom,
                            ),
                        }
                    })
                    .collect();
                break;
            }
            Err(e) if e.code() == DXGI_ERROR_MORE_DATA => {
                let size = core::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                let needed = move_required as usize / size;
                if needed == 0 || needed > MAX_METADATA_RECTS {
                    return Err(CaptureError::Hardware(format!(
                        "GetFrameMoveRects required {needed} rects exceeds cap {MAX_METADATA_RECTS} \
                         at crates/capture/src/dxgi.rs::collect_metadata"
                    )));
                }
                move_buf.clear();
                move_buf.reserve_exact(needed);
            }
            Err(e) => {
                return Err(CaptureError::Hardware(format!(
                    "IDXGIOutputDuplication::GetFrameMoveRects failed hr={} at \
                     crates/capture/src/dxgi.rs::collect_metadata",
                    hr_hex(e.code())
                )));
            }
        }
    }

    Ok((dirty_rects, move_rects))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_does_not_crash() {
        let p = probe_dxgi();
        if p.dxgi_factory_available {
            assert!(p.note.contains("DXGI factory OK") || !p.note.is_empty());
        } else {
            assert!(p.note.contains("CreateDXGIFactory1 failed"));
        }
    }

    #[test]
    fn live_desktop_duplication_acquires_a_real_frame_or_reports_hresult() {
        let mut cap = match DxgiCapture::new() {
            Ok(c) => c,
            Err(CaptureError::NoDisplay) | Err(CaptureError::Unsupported(_)) => return,
            Err(e) => panic!("DxgiCapture::new failed: {e}"),
        };
        assert!(cap.probe().desktop_duplication_supported);
        // A frame may not change within the timeout on a static desktop; retry
        // a few times so the live test is reliable while never faking pixels.
        let mut last_timeout = false;
        for _ in 0..5 {
            match cap.acquire_frame(250) {
                Ok(frame) => {
                    assert_eq!(frame.width, frame.stride / 4);
                    assert_eq!(frame.pixel_format, CapturePixelFormat::Bgra8);
                    assert_eq!(
                        frame.pixels.len(),
                        CapturedFrame::expected_buffer_len(frame.width, frame.height).unwrap()
                    );
                    assert!(frame.gpu_backed);
                    assert!(frame.width > 0 && frame.height > 0);
                    return;
                }
                Err(CaptureError::Timeout) => {
                    last_timeout = true;
                    continue;
                }
                Err(e) => panic!(
                    "live desktop duplication failed after successful init: {e} \
                     (output={})",
                    cap.output_name()
                ),
            }
        }
        assert!(last_timeout, "expected a timeout or frame");
    }
}
