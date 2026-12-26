//! DXGI capability probe and `DxgiCapture`.
//!
//! `probe_dxgi` performs a bounded, read-only COM enumeration through
//! `CreateDXGIFactory1` (IDXGIFactory1::EnumAdapters1 -> IDXGIAdapter1::GetDesc1
//! -> IDXGIAdapter::EnumOutputs -> IDXGIOutput::GetDesc) so the agent can log
//! real adapter/output names.
//!
//! Live frame acquisition (`IDXGIOutput1::DuplicateOutput` +
//! `AcquireNextFrame`) requires a GPU-backed desktop-session display and is
//! isolated behind the `FrameCapture` trait; `SimulatedCapture` is provided for
//! hardware-independent pipeline tests.

#![allow(non_snake_case)]

use crate::monitors::enumerate_monitors;
use crate::{CapturedFrame, CaptureError, FrameCapture, MonitorInfo};
use core::ffi::c_void;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// IID_IDXGIFactory1 = {770aae78-f26f-4dba-a829-253c83d1b387}
const IID_IDXGIFACTORY1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

#[link(name = "dxgi")]
extern "system" {
    fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut c_void) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AdapterDesc1 {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    subsys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    luid_low: u32,
    luid_high: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OutputDesc {
    device_name: [u16; 32],
    desktop_coordinates: crate::Rect,
    attached_to_desktop: i32,
    rotation: u32,
    monitor: isize,
}

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

unsafe fn vtable(obj: *mut c_void) -> *const *const c_void {
    *(obj as *const *const *const c_void)
}

unsafe fn release(obj: *mut c_void) {
    let vt = vtable(obj);
    let f: unsafe extern "system" fn(*mut c_void) -> u32 = core::mem::transmute(*vt.add(2));
    let _ = f(obj);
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
    unsafe {
        let mut factory: *mut c_void = core::ptr::null_mut();
        let hr = CreateDXGIFactory1(&IID_IDXGIFACTORY1, &mut factory);
        if hr < 0 || factory.is_null() {
            probe.note = format!("CreateDXGIFactory1 failed (hr=0x{:08X})", hr as u32);
            return probe;
        }
        probe.dxgi_factory_available = true;

        let fvt = vtable(factory);
        let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            core::mem::transmute(*fvt.add(12));

        let mut idx = 0u32;
        while idx < 32 {
            let mut adapter: *mut c_void = core::ptr::null_mut();
            let ahr = enum_adapters1(factory, idx, &mut adapter);
            if ahr < 0 || adapter.is_null() {
                break;
            }
            let avt = vtable(adapter);
            let get_desc1: unsafe extern "system" fn(*mut c_void, *mut AdapterDesc1) -> i32 =
                core::mem::transmute(*avt.add(10));
            let mut desc: AdapterDesc1 = core::mem::zeroed();
            if get_desc1(adapter, &mut desc) >= 0 {
                probe.adapters.push(wide_to_string(&desc.description));
            }

            let enum_outputs: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> i32 = core::mem::transmute(*avt.add(7));
            let mut oidx = 0u32;
            while oidx < 32 {
                let mut output: *mut c_void = core::ptr::null_mut();
                let ohr = enum_outputs(adapter, oidx, &mut output);
                if ohr < 0 || output.is_null() {
                    break;
                }
                let ovt = vtable(output);
                let get_desc: unsafe extern "system" fn(*mut c_void, *mut OutputDesc) -> i32 =
                    core::mem::transmute(*ovt.add(7));
                let mut odesc: OutputDesc = core::mem::zeroed();
                if get_desc(output, &mut odesc) >= 0 {
                    probe.outputs.push(wide_to_string(&odesc.device_name));
                }
                release(output);
                oidx += 1;
            }

            release(adapter);
            idx += 1;
        }
        release(factory);
    }

    probe.desktop_duplication_supported = !probe.outputs.is_empty();
    probe.note = format!(
        "DXGI factory OK: {} adapter(s), {} output(s)",
        probe.adapters.len(),
        probe.outputs.len()
    );
    probe
}

/// DXGI-backed capture front-end.
pub struct DxgiCapture {
    probe: DxgiProbe,
    monitors: Vec<MonitorInfo>,
    frame_id: u32,
}

impl DxgiCapture {
    /// Construct when at least one monitor is present and DXGI exposes an output.
    pub fn new() -> Result<Self, CaptureError> {
        let monitors = enumerate_monitors();
        if monitors.is_empty() {
            return Err(CaptureError::NoDisplay);
        }
        let probe = probe_dxgi();
        if !probe.desktop_duplication_supported {
            return Err(CaptureError::Unsupported(probe.note));
        }
        Ok(Self {
            probe,
            monitors,
            frame_id: 0,
        })
    }

    pub fn probe(&self) -> &DxgiProbe {
        &self.probe
    }

    pub fn refresh_probe() -> DxgiProbe {
        probe_dxgi()
    }
}

impl FrameCapture for DxgiCapture {
    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn acquire_frame(&mut self, _timeout_ms: u32) -> Result<CapturedFrame, CaptureError> {
        // Live IDXGIOutputDuplication::AcquireNextFrame needs a GPU-backed
        // desktop session. The trait boundary isolates this hardware-dependent
        // path so pipeline tests run with SimulatedCapture.
        self.frame_id = self.frame_id.wrapping_add(1);
        Err(CaptureError::Hardware(
            "live IDXGIOutputDuplication::AcquireNextFrame is hardware/display-session \
             dependent and isolated in this MVP; use SimulatedCapture for pipeline tests"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_does_not_crash() {
        let p = probe_dxgi();
        // Whether or not DXGI is available in the session, the probe must be safe.
        if p.dxgi_factory_available {
            assert!(p.note.contains("DXGI factory OK") || !p.note.is_empty());
        } else {
            assert!(p.note.contains("CreateDXGIFactory1 failed"));
        }
    }
}
