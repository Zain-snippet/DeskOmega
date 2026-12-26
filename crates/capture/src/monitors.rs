//! Windows monitor enumeration via `EnumDisplayMonitors` / `GetMonitorInfoW`.

#![allow(non_snake_case)]

use crate::{MonitorInfo, Rect};
use core::ffi::c_void;

const MONITORINFOF_PRIMARY: u32 = 0x0000_0001;

#[repr(C)]
struct MonitorInfoExW {
    cbSize: u32,
    rcMonitor: Rect,
    rcWork: Rect,
    dwFlags: u32,
    szDevice: [u16; 32],
}

#[link(name = "user32")]
extern "system" {
    fn EnumDisplayMonitors(
        hdc: *mut c_void,
        lprc_clip: *const Rect,
        lpfn_enum: Option<
            unsafe extern "system" fn(isize, *mut c_void, *mut Rect, isize) -> i32,
        >,
        dw_data: isize,
    ) -> i32;
    fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfoExW) -> i32;
}

unsafe extern "system" fn monitor_enum_proc(
    hmonitor: isize,
    _hdc: *mut c_void,
    _clip: *mut Rect,
    lparam: isize,
) -> i32 {
    let out = &mut *(lparam as *mut Vec<MonitorInfo>);
    let mut info = MonitorInfoExW {
        cbSize: core::mem::size_of::<MonitorInfoExW>() as u32,
        rcMonitor: Rect::default(),
        rcWork: Rect::default(),
        dwFlags: 0,
        szDevice: [0u16; 32],
    };
    if GetMonitorInfoW(hmonitor, &mut info) != 0 {
        let len = info
            .szDevice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.szDevice.len());
        let device_name = String::from_utf16_lossy(&info.szDevice[..len]);
        out.push(MonitorInfo {
            device_name,
            rect: info.rcMonitor,
            work: info.rcWork,
            primary: (info.dwFlags & MONITORINFOF_PRIMARY) != 0,
            hmonitor,
        });
    }
    1 // continue enumeration
}

/// Enumerate attached monitors. Returns an empty vec when no display exists.
pub fn enumerate_monitors() -> Vec<MonitorInfo> {
    let mut monitors: Vec<MonitorInfo> = Vec::new();
    let ok = unsafe {
        EnumDisplayMonitors(
            core::ptr::null_mut(),
            core::ptr::null(),
            Some(monitor_enum_proc),
            (&mut monitors as *mut Vec<MonitorInfo>) as isize,
        )
    };
    if ok == 0 {
        return Vec::new();
    }
    monitors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeration_does_not_panic() {
        let mons = enumerate_monitors();
        // A headless CI session may legitimately report zero monitors.
        for m in &mons {
            assert!(m.rect.width() >= 0);
        }
    }
}
