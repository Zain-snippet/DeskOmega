//! Minimal Win32 window hosting helpers (class registration, creation,
//! message pump). Used by the viewer binary and smoke tests.

use crate::ffi::*;
use crate::{Hwnd, OverlayError};
use core::ffi::c_void;
use std::time::{Duration, Instant};

pub type WndProc = crate::ffi::WndProc;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Default window procedure: posts quit on `WM_DESTROY`, else DefWindowProc.
/// # Safety
/// This function is an unsafe FFI wrapper around `DefWindowProcW`. It must only be called
/// with a valid window handle (`hwnd`) and a valid window message (`msg`), and the
/// caller must ensure that the window is not accessed from multiple threads simultaneously.
pub unsafe extern "system" fn default_wndproc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    if msg == WM_DESTROY {
        PostQuitMessage(0);
        return 0;
    }
    DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam)
}

fn current_hinstance() -> Hmodule {
    unsafe { GetModuleHandleW(core::ptr::null()) }
}

fn register_window_class_with(
    class_name: &str,
    wndproc: WndProc,
    normal: bool,
) -> Result<(), OverlayError> {
    let wide = to_wide(class_name);
    let wc = WndClassExW {
        cbSize: core::mem::size_of::<WndClassExW>() as u32,
        style: if normal { CS_HREDRAW | CS_VREDRAW } else { 0 },
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: current_hinstance(),
        hIcon: core::ptr::null_mut(),
        hCursor: if normal {
            unsafe { LoadCursorW(core::ptr::null_mut(), IDC_ARROW) }
        } else {
            core::ptr::null_mut()
        },
        hbrBackground: if normal {
            // COLOR_WINDOW + 1 = 6: system window background brush.
            6 as Hbrush
        } else {
            core::ptr::null_mut()
        },
        lpszMenuName: core::ptr::null(),
        lpszClassName: wide.as_ptr(),
        hIconSm: core::ptr::null_mut(),
    };
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        return Err(OverlayError::last("RegisterClassExW"));
    }
    Ok(())
}

/// Register a window class with the given `WndProc`.
pub fn register_window_class(class_name: &str, wndproc: WndProc) -> Result<(), OverlayError> {
    register_window_class_with(class_name, wndproc, false)
}

/// Register a normal application window class (arrow cursor, window
/// background and redraw-on-resize style) for a resizable viewer window.
pub fn register_normal_window_class(
    class_name: &str,
    wndproc: WndProc,
) -> Result<(), OverlayError> {
    register_window_class_with(class_name, wndproc, true)
}

/// Unregister a previously registered window class.
pub fn unregister_window_class(class_name: &str) {
    let wide = to_wide(class_name);
    unsafe {
        UnregisterClassW(wide.as_ptr(), current_hinstance());
    }
}

/// Create a window for a registered class. Overlay styles are applied
/// separately with [`crate::apply_overlay_styles`].
pub fn create_window(
    class_name: &str,
    title: &str,
    width: i32,
    height: i32,
    visible: bool,
) -> Result<Hwnd, OverlayError> {
    let class = to_wide(class_name);
    let title_w = to_wide(title);
    let style = WS_POPUP | if visible { WS_VISIBLE } else { 0 };
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title_w.as_ptr(),
            style,
            100,
            100,
            width,
            height,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            current_hinstance(),
            core::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return Err(OverlayError::last("CreateWindowExW"));
    }
    Ok(hwnd as Hwnd)
}

/// Create a normal top-level, resizable application window with a title bar,
/// minimize/maximize buttons and a standard arrow cursor. Unlike
/// [`create_window`] this is intended for the interactive remote viewer
/// rather than the borderless stealth overlay.
pub fn create_app_window(
    class_name: &str,
    title: &str,
    width: i32,
    height: i32,
    visible: bool,
) -> Result<Hwnd, OverlayError> {
    let class = to_wide(class_name);
    let title_w = to_wide(title);
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | if visible { WS_VISIBLE } else { 0 };
    let screen_w = unsafe { GetSystemMetrics(0) };
    let screen_h = unsafe { GetSystemMetrics(1) };
    let x = if screen_w > width {
        (screen_w - width) / 2
    } else {
        0
    };
    let y = if screen_h > height {
        (screen_h - height) / 2
    } else {
        0
    };
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title_w.as_ptr(),
            style,
            x,
            y,
            width,
            height,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            current_hinstance(),
            core::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return Err(OverlayError::last("CreateWindowExW"));
    }
    Ok(hwnd as Hwnd)
}

/// Run the blocking message loop until `WM_QUIT`. Returns the quit code.
pub fn run_message_loop() -> i32 {
    let mut msg = Msg::zeroed();
    loop {
        let r = unsafe { GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) };
        if r == 0 {
            return msg.wParam as i32;
        }
        if r == -1 {
            return -1;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Pump messages for `duration_ms` (non-blocking), returning count dispatched.
pub fn pump_for(duration_ms: u64) -> u32 {
    let start = Instant::now();
    let mut dispatched = 0u32;
    while start.elapsed() < Duration::from_millis(duration_ms) {
        let mut msg = Msg::zeroed();
        let r = unsafe { PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) };
        if r != 0 {
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            dispatched += 1;
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    dispatched
}

/// Destroy a window created by [`create_window`].
pub fn destroy_window(hwnd: Hwnd) {
    if hwnd != 0 {
        unsafe {
            DestroyWindow(hwnd as *mut c_void);
        }
    }
}
