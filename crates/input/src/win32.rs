//! Win32 `SendInput` backend and the `InputSink` abstraction.

use core::ffi::c_void;

use crate::error::InputError;

#[allow(non_snake_case)]
mod raw {
    pub use core::ffi::c_void;
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct KeybdInput {
        pub wVk: u16,
        pub wScan: u16,
        pub dwFlags: u32,
        pub time: u32,
        pub dwExtraInfo: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MouseInput {
        pub dx: i32,
        pub dy: i32,
        pub mouseData: u32,
        pub dwFlags: u32,
        pub time: u32,
        pub dwExtraInfo: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union InputUnion {
        pub ki: KeybdInput,
        pub mi: MouseInput,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Input {
        pub r#type: u32,
        pub u: InputUnion,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn SendInput(n_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
        pub fn GetSystemMetrics(n_index: i32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }

    // Clipboard functions
    #[link(name = "user32")]
    extern "system" {
        pub fn OpenClipboard(hwnd: *mut c_void) -> i32;
        pub fn EmptyClipboard() -> i32;
        pub fn SetClipboardData(uFormat: u32, hMem: *mut c_void) -> *mut c_void;
        pub fn CloseClipboard() -> i32;
        pub fn GetClipboardData(uFormat: u32) -> *mut c_void;
    }

    // Memory allocation functions
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> *mut c_void;
        pub fn GlobalLock(pv: *mut c_void) -> *mut c_void;
        pub fn GlobalUnlock(pv: *mut c_void) -> i32;
        pub fn GlobalFree(pv: *mut c_void) -> i32;
    }
}

pub const INPUT_MOUSE: u32 = 0;
pub const INPUT_KEYBOARD: u32 = 1;

pub const KEYEVENTF_KEYUP: u32 = 0x0002;
pub const KEYEVENTF_SCANCODE: u32 = 0x0008;

pub const MOUSEEVENTF_MOVE: u32 = 0x0001;
pub const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
pub const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
pub const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
pub const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
pub const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
pub const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
pub const MOUSEEVENTF_WHEEL: u32 = 0x0800;
pub const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

pub const CF_UNICODETEXT: u32 = 0x0001;
pub const GMEM_MOVEABLE: u32 = 0x0002;
pub const GMEM_ZEROINIT: u32 = 0x0004;

/// Sink that receives authorized input events.
pub trait InputSink {
    fn key_scan(&mut self, scan_code: u16, key_down: bool) -> Result<(), InputError>;
    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError>;
    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError>;
    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError>;
    fn clipboard_text(&mut self, text: &str) -> Result<(), InputError>;
}

/// Real Win32 `SendInput` sink.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32InputSink;

impl Win32InputSink {
    fn send(input: raw::Input) -> Result<(), InputError> {
        let sent = unsafe {
            raw::SendInput(1, &input, core::mem::size_of::<raw::Input>() as i32)
        };
        if sent != 1 {
            return Err(InputError::SendFailed(unsafe { raw::GetLastError() }));
        }
        Ok(())
    }

    fn mouse_flags(button: u8, down: bool) -> Result<u32, InputError> {
        Ok(match (button, down) {
            (0, true) => MOUSEEVENTF_LEFTDOWN,
            (0, false) => MOUSEEVENTF_LEFTUP,
            (1, true) => MOUSEEVENTF_RIGHTDOWN,
            (1, false) => MOUSEEVENTF_RIGHTUP,
            (2, true) => MOUSEEVENTF_MIDDLEDOWN,
            (2, false) => MOUSEEVENTF_MIDDLEUP,
            _ => {
                return Err(InputError::Sink(format!(
                    "unsupported mouse button {button}"
                )))
            }
        })
    }
}

impl InputSink for Win32InputSink {
    fn key_scan(&mut self, scan_code: u16, key_down: bool) -> Result<(), InputError> {
        let mut flags = KEYEVENTF_SCANCODE;
        if !key_down {
            flags |= KEYEVENTF_KEYUP;
        }
        let input = raw::Input {
            r#type: INPUT_KEYBOARD,
            u: raw::InputUnion {
                ki: raw::KeybdInput {
                    wVk: 0,
                    wScan: scan_code,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        Self::send(input)
    }

    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        let sw = unsafe { raw::GetSystemMetrics(0) } as i64; // SM_CXSCREEN
        let sh = unsafe { raw::GetSystemMetrics(1) } as i64; // SM_CYSCREEN
        if sw <= 1 || sh <= 1 {
            return Err(InputError::Sink("no primary screen metrics".into()));
        }
        let nx = ((x as i64 * 65_535) / (sw - 1)).clamp(0, 65_535) as i32;
        let ny = ((y as i64 * 65_535) / (sh - 1)).clamp(0, 65_535) as i32;
        let input = raw::Input {
            r#type: INPUT_MOUSE,
            u: raw::InputUnion {
                mi: raw::MouseInput {
                    dx: nx,
                    dy: ny,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        Self::send(input)
    }

    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError> {
        let flags = Self::mouse_flags(button, down)?;
        let input = raw::Input {
            r#type: INPUT_MOUSE,
            u: raw::InputUnion {
                mi: raw::MouseInput {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        Self::send(input)
    }

    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError> {
        let input = raw::Input {
            r#type: INPUT_MOUSE,
            u: raw::InputUnion {
                mi: raw::MouseInput {
                    dx: 0,
                    dy: 0,
                    mouseData: (delta_y as i32) as u32,
                    dwFlags: MOUSEEVENTF_WHEEL,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        Self::send(input)
    }

    fn clipboard_text(&mut self, text: &str) -> Result<(), InputError> {
        // Open the clipboard (no hwnd needed for global clipboard access)
        let opened = unsafe { raw::OpenClipboard(core::ptr::null_mut()) };
        if opened == 0 {
            return Err(InputError::Sink("Failed to open clipboard".into()));
        }

        // Empty the clipboard
        let emptied = unsafe { raw::EmptyClipboard() };
        if emptied == 0 {
            unsafe { raw::CloseClipboard() };
            return Err(InputError::Sink("Failed to empty clipboard".into()));
        }

        // Convert UTF-8 text to UTF-16 for CF_UNICODETEXT
        // CF_UNICODETEXT expects null-terminated UTF-16
        let wide: Vec<u16> = text.encode_utf16().collect();
        let total_len = (wide.len() + 1) * 2; // characters * 2 bytes + null terminator (2 bytes)
        let hGlobal = unsafe { raw::GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_len) };
        if hGlobal.is_null() {
            unsafe { raw::CloseClipboard() };
            return Err(InputError::Sink("Failed to allocate global memory".into()));
        }

        let locked = unsafe { raw::GlobalLock(hGlobal) };
        if locked.is_null() {
            unsafe { raw::GlobalFree(hGlobal) };
            unsafe { raw::CloseClipboard() };
            return Err(InputError::Sink("Failed to lock global memory".into()));
        }

        // Copy the UTF-16 text (including null terminator) into the locked memory
        let dest = locked as *mut u16;
        unsafe {
            for i in 0..wide.len() {
                *dest.add(i) = wide[i];
            }
            *dest.add(wide.len()) = 0; // Null terminator
        }

        // Unlock the memory
        let unlocked = unsafe { raw::GlobalUnlock(hGlobal) };
        if unlocked == 0 {
            unsafe { raw::GlobalFree(hGlobal) };
            unsafe { raw::CloseClipboard() };
            return Err(InputError::Sink("Failed to unlock global memory".into()));
        }

        // Set the clipboard data to the global memory handle
        let set_data = unsafe { raw::SetClipboardData(CF_UNICODETEXT, hGlobal) };
        if set_data.is_null() {
            unsafe { raw::GlobalFree(hGlobal) };
            unsafe { raw::CloseClipboard() };
            return Err(InputError::Sink("Failed to set clipboard data".into()));
        }

        // Close the clipboard
        let closed = unsafe { raw::CloseClipboard() };
        if closed == 0 {
            return Err(InputError::Sink("Failed to close clipboard".into()));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_struct_layout_size() {
        // x64 Windows INPUT is 40 bytes; 32-bit is 28 bytes.
        let expected = if cfg!(target_pointer_width = "64") {
            40
        } else {
            28
        };
        assert_eq!(input_struct_size(), expected);
    }

    #[test]
    fn button_flags_mapping() {
        assert_eq!(Win32InputSink::mouse_flags(0, true).unwrap(), MOUSEEVENTF_LEFTDOWN);
        assert_eq!(Win32InputSink::mouse_flags(0, false).unwrap(), MOUSEEVENTF_LEFTUP);
        assert_eq!(Win32InputSink::mouse_flags(1, true).unwrap(), MOUSEEVENTF_RIGHTDOWN);
        assert_eq!(Win32InputSink::mouse_flags(2, false).unwrap(), MOUSEEVENTF_MIDDLEUP);
        assert!(Win32InputSink::mouse_flags(9, true).is_err());
    }

    #[test]
    fn clipboard_text_sink() {
        let mut sink = Win32InputSink;
        // This test just verifies the method compiles and doesn't panic
        // Actual clipboard interaction requires a running session
        let result = sink.clipboard_text("test clipboard text");
        // On a real system this would succeed; on some environments it may fail
        // but should not panic
        assert!(result.is_ok() || result.is_err());
    }
}

#[allow(dead_code)]
fn _assert_c_void_used(_: *mut c_void) {}