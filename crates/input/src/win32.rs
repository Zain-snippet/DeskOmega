//! Win32 `SendInput` backend and the `InputSink` abstraction.

use crate::error::InputError;

#[allow(non_snake_case)]
mod raw {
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
}

pub const INPUT_MOUSE: u32 = 0;
pub const INPUT_KEYBOARD: u32 = 1;

/// Marker placed in `INPUT.dwExtraInfo` for every synthetic event injected by
/// DeskOmega. Viewers ignore input carrying this marker (readable through
/// `GetMessageExtraInfo`) so two mutually connected sessions cannot feed
/// injected input back into each other.
pub const INJECTED_EXTRA_INFO: usize = 0x4445_534B; // "DESK"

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
        let sent = unsafe { raw::SendInput(1, &input, core::mem::size_of::<raw::Input>() as i32) };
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
                    dwExtraInfo: INJECTED_EXTRA_INFO,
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
                    dwExtraInfo: INJECTED_EXTRA_INFO,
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
                    dwExtraInfo: INJECTED_EXTRA_INFO,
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
                    dwExtraInfo: INJECTED_EXTRA_INFO,
                },
            },
        };
        Self::send(input)
    }

    fn clipboard_text(&mut self, text: &str) -> Result<(), InputError> {
        clipboard::write_clipboard_text(text).map_err(|e| InputError::ClipboardError(e.to_string()))
    }
}

#[cfg(test)]
fn input_struct_size() -> usize {
    core::mem::size_of::<raw::Input>()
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
        assert_eq!(
            Win32InputSink::mouse_flags(0, true).unwrap(),
            MOUSEEVENTF_LEFTDOWN
        );
        assert_eq!(
            Win32InputSink::mouse_flags(0, false).unwrap(),
            MOUSEEVENTF_LEFTUP
        );
        assert_eq!(
            Win32InputSink::mouse_flags(1, true).unwrap(),
            MOUSEEVENTF_RIGHTDOWN
        );
        assert_eq!(
            Win32InputSink::mouse_flags(2, false).unwrap(),
            MOUSEEVENTF_MIDDLEUP
        );
        assert!(Win32InputSink::mouse_flags(9, true).is_err());
    }

    #[test]
    fn clipboard_text_sink_rejects_oversize_and_does_not_panic() {
        let mut sink = Win32InputSink;
        let too_long = "x".repeat(clipboard::MAX_CLIPBOARD_TEXT + 1);
        assert!(matches!(
            sink.clipboard_text(&too_long).unwrap_err(),
            InputError::ClipboardError(_)
        ));
        // Real clipboard access may fail in a non-interactive session but
        // must not panic.
        let result = sink.clipboard_text("test clipboard text");
        assert!(result.is_ok() || result.is_err());
    }
}
