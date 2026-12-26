//! Capture trait, geometry types and errors.

pub mod dxgi;
pub mod monitors;
pub mod simulated;

pub use dxgi::{probe_dxgi, DxgiCapture, DxgiProbe};
pub use monitors::enumerate_monitors;
pub use simulated::SimulatedCapture;

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub const fn width(&self) -> i32 {
        self.right - self.left
    }

    pub const fn height(&self) -> i32 {
        self.bottom - self.top
    }

    pub const fn is_empty(&self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    pub const fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            (self.width() as i64) * (self.height() as i64)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveRect {
    pub source: Rect,
    pub dest: Rect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorInfo {
    pub visible: bool,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorInfo {
    pub device_name: String,
    pub rect: Rect,
    pub work: Rect,
    pub primary: bool,
    pub hmonitor: isize,
}

/// Pixel layout of the CPU-readable frame buffer returned by a capture backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePixelFormat {
    /// Packed 32-bit BGRA (byte order B, G, R, A), matching DXGI
    /// `DXGI_FORMAT_B8G8R8A8_UNORM`.
    Bgra8,
}

/// A captured desktop frame or update.
///
/// `pixels` holds tightly packed rows (`stride = width * 4` for `Bgra8`) so
/// the frame can be handed directly to an encoder or converted to NV12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedFrame {
    pub monitor_id: u32,
    pub width: u32,
    pub height: u32,
    pub dirty_rects: Vec<Rect>,
    pub move_rects: Vec<MoveRect>,
    pub cursor: Option<CursorInfo>,
    pub timestamp_us: u64,
    pub gpu_backed: bool,
    pub pixel_format: CapturePixelFormat,
    pub stride: u32,
    pub pixels: Vec<u8>,
}

impl CapturedFrame {
    /// Expected byte length of the tightly packed CPU pixel buffer.
    pub fn expected_buffer_len(width: u32, height: u32) -> Option<usize> {
        (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    NoDisplay,
    Unsupported(String),
    Hardware(String),
    Timeout,
    Other(String),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureError::NoDisplay => write!(f, "no display device attached"),
            CaptureError::Unsupported(s) => write!(f, "capture unsupported: {s}"),
            CaptureError::Hardware(s) => write!(f, "capture hardware error: {s}"),
            CaptureError::Timeout => write!(f, "frame acquisition timed out"),
            CaptureError::Other(s) => write!(f, "capture error: {s}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// Minimal backend-agnostic capture interface.
pub trait FrameCapture {
    fn monitors(&self) -> Vec<MonitorInfo>;
    fn acquire_frame(&mut self, timeout_ms: u32) -> Result<CapturedFrame, CaptureError>;
}
