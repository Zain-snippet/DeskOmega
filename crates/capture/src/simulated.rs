//! Deterministic simulated capture backend for hardware-independent tests.

use crate::{
    CaptureError, CapturePixelFormat, CapturedFrame, CursorInfo, FrameCapture, MonitorInfo, Rect,
};

#[derive(Debug, Clone)]
pub struct SimulatedCapture {
    monitors: Vec<MonitorInfo>,
    width: u32,
    height: u32,
    frame_id: u32,
}

impl SimulatedCapture {
    pub fn new(width: u32, height: u32) -> Self {
        let w = width as i32;
        let h = height as i32;
        let monitor = MonitorInfo {
            device_name: "SIMULATED".into(),
            rect: Rect::new(0, 0, w, h),
            work: Rect::new(0, 0, w, h),
            primary: true,
            hmonitor: 1,
        };
        Self {
            monitors: vec![monitor],
            width,
            height,
            frame_id: 0,
        }
    }
}

impl Default for SimulatedCapture {
    fn default() -> Self {
        Self::new(1920, 1080)
    }
}

impl FrameCapture for SimulatedCapture {
    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn acquire_frame(&mut self, _timeout_ms: u32) -> Result<CapturedFrame, CaptureError> {
        self.frame_id = self.frame_id.wrapping_add(1);
        let id = self.frame_id;
        let w = self.width as i32;
        let h = self.height as i32;
        // Simulate a small dirty region moving across the screen.
        let x = (id as i32 * 7) % (w / 2).max(1);
        let y = (id as i32 * 5) % (h / 2).max(1);
        let dirty = Rect::new(x, y, (x + 64).min(w), (y + 48).min(h));
        let mut pixels =
            vec![0u8; CapturedFrame::expected_buffer_len(self.width, self.height).unwrap_or(0)];
        // Deterministic BGRA test pattern (opaque, moving marker at the cursor).
        for row in 0..self.height {
            for col in 0..self.width {
                let off = ((row * self.width + col) * 4) as usize;
                pixels[off] = (col & 0xFF) as u8;
                pixels[off + 1] = (row & 0xFF) as u8;
                pixels[off + 2] = ((col ^ row) & 0xFF) as u8;
                pixels[off + 3] = 0xFF;
            }
        }
        Ok(CapturedFrame {
            monitor_id: 0,
            width: self.width,
            height: self.height,
            dirty_rects: vec![dirty],
            move_rects: Vec::new(),
            cursor: Some(CursorInfo {
                visible: true,
                x: (id as i32 * 3) % w.max(1),
                y: (id as i32 * 2) % h.max(1),
            }),
            timestamp_us: id as u64 * 16_667,
            gpu_backed: false,
            pixel_format: CapturePixelFormat::Bgra8,
            stride: self.width * 4,
            pixels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_capture_yields_frames() {
        let mut cap = SimulatedCapture::new(1280, 720);
        assert_eq!(cap.monitors().len(), 1);
        let f1 = cap.acquire_frame(100).unwrap();
        let f2 = cap.acquire_frame(100).unwrap();
        assert!(f2.frame_id_advances(&f1));
        assert_eq!(f1.width, 1280);
        assert_eq!(f1.height, 720);
        assert!(!f1.dirty_rects.is_empty());
        assert!(f1.dirty_rects[0].width() > 0);
    }

    trait FrameExt {
        fn frame_id_advances(&self, earlier: &CapturedFrame) -> bool;
    }
    impl FrameExt for CapturedFrame {
        fn frame_id_advances(&self, earlier: &CapturedFrame) -> bool {
            self.timestamp_us > earlier.timestamp_us
        }
    }
}
