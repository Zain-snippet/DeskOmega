//! Testing sinks (no real input injection).

use crate::error::InputError;
use crate::win32::InputSink;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedEvent {
    Key { scan_code: u16, down: bool },
    MouseMove { x: i32, y: i32 },
    MouseButton { button: u8, down: bool },
    MouseWheel { delta_y: i16 },
    ClipboardText { len: usize },
}

#[derive(Debug, Default)]
pub struct RecordingSink {
    pub events: Vec<RecordedEvent>,
}

impl InputSink for RecordingSink {
    fn key_scan(&mut self, scan_code: u16, key_down: bool) -> Result<(), InputError> {
        self.events.push(RecordedEvent::Key {
            scan_code,
            down: key_down,
        });
        Ok(())
    }

    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        self.events.push(RecordedEvent::MouseMove { x, y });
        Ok(())
    }

    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError> {
        self.events
            .push(RecordedEvent::MouseButton { button, down });
        Ok(())
    }

    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError> {
        self.events.push(RecordedEvent::MouseWheel { delta_y });
        Ok(())
    }

    fn clipboard_text(&mut self, text: &str) -> Result<(), InputError> {
        self.events
            .push(RecordedEvent::ClipboardText { len: text.len() });
        Ok(())
    }
}
