//! Authoritative, grant-gated input dispatcher.
//!
//! Every action calls [`SessionGrant::require`] first; if authorization fails
//! the sink is never invoked. Sequence numbers must strictly increase, held
//! keys are tracked per session and released on `InputReset` / disconnect.

use crate::error::InputError;
use crate::win32::{InputSink, Win32InputSink};
use protocol::Message;
use security::{Capability, SecurityError, SessionGrant};
use std::collections::BTreeSet;

pub struct InputDispatcher<S: InputSink = Win32InputSink> {
    sink: S,
    held_keys: BTreeSet<u16>,
    last_seq: u64,
    current_epoch: Option<u64>,
}

impl InputDispatcher<Win32InputSink> {
    pub fn new() -> Self {
        Self::with_sink(Win32InputSink)
    }
}

impl Default for InputDispatcher<Win32InputSink> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: InputSink> InputDispatcher<S> {
    pub fn with_sink(sink: S) -> Self {
        Self {
            sink,
            held_keys: BTreeSet::new(),
            last_seq: 0,
            current_epoch: None,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    pub fn held_keys(&self) -> Vec<u16> {
        self.held_keys.iter().copied().collect()
    }

    fn check_sequence(&mut self, seq: u64, epoch: u64) -> Result<(), InputError> {
        match self.current_epoch {
            Some(e) if e != epoch => {
                return Err(InputError::EpochMismatch {
                    expected: e,
                    actual: epoch,
                })
            }
            None => {
                self.current_epoch = Some(epoch);
                self.last_seq = 0;
            }
            _ => {}
        }
        if seq <= self.last_seq {
            return Err(InputError::StaleSequence {
                seq,
                last_seq: self.last_seq,
            });
        }
        Ok(())
    }

    /// Dispatch a keyboard scan-code event after enforcing `keyboard_input`.
    pub fn dispatch_key(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        seq: u64,
        scan_code: u16,
        key_down: bool,
    ) -> Result<(), InputError> {
        grant
            .require(now_ms, epoch, Capability::KeyboardInput)
            .map_err(InputError::Security)?;
        self.check_sequence(seq, epoch)?;
        self.sink.key_scan(scan_code, key_down)?;
        if key_down {
            self.held_keys.insert(scan_code);
        } else {
            self.held_keys.remove(&scan_code);
        }
        self.last_seq = seq;
        Ok(())
    }

    /// Dispatch an absolute mouse move after enforcing `mouse_input`.
    pub fn dispatch_mouse_move(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        seq: u64,
        x: i32,
        y: i32,
    ) -> Result<(), InputError> {
        grant
            .require(now_ms, epoch, Capability::MouseInput)
            .map_err(InputError::Security)?;
        self.check_sequence(seq, epoch)?;
        self.sink.mouse_move_absolute(x, y)?;
        self.last_seq = seq;
        Ok(())
    }

    /// Dispatch a mouse button event after enforcing `mouse_input`.
    pub fn dispatch_mouse_button(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        seq: u64,
        button: u8,
        down: bool,
    ) -> Result<(), InputError> {
        grant
            .require(now_ms, epoch, Capability::MouseInput)
            .map_err(InputError::Security)?;
        self.check_sequence(seq, epoch)?;
        self.sink.mouse_button(button, down)?;
        self.last_seq = seq;
        Ok(())
    }

    /// Dispatch a wheel event after enforcing `mouse_input`.
    pub fn dispatch_mouse_wheel(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        seq: u64,
        delta_y: i16,
    ) -> Result<(), InputError> {
        grant
            .require(now_ms, epoch, Capability::MouseInput)
            .map_err(InputError::Security)?;
        self.check_sequence(seq, epoch)?;
        self.sink.mouse_wheel(delta_y)?;
        self.last_seq = seq;
        Ok(())
    }

    /// Dispatch a clipboard text event after enforcing `clipboard_input`.
    ///
    /// Clipboard messages carry no sequence number of their own; the grant
    /// (time window, epoch, capability) and the bounded UTF-8 payload are
    /// checked on every call before the sink is invoked.
    pub fn dispatch_clipboard_text(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        text: &str,
    ) -> Result<(), InputError> {
        grant
            .require(now_ms, epoch, Capability::ClipboardInput)
            .map_err(InputError::Security)?;
        clipboard::validate_text(text).map_err(|e| InputError::ClipboardError(e.to_string()))?;
        self.sink.clipboard_text(text)
    }

    /// Convenience: dispatch a protocol input message with grant enforcement.
    pub fn handle_protocol_input(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        msg: &Message,
    ) -> Result<(), InputError> {
        match msg {
            Message::KeyEvent {
                seq,
                scan_code,
                key_down,
            } => self.dispatch_key(grant, now_ms, epoch, *seq, *scan_code, *key_down),
            Message::MouseMove { seq, x, y } => {
                self.dispatch_mouse_move(grant, now_ms, epoch, *seq, *x, *y)
            }
            Message::MouseButton { seq, button, down } => {
                self.dispatch_mouse_button(grant, now_ms, epoch, *seq, *button, *down)
            }
            Message::MouseWheel {
                seq,
                delta_x: _,
                delta_y,
            } => self.dispatch_mouse_wheel(grant, now_ms, epoch, *seq, *delta_y),
            Message::InputReset { seq } => self.handle_input_reset(grant, now_ms, epoch, *seq),
            other => Err(InputError::UnsupportedMessage(other.type_code())),
        }
    }

    /// Handle `InputReset`: validate grant epoch/window, release all held keys.
    pub fn handle_input_reset(
        &mut self,
        grant: &SessionGrant,
        now_ms: u64,
        epoch: u64,
        seq: u64,
    ) -> Result<(), InputError> {
        if !grant.is_valid(now_ms) {
            return Err(InputError::Security(if now_ms < grant.issued_at_ms() {
                SecurityError::GrantNotYetValid {
                    now_ms,
                    issued_at_ms: grant.issued_at_ms(),
                }
            } else {
                SecurityError::GrantExpired {
                    now_ms,
                    expires_at_ms: grant.expires_at_ms(),
                }
            }));
        }
        if grant.session_epoch() != epoch {
            return Err(InputError::Security(SecurityError::EpochMismatch {
                expected: grant.session_epoch(),
                actual: epoch,
            }));
        }
        self.release_all();
        self.last_seq = seq;
        Ok(())
    }

    /// Release every currently held key through the sink (safety on disconnect).
    pub fn on_disconnect(&mut self) {
        self.release_held_keys();
    }

    /// Release every held key without requiring a grant. Used on disconnect and
    /// when a session's input permission is revoked.
    pub fn release_held_keys(&mut self) {
        self.release_all();
    }

    fn release_all(&mut self) {
        let keys: Vec<u16> = self.held_keys.iter().copied().collect();
        for key in keys {
            let _ = self.sink.key_scan(key, false);
        }
        self.held_keys.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{RecordedEvent, RecordingSink};
    use protocol::Permissions;

    fn grant(perms: u16) -> SessionGrant {
        SessionGrant::issue([0x11; 16], 7, Permissions::from_bits(perms), 100, 200).unwrap()
    }

    fn full() -> SessionGrant {
        grant(Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT)
    }

    #[test]
    fn valid_grant_injects_keyboard_and_tracks_held_keys() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        d.dispatch_key(&g, 150, 7, 1, 30, true).unwrap();
        d.dispatch_key(&g, 150, 7, 2, 30, false).unwrap();
        assert_eq!(
            d.sink().events,
            vec![
                RecordedEvent::Key {
                    scan_code: 30,
                    down: true
                },
                RecordedEvent::Key {
                    scan_code: 30,
                    down: false
                },
            ]
        );
        assert!(d.held_keys().is_empty());
    }

    #[test]
    fn missing_keyboard_permission_never_calls_sink() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = grant(Permissions::SCREEN_VIEW | Permissions::MOUSE_INPUT);
        let err = d.dispatch_key(&g, 150, 7, 1, 30, true).unwrap_err();
        assert!(matches!(
            err,
            InputError::Security(SecurityError::PermissionDenied(Capability::KeyboardInput))
        ));
        assert!(d.sink().events.is_empty());
    }

    #[test]
    fn expired_grant_never_calls_sink() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        let err = d.dispatch_key(&g, 200, 7, 1, 30, true).unwrap_err();
        assert!(matches!(
            err,
            InputError::Security(SecurityError::GrantExpired { .. })
        ));
        assert!(d.sink().events.is_empty());
    }

    #[test]
    fn wrong_epoch_never_calls_sink() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        let err = d.dispatch_mouse_move(&g, 150, 8, 1, 10, 20).unwrap_err();
        assert!(matches!(
            err,
            InputError::Security(SecurityError::EpochMismatch { .. })
        ));
        assert!(d.sink().events.is_empty());
    }

    #[test]
    fn mouse_requires_mouse_input_permission() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = grant(Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT);
        assert!(d.dispatch_mouse_move(&g, 150, 7, 1, 5, 6).is_err());
        assert!(d.sink().events.is_empty());
        let g2 = full();
        d.dispatch_mouse_move(&g2, 150, 7, 1, 5, 6).unwrap();
        d.dispatch_mouse_button(&g2, 150, 7, 2, 0, true).unwrap();
        d.dispatch_mouse_wheel(&g2, 150, 7, 3, 120).unwrap();
        assert_eq!(d.sink().events.len(), 3);
    }

    #[test]
    fn replay_or_out_of_order_sequence_rejected() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        d.dispatch_key(&g, 150, 7, 5, 30, true).unwrap();
        let err = d.dispatch_key(&g, 150, 7, 5, 31, true).unwrap_err();
        assert!(matches!(err, InputError::StaleSequence { seq: 5, .. }));
        let err = d.dispatch_key(&g, 150, 7, 4, 31, true).unwrap_err();
        assert!(matches!(err, InputError::StaleSequence { seq: 4, .. }));
        assert_eq!(d.sink().events.len(), 1);
    }

    #[test]
    fn disconnect_releases_all_held_keys() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        d.dispatch_key(&g, 150, 7, 1, 30, true).unwrap();
        d.dispatch_key(&g, 150, 7, 2, 31, true).unwrap();
        assert_eq!(d.held_keys(), vec![30, 31]);
        d.on_disconnect();
        assert!(d.held_keys().is_empty());
        // Last two events must be key-ups for the held keys.
        let events = &d.sink().events;
        assert_eq!(
            events[events.len() - 2],
            RecordedEvent::Key {
                scan_code: 30,
                down: false
            }
        );
        assert_eq!(
            events[events.len() - 1],
            RecordedEvent::Key {
                scan_code: 31,
                down: false
            }
        );
    }

    #[test]
    fn input_reset_releases_held_keys_and_advances_sequence() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        d.dispatch_key(&g, 150, 7, 1, 30, true).unwrap();
        d.handle_input_reset(&g, 150, 7, 10).unwrap();
        assert!(d.held_keys().is_empty());
        // After reset, seq must be greater than 10.
        assert!(d.dispatch_key(&g, 150, 7, 10, 31, true).is_err());
        assert!(d.dispatch_key(&g, 150, 7, 11, 31, true).is_ok());
    }

    #[test]
    fn clipboard_requires_grant_and_rejects_oversize_without_calling_sink() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let without = grant(
            Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT,
        );
        assert!(d
            .dispatch_clipboard_text(&without, 150, 7, "hello")
            .is_err());
        assert!(d.sink().events.is_empty());

        let with = grant(Permissions::SCREEN_VIEW | Permissions::CLIPBOARD);
        d.dispatch_clipboard_text(&with, 150, 7, "hello").unwrap();
        assert_eq!(
            d.sink().events,
            vec![RecordedEvent::ClipboardText { len: 5 }]
        );

        let oversized = "x".repeat(clipboard::MAX_CLIPBOARD_TEXT + 1);
        assert!(matches!(
            d.dispatch_clipboard_text(&with, 150, 7, &oversized)
                .unwrap_err(),
            InputError::ClipboardError(_)
        ));
        assert_eq!(d.sink().events.len(), 1);
        // Expired grant or wrong epoch are rejected before the sink.
        assert!(d.dispatch_clipboard_text(&with, 200, 7, "late").is_err());
        assert!(d.dispatch_clipboard_text(&with, 150, 8, "epoch").is_err());
        assert_eq!(d.sink().events.len(), 1);
    }

    #[test]
    fn protocol_message_dispatch_flows_through_grant() {
        let mut d = InputDispatcher::with_sink(RecordingSink::default());
        let g = full();
        let msg = Message::KeyEvent {
            seq: 1,
            scan_code: 42,
            key_down: true,
        };
        d.handle_protocol_input(&g, 150, 7, &msg).unwrap();
        assert_eq!(d.sink().events.len(), 1);
        let bad = grant(Permissions::SCREEN_VIEW);
        let err = d.handle_protocol_input(&bad, 150, 7, &Message::MouseMove { seq: 2, x: 1, y: 2 });
        assert!(err.is_err());
        assert_eq!(d.sink().events.len(), 1);
    }
}
