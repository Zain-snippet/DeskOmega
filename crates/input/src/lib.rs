//! DeskOmega input injection: authoritative SendInput dispatcher gated by
//! capability-based `SessionGrant` on every action.

pub mod dispatcher;
pub mod error;
pub mod testing;
pub mod win32;

pub use dispatcher::InputDispatcher;
pub use error::InputError;
pub use win32::{InputSink, Win32InputSink, INJECTED_EXTRA_INFO};
