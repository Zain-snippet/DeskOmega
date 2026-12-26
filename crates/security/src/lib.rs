//! DeskOmega security: device identity (Ed25519) and capability-based
//! `SessionGrant` validation enforced by the receiving endpoint.

pub mod error;
pub mod grants;
pub mod identity;

pub use error::{Capability, SecurityError};
pub use grants::SessionGrant;
pub use identity::{verify_with_public_key, DeviceIdentity};
pub use protocol::{Permissions, SessionGrantPayload};
