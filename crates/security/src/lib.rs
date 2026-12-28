//! DeskOmega security: device identity (Ed25519), DPAPI secret store, device
//! pairing, Argon2id unattended-access verifiers, signed update manifests and
//! capability-based `SessionGrant` validation enforced by the receiving
//! endpoint.

pub mod auth;
pub mod connection_code;
pub mod error;
pub mod grants;
pub mod identity;
pub mod pairing;
pub mod store;
pub mod unattended;
pub mod update;

pub use auth::{
    create_client_proof, create_server_proof, random_nonce, verify_client_proof,
    verify_server_proof,
};
pub use connection_code::{
    connection_code, connection_code_matches, normalize_connection_code, CONNECTION_CODE_LEN,
};
pub use error::{Capability, SecurityError};
pub use grants::SessionGrant;
pub use identity::{
    device_id_matches, hex_encode, parse_hex_key, verify_with_public_key, DeviceIdentity,
};
pub use protocol::{Permissions, SessionGrantPayload};
