//! Ed25519 device identity.
//!
//! The private key material is never written to config files by this crate;
//! callers are expected to persist the seed through an OS-protected store
//! (DPAPI/CNG/TPM). Only the public key / derived device id is shared.

use crate::error::SecurityError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

pub const DEVICE_ID_PREFIX_BYTES: usize = 16;

#[derive(Clone)]
pub struct DeviceIdentity {
    signing: SigningKey,
}

impl core::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print seed / private key material.
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id())
            .finish()
    }
}

impl DeviceIdentity {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    /// Construct deterministically from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Raw 32-byte seed. Handle as secret; do not log or commit.
    pub fn expose_seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// 32-byte Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Stable human-readable device id (hex of the first 16 public-key bytes).
    pub fn device_id(&self) -> String {
        let pk = self.public_key();
        hex_encode(&pk[..DEVICE_ID_PREFIX_BYTES])
    }

    /// Sign a message; returns a 64-byte Ed25519 signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Verify a signature made by this identity.
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), SecurityError> {
        self.signing
            .verifying_key()
            .verify_strict(message, &Signature::from_bytes(signature))
            .map_err(|_| SecurityError::Crypto("signature verification failed"))
    }
}

/// Verify a signature against a raw public key (independent of the local key).
pub fn verify_with_public_key(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), SecurityError> {
    let vk = VerifyingKey::from_bytes(public_key)
        .map_err(|_| SecurityError::Crypto("bad public key"))?;
    vk.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| SecurityError::Crypto("signature verification failed"))
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse an exact-length hex string (used for pinned keys/fingerprints).
pub fn parse_hex_key<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// True when `device_id` is the `device_id()` hex prefix of `public_key`.
pub fn device_id_matches(device_id: &str, public_key: &[u8; 32]) -> bool {
    device_id.eq_ignore_ascii_case(&hex_encode(&public_key[..DEVICE_ID_PREFIX_BYTES]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let id = DeviceIdentity::generate();
        let msg = b"deskomega-device-hello";
        let sig = id.sign(msg);
        assert!(id.verify(msg, &sig).is_ok());
        assert!(verify_with_public_key(&id.public_key(), msg, &sig).is_ok());
        assert_eq!(id.device_id().len(), DEVICE_ID_PREFIX_BYTES * 2);
    }

    #[test]
    fn tampered_message_or_wrong_key_rejected() {
        let id = DeviceIdentity::generate();
        let other = DeviceIdentity::generate();
        let sig = id.sign(b"original");
        assert!(id.verify(b"tampered", &sig).is_err());
        assert!(other.verify(b"original", &sig).is_err());
    }

    #[test]
    fn deterministic_from_seed() {
        let seed = [7u8; 32];
        let a = DeviceIdentity::from_seed(seed);
        let b = DeviceIdentity::from_seed(seed);
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.device_id(), b.device_id());
        let sig = a.sign(b"x");
        assert!(b.verify(b"x", &sig).is_ok());
    }
}
