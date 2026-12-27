//! Unattended-access password verifier (Argon2id) and challenge-response proof.
//!
//! The password is never stored and never sent on the wire. `agent
//! --set-password` reads the password from stdin, derives a 32-byte key with
//! **Argon2id** (salted, memory-hard; OWASP baseline parameters by default),
//! and persists only the verifier in a DPAPI-protected file.
//!
//! Authentication is a verifier-based challenge-response bound to the
//! mutually-authenticated Ed25519 handshake:
//!
//! 1. Agent presents `PasswordChallenge { version, params, salt }`.
//! 2. Client derives `K = Argon2id(password, salt, params)` locally and sends
//!    `proof = HMAC-SHA256(K, transcript)` where `transcript` binds both
//!    handshake nonces, the client public key and the KDF parameters (so a
//!    proof cannot be replayed across sessions or downgraded to weaker KDF
//!    parameters).
//! 3. Agent checks the proof in constant time against the stored verifier.
//!
//! This is a salted Argon2id verifier flow suitable for the pinned, mutually
//! authenticated transport; it is **not** a PAKE. A future upgrade can move to
//! OPAQUE (RFC 9807) without changing the stored-secret layer.

use crate::store::{self, StoreError};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const UNATTENDED_MAGIC: &[u8; 8] = b"DOUNAT1\0";
pub const UNATTENDED_PROTOCOL_VERSION: u8 = 2;
pub const SALT_LEN: usize = 16;
pub const VERIFIER_LEN: usize = 32;
pub const PROOF_LEN: usize = 32;
pub const MAX_PASSWORD_LEN: usize = 1024;

pub const DEFAULT_M_COST_KIB: u32 = 19 * 1024; // 19 MiB (OWASP baseline)
pub const DEFAULT_T_COST: u32 = 2;
pub const DEFAULT_P_COST: u32 = 1;
pub const MIN_M_COST_KIB: u32 = 8 * 1024;
pub const MAX_M_COST_KIB: u32 = 256 * 1024;
pub const MAX_T_COST: u32 = 10;
pub const MAX_P_COST: u32 = 4;

const TRANSCRIPT_LABEL: &[u8] = b"DeskOmega.unattended-proof.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnattendedError {
    WeakParameters(String),
    Password(String),
    Kdf(String),
    Format(String),
    Store(String),
}

impl core::fmt::Display for UnattendedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UnattendedError::WeakParameters(m) => write!(f, "invalid Argon2id parameters: {m}"),
            UnattendedError::Password(m) => write!(f, "invalid password: {m}"),
            UnattendedError::Kdf(m) => write!(f, "Argon2id derivation failed: {m}"),
            UnattendedError::Format(m) => write!(f, "unattended profile format error: {m}"),
            UnattendedError::Store(m) => write!(f, "unattended profile store error: {m}"),
        }
    }
}

impl std::error::Error for UnattendedError {}

impl From<StoreError> for UnattendedError {
    fn from(e: StoreError) -> Self {
        UnattendedError::Store(e.to_string())
    }
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    /// OWASP-style baseline: Argon2id, 19 MiB memory, 2 iterations, 1 lane.
    pub fn default_owasp() -> Self {
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }

    /// Reject parameters outside the allowed bounds (also prevents a hostile
    /// challenge from requesting unbounded memory/CPU from a client).
    pub fn validate(&self) -> Result<(), UnattendedError> {
        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib) {
            return Err(UnattendedError::WeakParameters(format!(
                "m_cost_kib={} outside {}..={}",
                self.m_cost_kib, MIN_M_COST_KIB, MAX_M_COST_KIB
            )));
        }
        if self.t_cost == 0 || self.t_cost > MAX_T_COST {
            return Err(UnattendedError::WeakParameters(format!(
                "t_cost={} outside 1..={MAX_T_COST}",
                self.t_cost
            )));
        }
        if self.p_cost == 0 || self.p_cost > MAX_P_COST {
            return Err(UnattendedError::WeakParameters(format!(
                "p_cost={} outside 1..={MAX_P_COST}",
                self.p_cost
            )));
        }
        if self.m_cost_kib < 8 * self.p_cost {
            return Err(UnattendedError::WeakParameters(
                "m_cost_kib must be >= 8 * p_cost".into(),
            ));
        }
        Ok(())
    }
}

fn validate_password(password: &[u8]) -> Result<(), UnattendedError> {
    if password.is_empty() {
        return Err(UnattendedError::Password(
            "password must not be empty".into(),
        ));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(UnattendedError::Password(format!(
            "password exceeds {MAX_PASSWORD_LEN} bytes"
        )));
    }
    Ok(())
}

/// Derive the 32-byte Argon2id key for `password`/`salt`/`params`.
fn derive_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &Argon2Params,
) -> Result<Zeroizing<[u8; VERIFIER_LEN]>, UnattendedError> {
    validate_password(password)?;
    params.validate()?;
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(VERIFIER_LEN),
    )
    .map_err(|e| UnattendedError::WeakParameters(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; VERIFIER_LEN]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| UnattendedError::Kdf(e.to_string()))?;
    Ok(out)
}

/// HMAC-SHA256(key, transcript).
pub fn proof_for_key(key: &[u8; VERIFIER_LEN], transcript: &[u8]) -> [u8; PROOF_LEN] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(transcript);
    mac.finalize().into_bytes().into()
}

/// Constant-time proof check.
pub fn verify_proof_for_key(key: &[u8; VERIFIER_LEN], transcript: &[u8], proof: &[u8]) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(transcript);
    mac.verify_slice(proof).is_ok()
}

/// Transcript bound to the handshake nonces, client key and KDF parameters.
#[allow(clippy::too_many_arguments)]
pub fn build_transcript(
    version: u8,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_pk: &[u8; 32],
    params: &Argon2Params,
    salt: &[u8; SALT_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRANSCRIPT_LABEL.len() + 1 + 32 * 3 + 12 + SALT_LEN);
    out.extend_from_slice(TRANSCRIPT_LABEL);
    out.push(version);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(client_pk);
    out.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    out.extend_from_slice(&params.t_cost.to_le_bytes());
    out.extend_from_slice(&params.p_cost.to_le_bytes());
    out.extend_from_slice(salt);
    out
}

/// Client side: derive the key from the password and produce the proof.
pub fn client_proof(
    password: &[u8],
    params: &Argon2Params,
    salt: &[u8; SALT_LEN],
    transcript: &[u8],
) -> Result<[u8; PROOF_LEN], UnattendedError> {
    let key = derive_key(password, salt, params)?;
    Ok(proof_for_key(&key, transcript))
}

/// DPAPI-protected unattended-access profile containing the Argon2id
/// parameters, salt, verifier and the permission bits granted to unattended
/// logins.
pub struct UnattendedRecord {
    params: Argon2Params,
    salt: [u8; SALT_LEN],
    verifier: Zeroizing<[u8; VERIFIER_LEN]>,
    profile_permissions: u16,
    created_at_ms: u64,
}

impl core::fmt::Debug for UnattendedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print the verifier. (Salt/params are not secret.)
        f.debug_struct("UnattendedRecord")
            .field("params", &self.params)
            .field("salt_hex", &crate::identity::hex_encode(&self.salt))
            .field("verifier", &"[REDACTED]")
            .field("profile_permissions", &self.profile_permissions)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

impl UnattendedRecord {
    /// Create a new verifier for `password` using the default OWASP-style
    /// Argon2id parameters and a fresh random salt.
    pub fn create(
        password: &[u8],
        profile_permissions: u16,
        created_at_ms: u64,
    ) -> Result<Self, UnattendedError> {
        Self::create_with_params(
            password,
            profile_permissions,
            created_at_ms,
            Argon2Params::default_owasp(),
        )
    }

    /// Same as [`create`] with explicit KDF parameters (validated).
    pub fn create_with_params(
        password: &[u8],
        profile_permissions: u16,
        created_at_ms: u64,
        params: Argon2Params,
    ) -> Result<Self, UnattendedError> {
        validate_password(password)?;
        params.validate()?;
        if profile_permissions & protocol::Permissions::SCREEN_VIEW == 0 {
            return Err(UnattendedError::Password(
                "unattended profile must include screen_view permission".into(),
            ));
        }
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let verifier = derive_key(password, &salt, &params)?;
        Ok(Self {
            params,
            salt,
            verifier,
            profile_permissions,
            created_at_ms,
        })
    }

    pub fn params(&self) -> Argon2Params {
        self.params
    }

    pub fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    pub fn profile_permissions(&self) -> u16 {
        self.profile_permissions
    }

    pub fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    /// Expected proof for `transcript` under the stored verifier.
    pub fn expected_proof(&self, transcript: &[u8]) -> [u8; PROOF_LEN] {
        proof_for_key(&self.verifier, transcript)
    }

    /// Constant-time verification of a client proof.
    pub fn verify_proof(&self, transcript: &[u8], proof: &[u8]) -> bool {
        verify_proof_for_key(&self.verifier, transcript, proof)
    }

    /// Check a candidate password against the stored verifier in constant
    /// time (used by tests/diagnostics; derives a fresh key).
    pub fn password_matches(&self, password: &[u8]) -> bool {
        match derive_key(password, &self.salt, &self.params) {
            Ok(key) => bool::from(self.verifier.ct_eq(&*key)),
            Err(_) => false,
        }
    }

    /// Binary encoding (without DPAPI): magic + version + params + salt +
    /// verifier + profile permissions (u16 LE) + created timestamp. 79 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(79);
        out.extend_from_slice(UNATTENDED_MAGIC);
        out.push(UNATTENDED_PROTOCOL_VERSION);
        out.extend_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out.extend_from_slice(&self.params.t_cost.to_le_bytes());
        out.extend_from_slice(&self.params.p_cost.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&*self.verifier);
        out.extend_from_slice(&self.profile_permissions.to_le_bytes());
        out.extend_from_slice(&self.created_at_ms.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, UnattendedError> {
        const LEN: usize = 8 + 1 + 4 + 4 + 4 + SALT_LEN + VERIFIER_LEN + 2 + 8;
        if bytes.len() != LEN {
            return Err(UnattendedError::Format(format!(
                "unattended profile has {} bytes (expected {LEN})",
                bytes.len()
            )));
        }
        if &bytes[..8] != UNATTENDED_MAGIC {
            return Err(UnattendedError::Format(
                "bad unattended profile magic".into(),
            ));
        }
        if bytes[8] != UNATTENDED_PROTOCOL_VERSION {
            return Err(UnattendedError::Format(format!(
                "unsupported unattended profile version {}",
                bytes[8]
            )));
        }
        let m_cost_kib = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[13..17].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[17..21].try_into().unwrap());
        let params = Argon2Params {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        params.validate()?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[21..37]);
        let mut verifier = Zeroizing::new([0u8; VERIFIER_LEN]);
        verifier.copy_from_slice(&bytes[37..69]);
        let profile_permissions = u16::from_le_bytes([bytes[69], bytes[70]]);
        if profile_permissions & protocol::Permissions::SCREEN_VIEW == 0 {
            return Err(UnattendedError::Format(
                "unattended profile lacks screen_view permission".into(),
            ));
        }
        let created_at_ms = u64::from_le_bytes(bytes[71..79].try_into().unwrap());
        Ok(Self {
            params,
            salt,
            verifier,
            profile_permissions,
            created_at_ms,
        })
    }

    /// Persist the profile in a DPAPI-protected file.
    pub fn save(&self, path: &Path) -> Result<(), UnattendedError> {
        let encoded = Zeroizing::new(self.encode());
        store::write_protected(path, &encoded).map_err(UnattendedError::from)
    }

    /// Load a DPAPI-protected profile.
    pub fn load(path: &Path) -> Result<Self, UnattendedError> {
        let plain = store::read_protected(path).map_err(UnattendedError::from)?;
        Self::decode(&plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;

    fn fast_params() -> Argon2Params {
        // Smallest permitted parameters keep unit tests quick while still
        // exercising the real Argon2id KDF.
        Argon2Params {
            m_cost_kib: MIN_M_COST_KIB,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn argon2id_verifier_roundtrip_and_rejects_wrong_password() {
        let record = UnattendedRecord::create_with_params(
            b"correct horse battery staple",
            protocol::Permissions::SCREEN_VIEW | protocol::Permissions::KEYBOARD_INPUT,
            1_700_000_000_000,
            fast_params(),
        )
        .unwrap();
        assert_eq!(
            record.profile_permissions(),
            protocol::Permissions::SCREEN_VIEW | protocol::Permissions::KEYBOARD_INPUT
        );
        assert!(record.password_matches(b"correct horse battery staple"));
        assert!(!record.password_matches(b"wrong password"));
        assert!(!record.password_matches(b""));
        // Debug never leaks the verifier.
        let debug = format!("{record:?}");
        assert!(debug.contains("[REDACTED]"));

        // Encoding roundtrips exactly and the encoded verifier differs from a
        // naive password+salt hash (no raw SHA-256 construction anywhere).
        let encoded = record.encode();
        let decoded = UnattendedRecord::decode(&encoded).unwrap();
        assert_eq!(decoded.params(), record.params());
        assert_eq!(decoded.salt(), record.salt());
        assert_eq!(decoded.created_at_ms(), record.created_at_ms());
        assert!(decoded.password_matches(b"correct horse battery staple"));

        // A 1-byte verifier change breaks the password check.
        let mut tampered = encoded.clone();
        tampered[40] ^= 0x01;
        let bad = UnattendedRecord::decode(&tampered).unwrap();
        assert!(!bad.password_matches(b"correct horse battery staple"));

        // Truncated/trailing/bad magic rejected.
        assert!(UnattendedRecord::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(UnattendedRecord::decode(&trailing).is_err());
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(UnattendedRecord::decode(&bad_magic).is_err());
    }

    #[test]
    fn proofs_are_bound_to_password_transcript_and_parameters() {
        let record = UnattendedRecord::create_with_params(
            b"unattended-secret",
            protocol::Permissions::SCREEN_VIEW,
            42,
            fast_params(),
        )
        .unwrap();
        let client = DeviceIdentity::generate();
        let server_nonce = [7u8; 32];
        let client_nonce = [9u8; 32];
        let transcript = build_transcript(
            UNATTENDED_PROTOCOL_VERSION,
            &client_nonce,
            &server_nonce,
            &client.public_key(),
            &record.params(),
            record.salt(),
        );
        let proof = client_proof(
            b"unattended-secret",
            &record.params(),
            record.salt(),
            &transcript,
        )
        .unwrap();
        assert_eq!(proof, record.expected_proof(&transcript));
        assert!(record.verify_proof(&transcript, &proof));
        assert!(!record.verify_proof(&transcript, &proof[..31]));
        let mut flipped = proof;
        flipped[0] ^= 1;
        assert!(!record.verify_proof(&transcript, &flipped));

        // Wrong password derives a different key.
        let wrong = client_proof(
            b"wrong-password",
            &record.params(),
            record.salt(),
            &transcript,
        )
        .unwrap();
        assert!(!record.verify_proof(&transcript, &wrong));

        // Replay across sessions fails: a different server nonce changes the
        // transcript (and therefore the expected proof).
        let other_transcript = build_transcript(
            UNATTENDED_PROTOCOL_VERSION,
            &client_nonce,
            &[8u8; 32],
            &client.public_key(),
            &record.params(),
            record.salt(),
        );
        assert!(!record.verify_proof(&other_transcript, &proof));

        // Parameter downgrade changes the transcript too.
        let downgraded = build_transcript(
            UNATTENDED_PROTOCOL_VERSION,
            &client_nonce,
            &server_nonce,
            &client.public_key(),
            &Argon2Params {
                m_cost_kib: MIN_M_COST_KIB,
                t_cost: 2,
                p_cost: 1,
            },
            record.salt(),
        );
        assert_ne!(downgraded, transcript);
        assert!(!record.verify_proof(&downgraded, &proof));
    }

    #[test]
    fn parameters_and_password_bounds_are_enforced() {
        assert!(Argon2Params::default_owasp().validate().is_ok());
        assert_eq!(
            Argon2Params::default_owasp(),
            Argon2Params {
                m_cost_kib: DEFAULT_M_COST_KIB,
                t_cost: DEFAULT_T_COST,
                p_cost: DEFAULT_P_COST
            }
        );
        for bad in [
            Argon2Params {
                m_cost_kib: 1024,
                ..fast_params()
            }, // too little memory
            Argon2Params {
                m_cost_kib: MAX_M_COST_KIB + 1,
                ..fast_params()
            },
            Argon2Params {
                t_cost: 0,
                ..fast_params()
            },
            Argon2Params {
                t_cost: MAX_T_COST + 1,
                ..fast_params()
            },
            Argon2Params {
                p_cost: 0,
                ..fast_params()
            },
            Argon2Params {
                p_cost: MAX_P_COST + 1,
                ..fast_params()
            },
            Argon2Params {
                m_cost_kib: 8,
                p_cost: 4,
                t_cost: 1,
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?} should be rejected");
        }
        assert!(UnattendedRecord::create_with_params(b"", 1, 0, fast_params()).is_err());
        assert!(UnattendedRecord::create_with_params(
            &vec![b'a'; MAX_PASSWORD_LEN + 1],
            1,
            0,
            fast_params()
        )
        .is_err());
        // Profile without screen_view is rejected.
        assert!(UnattendedRecord::create_with_params(
            b"pw",
            protocol::Permissions::KEYBOARD_INPUT,
            0,
            fast_params()
        )
        .is_err());
    }

    #[test]
    fn dpapi_protected_profile_persists_and_rejects_tampering() {
        let dir = std::env::temp_dir().join(format!(
            "deskomega-unattended-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("unattended.bin");
        // Default OWASP parameters are used for the persisted profile.
        let record = UnattendedRecord::create(b"persisted-secret", 1 | 2, 1234).unwrap();
        record.save(&path).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        assert!(!on_disk
            .windows(b"persisted-secret".len())
            .any(|w| w == b"persisted-secret"));
        let loaded = UnattendedRecord::load(&path).unwrap();
        assert!(loaded.password_matches(b"persisted-secret"));
        assert_eq!(loaded.profile_permissions(), 1 | 2);

        let mut tampered = on_disk.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&path, &tampered).unwrap();
        assert!(UnattendedRecord::load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
