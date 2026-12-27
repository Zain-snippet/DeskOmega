//! Device pairing allow-list (trusted viewer Ed25519 public keys).
//!
//! Pairing files contain only **public** keys (64 hex chars per line), never
//! secrets, so they are stored as plain text. The parser is strict and fails
//! closed: an unreadable or malformed file never widens access.

use crate::identity::{hex_encode, parse_hex_key};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum paired devices accepted from one file.
pub const MAX_PAIRED_DEVICES: usize = 256;
/// Maximum pairing file size read into memory.
pub const MAX_PAIRING_FILE_BYTES: u64 = 64 * 1024;
const HEADER: &str =
    "# DeskOmega paired devices v1 - trusted viewer Ed25519 public keys (not secrets)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    Io {
        path: PathBuf,
        message: String,
    },
    Format {
        path: Option<PathBuf>,
        message: String,
    },
}

impl core::fmt::Display for PairingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PairingError::Io { path, message } => {
                write!(
                    f,
                    "pairing store I/O error at {}: {message}",
                    path.display()
                )
            }
            PairingError::Format {
                path: Some(path),
                message,
            } => {
                write!(f, "pairing file {} is malformed: {message}", path.display())
            }
            PairingError::Format {
                path: None,
                message,
            } => {
                write!(f, "pairing data is malformed: {message}")
            }
        }
    }
}

impl std::error::Error for PairingError {}

/// Parse a pairing file. Blank lines and `#` comments are ignored; every other
/// line must be exactly one 64-hex-character Ed25519 public key.
pub fn parse_pairings(text: &str) -> Result<Vec<[u8; 32]>, PairingError> {
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = parse_hex_key::<32>(line).ok_or_else(|| PairingError::Format {
            path: None,
            message: format!(
                "line {}: expected a 64-hex-character Ed25519 public key",
                idx + 1
            ),
        })?;
        if !keys.contains(&key) {
            if keys.len() >= MAX_PAIRED_DEVICES {
                return Err(PairingError::Format {
                    path: None,
                    message: format!("more than {MAX_PAIRED_DEVICES} paired devices"),
                });
            }
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Load paired viewer keys. A missing file means "no paired devices" (empty
/// list); any other I/O or format error is reported so callers fail closed.
pub fn load_pairings(path: &Path) -> Result<Vec<[u8; 32]>, PairingError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(PairingError::Io {
                path: path.to_path_buf(),
                message: e.to_string(),
            })
        }
    };
    if meta.len() > MAX_PAIRING_FILE_BYTES {
        return Err(PairingError::Format {
            path: Some(path.to_path_buf()),
            message: format!("file exceeds {MAX_PAIRING_FILE_BYTES} bytes"),
        });
    }
    let text = fs::read_to_string(path).map_err(|e| PairingError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    parse_pairings(&text).map_err(|e| match e {
        PairingError::Format { message, .. } => PairingError::Format {
            path: Some(path.to_path_buf()),
            message,
        },
        other => other,
    })
}

/// Atomically save the pairing list.
pub fn save_pairings(path: &Path, keys: &[[u8; 32]]) -> Result<(), PairingError> {
    if keys.len() > MAX_PAIRED_DEVICES {
        return Err(PairingError::Format {
            path: None,
            message: format!("more than {MAX_PAIRED_DEVICES} paired devices"),
        });
    }
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    for key in keys {
        out.push_str(&hex_encode(key));
        out.push('\n');
    }
    let io = |e: crate::store::StoreError| PairingError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| PairingError::Io {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;
        }
    }
    crate::store::write_atomic(path, out.as_bytes()).map_err(io)
}

/// Add a viewer public key. Returns `(keys, added)` where `added == false`
/// when the key was already paired.
pub fn add_pairing(path: &Path, key: [u8; 32]) -> Result<(Vec<[u8; 32]>, bool), PairingError> {
    let mut keys = load_pairings(path)?;
    if keys.contains(&key) {
        return Ok((keys, false));
    }
    keys.push(key);
    save_pairings(path, &keys)?;
    Ok((keys, true))
}

/// Remove a paired viewer public key. Returns `(keys, removed)`.
pub fn remove_pairing(path: &Path, key: &[u8; 32]) -> Result<(Vec<[u8; 32]>, bool), PairingError> {
    let mut keys = load_pairings(path)?;
    let before = keys.len();
    keys.retain(|k| k != key);
    let removed = keys.len() != before;
    if removed {
        save_pairings(path, &keys)?;
    }
    Ok((keys, removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "deskomega-pairing-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ))
            .join("pairings.txt")
    }

    #[test]
    fn parse_accepts_comments_and_keys_and_rejects_malformed() {
        let a = DeviceIdentity::generate();
        let b = DeviceIdentity::generate();
        let text = format!(
            "# header\n\n{}\n{}\n{}\n",
            hex_encode(&a.public_key()),
            hex_encode(&b.public_key()).to_uppercase(),
            hex_encode(&a.public_key()),
        );
        let keys = parse_pairings(&text).unwrap();
        assert_eq!(keys, vec![a.public_key(), b.public_key()]);

        assert!(parse_pairings("not-a-key").is_err());
        assert!(parse_pairings(&hex_encode(&[0u8; 31])).is_err());
        assert!(parse_pairings(&format!("{} extra", hex_encode(&[0u8; 32]))).is_err());
        assert!(parse_pairings(&format!("{}0", hex_encode(&[0u8; 32]))).is_err());
        assert!(parse_pairings("").unwrap().is_empty());
    }

    #[test]
    fn pairing_file_roundtrips_and_limits_entries() {
        let path = temp_path("roundtrip");
        // Missing file is an empty list, not an error.
        assert!(load_pairings(&path).unwrap().is_empty());

        let a = DeviceIdentity::generate();
        let b = DeviceIdentity::generate();
        let (keys, added) = add_pairing(&path, a.public_key()).unwrap();
        assert!(added);
        assert_eq!(keys, vec![a.public_key()]);
        let (keys, added) = add_pairing(&path, a.public_key()).unwrap();
        assert!(!added);
        assert_eq!(keys.len(), 1);
        let (keys, added) = add_pairing(&path, b.public_key()).unwrap();
        assert!(added);
        assert_eq!(keys.len(), 2);
        assert_eq!(
            load_pairings(&path).unwrap(),
            vec![a.public_key(), b.public_key()]
        );

        let (keys, removed) = remove_pairing(&path, &a.public_key()).unwrap();
        assert!(removed);
        assert_eq!(keys, vec![b.public_key()]);
        let (_, removed) = remove_pairing(&path, &a.public_key()).unwrap();
        assert!(!removed);

        // A malformed file is an error, never an empty list.
        fs::write(&path, "garbage\n").unwrap();
        assert!(matches!(
            load_pairings(&path),
            Err(PairingError::Format { .. })
        ));
        assert!(add_pairing(&path, a.public_key()).is_err());

        // Oversized file rejected.
        fs::write(&path, "a".repeat(MAX_PAIRING_FILE_BYTES as usize + 1)).unwrap();
        assert!(load_pairings(&path).is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pairing_cap_is_enforced() {
        let mut keys = Vec::new();
        for _ in 0..=MAX_PAIRED_DEVICES {
            keys.push([keys.len() as u8; 32]);
        }
        // Build distinct keys properly.
        for (i, k) in keys.iter_mut().enumerate() {
            k[0] = (i & 0xff) as u8;
            k[1] = ((i >> 8) & 0xff) as u8;
        }
        let path = temp_path("cap");
        assert!(save_pairings(&path, &keys).is_err());
        assert!(save_pairings(&path, &keys[..MAX_PAIRED_DEVICES]).is_ok());
        let text = fs::read_to_string(&path).unwrap();
        assert!(parse_pairings(&text).is_ok());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
