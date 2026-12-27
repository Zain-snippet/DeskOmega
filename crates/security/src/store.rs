//! DPAPI-protected secret storage and persistent device identity.
//!
//! Secrets (Ed25519 device seeds, unattended-access verifiers, update
//! rollback state) are encrypted and integrity-protected with Windows DPAPI
//! in **current-user scope** (`CryptProtectData` / `CryptUnprotectData` with
//! `CRYPTPROTECT_UI_FORBIDDEN` and fixed application entropy). No secret is
//! ever stored in plaintext in a config file or logged.
//!
//! Files live under `%LOCALAPPDATA%\DeskOmega\` (whose inherited DACL grants
//! access only to the owning user, SYSTEM and Administrators) and are written
//! atomically (temp file + fsync + replace). Corrupt or tampered blobs are
//! reported as errors and are **never** silently overwritten or regenerated.

use crate::identity::DeviceIdentity;
use core::ffi::c_void;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Envelope magic for DPAPI-protected store files.
pub const STORE_MAGIC: &[u8; 8] = b"DOENC1\0\0";
const ENTROPY: &[u8] = b"DeskOmega.secret-store.v1";
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const MAX_STORE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SECRET_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    NotFound(PathBuf),
    Io {
        path: Option<PathBuf>,
        message: String,
    },
    Crypto(String),
    Format(String),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::NotFound(path) => write!(f, "secret file not found: {}", path.display()),
            StoreError::Io { path, message } => match path {
                Some(p) => write!(f, "secret store I/O error at {}: {message}", p.display()),
                None => write!(f, "secret store I/O error: {message}"),
            },
            StoreError::Crypto(message) => write!(f, "DPAPI error: {message}"),
            StoreError::Format(message) => write!(f, "secret store format error: {message}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

/// Encrypt and authenticate `plaintext` with current-user DPAPI.
/// Returns `STORE_MAGIC || dpapi_blob`.
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
    if plaintext.is_empty() {
        return Err(StoreError::Format(
            "refusing to protect an empty secret".into(),
        ));
    }
    if plaintext.len() > MAX_SECRET_BYTES {
        return Err(StoreError::Format("secret is too large to protect".into()));
    }
    let mut input = plaintext.to_vec();
    let mut entropy = ENTROPY.to_vec();
    let blob = unsafe {
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let input_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &input_blob,
            core::ptr::null(),
            &entropy_blob,
            core::ptr::null_mut(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 {
            let code = GetLastError();
            input.zeroize();
            entropy.zeroize();
            return Err(StoreError::Crypto(format!(
                "CryptProtectData failed (win32 error {code})"
            )));
        }
        let bytes = if output.pb_data.is_null() || output.cb_data == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec()
        };
        if !output.pb_data.is_null() {
            LocalFree(output.pb_data as *mut c_void);
        }
        bytes
    };
    input.zeroize();
    entropy.zeroize();
    if blob.is_empty() {
        return Err(StoreError::Crypto(
            "CryptProtectData returned an empty blob".into(),
        ));
    }
    let mut envelope = Vec::with_capacity(STORE_MAGIC.len() + blob.len());
    envelope.extend_from_slice(STORE_MAGIC);
    envelope.extend_from_slice(&blob);
    Ok(envelope)
}

/// Verify and decrypt a `protect` envelope with current-user DPAPI.
/// Tampered, truncated or foreign blobs fail closed.
pub fn unprotect(envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if envelope.len() <= STORE_MAGIC.len() || envelope.len() as u64 > MAX_STORE_FILE_BYTES {
        return Err(StoreError::Format(
            "envelope missing magic or has invalid length".into(),
        ));
    }
    if &envelope[..STORE_MAGIC.len()] != STORE_MAGIC {
        return Err(StoreError::Format("unrecognized secret store magic".into()));
    }
    let mut blob = envelope[STORE_MAGIC.len()..].to_vec();
    let mut entropy = ENTROPY.to_vec();
    let plain = unsafe {
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let input_blob = DataBlob {
            cb_data: blob.len() as u32,
            pb_data: blob.as_mut_ptr(),
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &input_blob,
            core::ptr::null_mut(),
            &entropy_blob,
            core::ptr::null_mut(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 {
            let code = GetLastError();
            blob.zeroize();
            entropy.zeroize();
            return Err(StoreError::Crypto(format!(
                "CryptUnprotectData failed (win32 error {code})"
            )));
        }
        let mut plain = Vec::new();
        if !output.pb_data.is_null() && output.cb_data > 0 {
            plain.extend_from_slice(core::slice::from_raw_parts(
                output.pb_data,
                output.cb_data as usize,
            ));
        }
        if !output.pb_data.is_null() {
            LocalFree(output.pb_data as *mut c_void);
        }
        plain
    };
    blob.zeroize();
    entropy.zeroize();
    Ok(Zeroizing::new(plain))
}

/// Atomically write `bytes` to `path` (temp file in the same directory, fsync,
/// then replace).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| StoreError::Io {
                path: Some(parent.to_path_buf()),
                message: format!("create_dir_all: {e}"),
            })?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| StoreError::Io {
            path: Some(path.to_path_buf()),
            message: "path has no valid file name".into(),
        })?;
    if file_name.len() > 128 {
        return Err(StoreError::Format("store file name too long".into()));
    }
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io {
            path: Some(tmp),
            message: format!("write failed: {e}"),
        });
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io {
            path: Some(path.to_path_buf()),
            message: format!("atomic replace failed: {e}"),
        });
    }
    Ok(())
}

/// Encrypt with DPAPI and atomically write the envelope to `path`.
pub fn write_protected(path: &Path, plaintext: &[u8]) -> Result<(), StoreError> {
    let envelope = protect(plaintext)?;
    write_atomic(path, &envelope)
}

/// Read `path` and decrypt it with DPAPI.
pub fn read_protected(path: &Path) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound(path.to_path_buf()))
        }
        Err(e) => {
            return Err(StoreError::Io {
                path: Some(path.to_path_buf()),
                message: e.to_string(),
            })
        }
    };
    if meta.len() > MAX_STORE_FILE_BYTES {
        return Err(StoreError::Format(format!(
            "store file {} exceeds maximum size",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|e| StoreError::Io {
        path: Some(path.to_path_buf()),
        message: e.to_string(),
    })?;
    unprotect(&bytes)
}

/// Default directory for DeskOmega DPAPI-protected files:
/// `%LOCALAPPDATA%\DeskOmega`.
pub fn data_dir() -> Result<PathBuf, StoreError> {
    match std::env::var_os("LOCALAPPDATA") {
        Some(v) if !v.is_empty() => Ok(PathBuf::from(v).join("DeskOmega")),
        _ => Err(StoreError::Io {
            path: None,
            message: "LOCALAPPDATA is not set; cannot resolve secret store directory".into(),
        }),
    }
}

/// Resolve `file` under [`data_dir`].
pub fn default_data_path(file: &str) -> Result<PathBuf, StoreError> {
    if file.is_empty() || file.contains(['/', '\\']) || file == "." || file == ".." {
        return Err(StoreError::Format(format!(
            "invalid data file name '{file}'"
        )));
    }
    Ok(data_dir()?.join(file))
}

/// Load the Ed25519 device identity from `path` (DPAPI-protected 32-byte
/// seed), creating and persisting a fresh identity on first use.
///
/// Returns `(identity, created)`. A corrupt, tampered or wrong-length secret
/// file is an error: it is never overwritten.
pub fn load_or_create_identity(path: &Path) -> Result<(DeviceIdentity, bool), StoreError> {
    match read_protected(path) {
        Ok(secret) => {
            if secret.len() != 32 {
                return Err(StoreError::Format(format!(
                    "identity secret has {} bytes (expected 32)",
                    secret.len()
                )));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&secret);
            let identity = DeviceIdentity::from_seed(seed);
            seed.zeroize();
            Ok((identity, false))
        }
        Err(StoreError::NotFound(_)) => {
            let identity = DeviceIdentity::generate();
            let mut seed = identity.expose_seed();
            let result = write_protected(path, &seed);
            seed.zeroize();
            result?;
            Ok((identity, true))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "deskomega-sec-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn dpapi_roundtrip_hides_plaintext_and_rejects_tampering() {
        let secret = b"super-secret-seed-material-0123456789";
        let envelope = protect(secret).unwrap();
        assert!(envelope.starts_with(STORE_MAGIC));
        assert!(!envelope
            .windows(secret.len())
            .any(|w| w == secret.as_slice()));
        let plain = unprotect(&envelope).unwrap();
        assert_eq!(&plain[..], secret);

        // Flip one ciphertext byte: DPAPI integrity check must fail.
        let mut tampered = envelope.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(unprotect(&tampered), Err(StoreError::Crypto(_))));

        // Truncated, bad magic and empty inputs fail closed.
        assert!(unprotect(&envelope[..STORE_MAGIC.len() + 1]).is_err());
        let mut bad_magic = envelope.clone();
        bad_magic[0] = b'X';
        assert!(unprotect(&bad_magic).is_err());
        assert!(protect(b"").is_err());
    }

    #[test]
    fn protected_file_is_atomic_and_not_plaintext() {
        let path = temp_path("secret.bin");
        let plaintext = b"update rollback state plaintext marker";
        write_protected(&path, plaintext).unwrap();
        let on_disk = fs::read(&path).unwrap();
        assert!(on_disk.starts_with(STORE_MAGIC));
        assert!(!on_disk.windows(plaintext.len()).any(|w| w == plaintext));
        assert_eq!(&read_protected(&path).unwrap()[..], plaintext);

        // Overwriting with a new secret atomically replaces the old one.
        write_protected(&path, b"second secret").unwrap();
        assert_eq!(&read_protected(&path).unwrap()[..], b"second secret");

        // No temp files left behind.
        let dir = path.parent().unwrap();
        let leftovers: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());

        let missing = path.with_file_name("does-not-exist.bin");
        assert!(matches!(
            read_protected(&missing),
            Err(StoreError::NotFound(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn persistent_identity_survives_reload_and_rejects_corruption() {
        let path = temp_path("identity.bin");
        let (first, created) = load_or_create_identity(&path).unwrap();
        assert!(created);
        let (second, created_again) = load_or_create_identity(&path).unwrap();
        assert!(!created_again);
        assert_eq!(first.public_key(), second.public_key());
        assert_eq!(first.device_id(), second.device_id());

        // On disk: DPAPI envelope, never the raw seed.
        let on_disk = fs::read(&path).unwrap();
        assert!(!on_disk
            .windows(32)
            .any(|w| w == first.expose_seed().as_slice()));

        // Tampered file: error, and the file is left untouched (no silent key
        // regeneration).
        let mut corrupted = on_disk.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x80;
        fs::write(&path, &corrupted).unwrap();
        let err = load_or_create_identity(&path).unwrap_err();
        assert!(matches!(err, StoreError::Crypto(_)));
        assert_eq!(fs::read(&path).unwrap(), corrupted);

        // A valid envelope with the wrong secret length is rejected too.
        write_protected(&path, b"too-short").unwrap();
        let err = load_or_create_identity(&path).unwrap_err();
        assert!(matches!(err, StoreError::Format(_)));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn default_data_path_is_confined_to_localappdata() {
        if std::env::var_os("LOCALAPPDATA").is_some() {
            let p = default_data_path("identity.bin").unwrap();
            assert!(
                p.ends_with("DeskOmega\\identity.bin") || p.ends_with("DeskOmega/identity.bin")
            );
            assert!(default_data_path("../escape").is_err());
            assert!(default_data_path("").is_err());
        }
    }
}
