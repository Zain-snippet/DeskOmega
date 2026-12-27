//! Virtual printer redirection primitives.
//!
//! Document jobs are carried end-to-end in bounded `PrintJob` protocol
//! messages. The sending side snapshots a completed spool file
//! ([`capture_job`] / [`read_spool_job`]); the receiving side verifies the FNV-1a
//! checksum and writes the document into a confined spool directory
//! ([`spool_job`]). Names reject traversal, reserved Windows device names and
//! trailing dots/spaces via [`file_transfer::validate_file_name`], and writes
//! never overwrite an existing file.

use protocol::MAX_PRINT_JOB_BYTES;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Maximum document name length accepted for a redirected print job. Leaves
/// room for the `job-<id>-<n>-` uniqueness prefix inside a 255-byte filename.
pub const MAX_PRINT_DOCUMENT_NAME_LEN: usize = 200;
/// Documents larger than this are not redirected (bounded memory/message).
pub const MAX_PRINT_DOCUMENT_BYTES: usize = MAX_PRINT_JOB_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterError {
    InvalidName(String),
    ChecksumMismatch { expected: u64, actual: u64 },
    TooLarge { len: usize, max: usize },
    Io(String),
}

impl core::fmt::Display for PrinterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PrinterError::InvalidName(why) => write!(f, "invalid print document name: {why}"),
            PrinterError::ChecksumMismatch { expected, actual } => write!(
                f,
                "print job checksum mismatch: expected {expected:016x}, got {actual:016x}"
            ),
            PrinterError::TooLarge { len, max } => {
                write!(f, "print job of {len} bytes exceeds {max}")
            }
            PrinterError::Io(why) => write!(f, "printer spool I/O error: {why}"),
        }
    }
}

impl std::error::Error for PrinterError {}

impl From<file_transfer::FileError> for PrinterError {
    fn from(e: file_transfer::FileError) -> Self {
        PrinterError::InvalidName(e.to_string())
    }
}

fn validate_document_name(name: &str) -> Result<(), PrinterError> {
    if name.is_empty() || name.len() > MAX_PRINT_DOCUMENT_NAME_LEN {
        return Err(PrinterError::InvalidName(format!(
            "length {} must be 1..={MAX_PRINT_DOCUMENT_NAME_LEN}",
            name.len()
        )));
    }
    file_transfer::validate_file_name(name)?;
    Ok(())
}

/// A print job snapshot read from an agent-side spool file or about to be
/// validated for transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedJob {
    pub name: String,
    pub data: Vec<u8>,
    pub checksum: u64,
}

/// Result of redirecting a print job into a viewer-side spool directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpooledJob {
    pub path: PathBuf,
    pub bytes: usize,
    pub checksum: u64,
}

/// Read a completed spool file as a bounded [`CapturedJob`].
pub fn read_spool_job(path: &Path) -> Result<CapturedJob, PrinterError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| PrinterError::InvalidName("spool file has no UTF-8 name".into()))?
        .to_owned();
    validate_document_name(&name)?;
    let meta = fs::metadata(path).map_err(|e| PrinterError::Io(format!("metadata: {e}")))?;
    if !meta.is_file() {
        return Err(PrinterError::Io("spool entry is not a regular file".into()));
    }
    let len = meta.len() as usize;
    if len > MAX_PRINT_DOCUMENT_BYTES {
        return Err(PrinterError::TooLarge {
            len,
            max: MAX_PRINT_DOCUMENT_BYTES,
        });
    }
    let data = fs::read(path).map_err(|e| PrinterError::Io(format!("read spool file: {e}")))?;
    if data.len() > MAX_PRINT_DOCUMENT_BYTES {
        return Err(PrinterError::TooLarge {
            len: data.len(),
            max: MAX_PRINT_DOCUMENT_BYTES,
        });
    }
    let checksum = file_transfer::fnv1a64(&data);
    Ok(CapturedJob {
        name,
        data,
        checksum,
    })
}

/// List candidate job files in an agent spool directory, deterministically
/// sorted. Subdirectories, dot-prefixed temporary files and `processed` are
/// skipped. A missing directory yields an empty list.
pub fn list_pending_spool_files(dir: &Path) -> Result<Vec<PathBuf>, PrinterError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(PrinterError::Io(format!("read spool dir: {e}"))),
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name == "processed" {
            continue;
        }
        if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// Move a successfully redirected spool file into `<dir>/processed/` so it is
/// not sent again. Never overwrites an existing processed file.
pub fn mark_processed(dir: &Path, path: &Path) -> Result<PathBuf, PrinterError> {
    let processed = dir.join("processed");
    fs::create_dir_all(&processed)
        .map_err(|e| PrinterError::Io(format!("create processed dir: {e}")))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| PrinterError::InvalidName("spool file has no UTF-8 name".into()))?;
    for attempt in 0..10_000u32 {
        let candidate = if attempt == 0 {
            processed.join(name)
        } else {
            processed.join(format!("{name}.{attempt}"))
        };
        if candidate.exists() {
            continue;
        }
        match fs::rename(path, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(PrinterError::Io(format!("move processed job: {e}"))),
        }
    }
    Err(PrinterError::Io(
        "could not allocate a processed file name".into(),
    ))
}

/// Validate, verify and atomically write one redirected print job into
/// `dir`. Returns the final confined path.
pub fn spool_job(
    dir: &Path,
    job_id: u32,
    name: &str,
    data: &[u8],
    checksum: u64,
) -> Result<SpooledJob, PrinterError> {
    validate_document_name(name)?;
    if data.len() > MAX_PRINT_DOCUMENT_BYTES {
        return Err(PrinterError::TooLarge {
            len: data.len(),
            max: MAX_PRINT_DOCUMENT_BYTES,
        });
    }
    let actual = file_transfer::fnv1a64(data);
    if actual != checksum {
        return Err(PrinterError::ChecksumMismatch {
            expected: checksum,
            actual,
        });
    }
    fs::create_dir_all(dir).map_err(|e| PrinterError::Io(format!("create spool dir: {e}")))?;
    let canonical =
        fs::canonicalize(dir).map_err(|e| PrinterError::Io(format!("canonicalize: {e}")))?;
    let mut last_err = None;
    for attempt in 0..10_000u32 {
        let final_name = if attempt == 0 {
            format!("job-{job_id:08}-{name}")
        } else {
            format!("job-{job_id:08}-{attempt}-{name}")
        };
        if final_name.len() > 255 {
            return Err(PrinterError::InvalidName(
                "generated spool file name exceeds 255 bytes".into(),
            ));
        }
        let final_path = canonical.join(&final_name);
        if final_path.parent() != Some(canonical.as_path()) {
            return Err(PrinterError::InvalidName(
                "spool path escapes output directory".into(),
            ));
        }
        if final_path.exists() {
            continue;
        }
        let tmp_path = canonical.join(format!(".tmp-{job_id:08}-{attempt}"));
        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(data)?;
            file.flush()?;
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();
        match write_result {
            Ok(()) => {
                return Ok(SpooledJob {
                    path: final_path,
                    bytes: data.len(),
                    checksum,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                last_err = Some(e);
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(PrinterError::Io(format!("write spool job: {e}")));
            }
        }
    }
    Err(PrinterError::Io(format!(
        "could not allocate a spool file name: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "exhausted attempts".into())
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use file_transfer::fnv1a64;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "deskomega-printer-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn spool_writes_verified_bounded_document() {
        let dir = temp_dir("ok");
        let data = b"%PDF-1.4 print job bytes";
        let sum = fnv1a64(data);
        let job = spool_job(&dir, 7, "invoice.pdf", data, sum).unwrap();
        assert_eq!(fs::read(&job.path).unwrap(), data);
        assert_eq!(job.bytes, data.len());
        assert_eq!(job.checksum, sum);
        assert!(job.path.starts_with(fs::canonicalize(&dir).unwrap()));
        assert_eq!(
            job.path.file_name().and_then(|n| n.to_str()),
            Some("job-00000007-invoice.pdf")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_rejects_bad_names_checksum_size_and_avoids_overwrite() {
        let dir = temp_dir("reject");
        let data = b"hello";
        let sum = fnv1a64(data);
        for bad in ["../evil.txt", "a/b.txt", "CON", "name.", "name ", "NUL.txt"] {
            assert!(
                matches!(
                    spool_job(&dir, 1, bad, data, sum),
                    Err(PrinterError::InvalidName(_))
                ),
                "name {bad:?} should be rejected"
            );
        }
        assert!(matches!(
            spool_job(
                &dir,
                1,
                &"a".repeat(MAX_PRINT_DOCUMENT_NAME_LEN + 1),
                data,
                sum
            ),
            Err(PrinterError::InvalidName(_))
        ));
        assert!(matches!(
            spool_job(&dir, 1, "ok.txt", data, sum ^ 1),
            Err(PrinterError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            spool_job(
                &dir,
                1,
                "big.bin",
                &vec![0u8; MAX_PRINT_DOCUMENT_BYTES + 1],
                0
            ),
            Err(PrinterError::TooLarge { .. })
        ));
        // Two jobs with the same id/name produce distinct files.
        let first = spool_job(&dir, 3, "dup.txt", data, sum).unwrap();
        let second = spool_job(&dir, 3, "dup.txt", data, sum).unwrap();
        assert_ne!(first.path, second.path);
        assert_eq!(fs::read(&first.path).unwrap(), data);
        assert_eq!(fs::read(&second.path).unwrap(), data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_and_processed_spool_helpers() {
        let dir = temp_dir("capture");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.txt"), b"print me").unwrap();
        fs::write(dir.join(".partial"), b"skip").unwrap();
        fs::create_dir_all(dir.join("processed")).unwrap();
        let pending = list_pending_spool_files(&dir).unwrap();
        assert_eq!(pending, vec![dir.join("report.txt")]);
        let captured = read_spool_job(&pending[0]).unwrap();
        assert_eq!(captured.name, "report.txt");
        assert_eq!(captured.data, b"print me");
        assert_eq!(captured.checksum, fnv1a64(b"print me"));
        let moved = mark_processed(&dir, &pending[0]).unwrap();
        assert!(moved.exists());
        assert!(!dir.join("report.txt").exists());
        assert!(list_pending_spool_files(&dir).unwrap().is_empty());
        // Re-creating and moving again uses a non-overwriting suffix.
        fs::write(dir.join("report.txt"), b"second").unwrap();
        let moved2 = mark_processed(&dir, &dir.join("report.txt")).unwrap();
        assert_ne!(moved, moved2);
        assert_eq!(fs::read(&moved).unwrap(), b"print me");
        assert_eq!(fs::read(&moved2).unwrap(), b"second");
        // Missing directory is an empty scan, not an error.
        assert!(list_pending_spool_files(&dir.join("missing"))
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
