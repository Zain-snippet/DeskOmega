//! File transfer chunking and integrity checks.
//!
//! Transfers are split into bounded chunks (`<= 32 KiB`), described by a
//! [`FileManifest`] carrying total length, chunk count and an FNV-1a checksum.
//! All size arithmetic is checked and reassembly is capped by the manifest.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_CHUNK_SIZE: usize = 32 * 1024;
pub const MAX_FILE_NAME_LEN: usize = 255;
/// Refuse manifests claiming absurd totals before any allocation.
pub const MAX_TRANSFER_LEN: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
/// Per-session quota for completed incoming transfers (512 MiB).
pub const DEFAULT_SESSION_QUOTA_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    InvalidName,
    InvalidChunkSize(u32),
    InvalidManifest(String),
    TooLarge(u64),
    Overflow,
    ChunkIndexOutOfRange {
        index: u32,
        count: u32,
    },
    UnexpectedChunk {
        expected: u32,
        got: u32,
    },
    ChunkTooLarge {
        len: usize,
        max: usize,
    },
    ChunkLength {
        index: u32,
        expected: usize,
        actual: usize,
    },
    ChunkCountMismatch {
        expected: u32,
        actual: usize,
    },
    LengthMismatch {
        expected: u64,
        actual: u64,
    },
    ChecksumMismatch {
        expected: u64,
        actual: u64,
    },
    QuotaExceeded {
        requested: u64,
        used: u64,
        limit: u64,
    },
    AlreadyExists(String),
    Destination(String),
    Io(String),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileError::InvalidName => write!(f, "invalid file name (must be a bare file name)"),
            FileError::InvalidChunkSize(n) => {
                write!(f, "invalid chunk size {n} (must be 1..={MAX_CHUNK_SIZE})")
            }
            FileError::TooLarge(n) => {
                write!(f, "file of {n} bytes exceeds limit {MAX_TRANSFER_LEN}")
            }
            FileError::InvalidManifest(msg) => write!(f, "invalid file manifest: {msg}"),
            FileError::Overflow => write!(f, "arithmetic overflow in file manifest"),
            FileError::ChunkIndexOutOfRange { index, count } => {
                write!(f, "chunk index {index} out of range (count {count})")
            }
            FileError::UnexpectedChunk { expected, got } => {
                write!(f, "unexpected chunk index {got} (expected {expected})")
            }
            FileError::ChunkTooLarge { len, max } => {
                write!(f, "chunk of {len} bytes exceeds max {max}")
            }
            FileError::ChunkLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {index} length mismatch: expected {expected} bytes, got {actual}"
            ),
            FileError::ChunkCountMismatch { expected, actual } => {
                write!(f, "expected {expected} chunks, got {actual}")
            }
            FileError::LengthMismatch { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            FileError::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "checksum mismatch: expected {expected:016x}, got {actual:016x}"
                )
            }
            FileError::QuotaExceeded {
                requested,
                used,
                limit,
            } => write!(
                f,
                "transfer quota exceeded: requested {requested} bytes with {used} used of {limit}"
            ),
            FileError::AlreadyExists(name) => write!(f, "destination file already exists: {name}"),
            FileError::Destination(msg) => write!(f, "invalid destination: {msg}"),
            FileError::Io(msg) => write!(f, "file transfer I/O error: {msg}"),
        }
    }
}

impl std::error::Error for FileError {}

/// Incremental FNV-1a 64-bit checksum.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a64 {
    state: u64,
}

impl Fnv1a64 {
    pub fn new() -> Self {
        Self {
            state: 0xcbf2_9ce4_8422_2325,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.state ^= b as u64;
            self.state = self.state.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub fn finish(self) -> u64 {
        self.state
    }
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

/// FNV-1a 64-bit checksum (integrity only, not a cryptographic MAC).
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h = Fnv1a64::new();
    h.update(data);
    h.finish()
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

/// Validate that `name` is a bare file name with no path separators,
/// traversal components, Windows reserved device names, or control chars.
pub fn validate_file_name(name: &str) -> Result<(), FileError> {
    if name.is_empty()
        || name.len() > MAX_FILE_NAME_LEN
        || name == "."
        || name == ".."
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || is_windows_reserved_stem(name)
        || name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}')
    {
        return Err(FileError::InvalidName);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    pub name: String,
    pub total_len: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub checksum: u64,
}

impl FileManifest {
    pub fn for_data(name: &str, data: &[u8], chunk_size: u32) -> Result<Self, FileError> {
        validate_file_name(name)?;
        if chunk_size == 0 || chunk_size as usize > MAX_CHUNK_SIZE {
            return Err(FileError::InvalidChunkSize(chunk_size));
        }
        let total_len = data.len() as u64;
        if total_len > MAX_TRANSFER_LEN {
            return Err(FileError::TooLarge(total_len));
        }
        let cs = chunk_size as u64;
        let chunks = total_len.div_ceil(cs);
        let chunk_count = u32::try_from(chunks).map_err(|_| FileError::Overflow)?;
        Ok(Self {
            name: name.to_owned(),
            total_len,
            chunk_size,
            chunk_count,
            checksum: fnv1a64(data),
        })
    }

    /// Slice chunk `index` out of `data`, bounds-checked against the manifest.
    pub fn chunk<'a>(&self, data: &'a [u8], index: u32) -> Result<&'a [u8], FileError> {
        if index >= self.chunk_count {
            return Err(FileError::ChunkIndexOutOfRange {
                index,
                count: self.chunk_count,
            });
        }
        if data.len() as u64 != self.total_len {
            return Err(FileError::LengthMismatch {
                expected: self.total_len,
                actual: data.len() as u64,
            });
        }
        let start = (index as u64)
            .checked_mul(self.chunk_size as u64)
            .ok_or(FileError::Overflow)? as usize;
        let end = start
            .checked_add(self.chunk_size as usize)
            .ok_or(FileError::Overflow)?
            .min(data.len());
        Ok(&data[start..end])
    }

    /// Reassemble chunks after verifying count, per-chunk cap, total length and
    /// checksum.
    pub fn reassemble(&self, chunks: &[Vec<u8>]) -> Result<Vec<u8>, FileError> {
        if chunks.len() != self.chunk_count as usize {
            return Err(FileError::ChunkCountMismatch {
                expected: self.chunk_count,
                actual: chunks.len(),
            });
        }
        let mut total = 0u64;
        for c in chunks {
            if c.len() > self.chunk_size as usize || c.len() > MAX_CHUNK_SIZE {
                return Err(FileError::ChunkTooLarge {
                    len: c.len(),
                    max: self.chunk_size as usize,
                });
            }
            total = total
                .checked_add(c.len() as u64)
                .ok_or(FileError::Overflow)?;
        }
        if total != self.total_len {
            return Err(FileError::LengthMismatch {
                expected: self.total_len,
                actual: total,
            });
        }
        let mut out = Vec::with_capacity(total as usize);
        for c in chunks {
            out.extend_from_slice(c);
        }
        let actual = fnv1a64(&out);
        if actual != self.checksum {
            return Err(FileError::ChecksumMismatch {
                expected: self.checksum,
                actual,
            });
        }
        Ok(out)
    }
}

/// Streaming sender for a local file: hashes and chunks without buffering the
/// whole file in memory.
///
/// The manifest is computed by a bounded streaming FNV-1a pass; chunks are
/// read on demand from the open file. Sending code still performs its own
/// per-message size checks (`MAX_CHUNK_SIZE`/`MAX_FILE_CHUNK_PAYLOAD`).
pub struct FileSender {
    manifest: FileManifest,
    file: File,
}

impl FileSender {
    /// Open `path` and build its [`FileManifest`] with a streaming checksum.
    pub fn open(path: &Path, chunk_size: u32) -> Result<Self, FileError> {
        if chunk_size == 0 || chunk_size as usize > MAX_CHUNK_SIZE {
            return Err(FileError::InvalidChunkSize(chunk_size));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(FileError::InvalidName)?;
        validate_file_name(name)?;
        let meta = fs::metadata(path).map_err(|e| FileError::Io(format!("metadata: {e}")))?;
        if !meta.is_file() {
            return Err(FileError::Io("not a regular file".into()));
        }
        let total_len = meta.len();
        if total_len > MAX_TRANSFER_LEN {
            return Err(FileError::TooLarge(total_len));
        }
        let chunk_count_u64 = if total_len == 0 {
            0
        } else {
            total_len.div_ceil(chunk_size as u64)
        };
        let chunk_count = u32::try_from(chunk_count_u64).map_err(|_| FileError::Overflow)?;
        let mut file = File::open(path).map_err(|e| FileError::Io(format!("open: {e}")))?;
        let mut hasher = Fnv1a64::new();
        let mut buf = vec![0u8; (chunk_size as usize).min(MAX_CHUNK_SIZE)];
        let mut hashed = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| FileError::Io(format!("read: {e}")))?;
            if n == 0 {
                break;
            }
            hashed = hashed.checked_add(n as u64).ok_or(FileError::Overflow)?;
            if hashed > MAX_TRANSFER_LEN {
                return Err(FileError::TooLarge(hashed));
            }
            hasher.update(&buf[..n]);
        }
        if hashed != total_len {
            return Err(FileError::Io("file size changed while reading".into()));
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| FileError::Io(format!("seek: {e}")))?;
        let manifest = FileManifest {
            name: name.to_owned(),
            total_len,
            chunk_size,
            chunk_count,
            checksum: hasher.finish(),
        };
        Ok(Self { manifest, file })
    }

    pub fn manifest(&self) -> &FileManifest {
        &self.manifest
    }

    /// Read chunk `index`, returning exactly the length implied by the
    /// manifest (including a short final chunk).
    pub fn read_chunk(&mut self, index: u32) -> Result<Vec<u8>, FileError> {
        if index >= self.manifest.chunk_count {
            return Err(FileError::ChunkIndexOutOfRange {
                index,
                count: self.manifest.chunk_count,
            });
        }
        let start = index as u64 * self.manifest.chunk_size as u64;
        let remaining = self.manifest.total_len - start;
        let len = remaining.min(self.manifest.chunk_size as u64) as usize;
        self.file
            .seek(SeekFrom::Start(start))
            .map_err(|e| FileError::Io(format!("seek chunk: {e}")))?;
        let mut buf = vec![0u8; len];
        self.file
            .read_exact(&mut buf)
            .map_err(|e| FileError::Io(format!("read chunk: {e}")))?;
        Ok(buf)
    }
}

/// Per-session byte quota for incoming file transfers.
#[derive(Debug, Clone)]
pub struct TransferQuota {
    limit_bytes: u64,
    used_bytes: u64,
}

impl Default for TransferQuota {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_QUOTA_BYTES)
    }
}

impl TransferQuota {
    pub fn new(limit_bytes: u64) -> Self {
        Self {
            limit_bytes,
            used_bytes: 0,
        }
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.used_bytes)
    }

    /// Ensure `total_len` more bytes fit in the session quota.
    pub fn check(&self, total_len: u64) -> Result<(), FileError> {
        if total_len > MAX_TRANSFER_LEN {
            return Err(FileError::TooLarge(total_len));
        }
        if total_len > self.remaining_bytes() {
            return Err(FileError::QuotaExceeded {
                requested: total_len,
                used: self.used_bytes,
                limit: self.limit_bytes,
            });
        }
        Ok(())
    }

    /// Account for a successfully completed transfer.
    pub fn record_completed(&mut self, total_len: u64) -> Result<(), FileError> {
        self.check(total_len)?;
        self.used_bytes += total_len;
        Ok(())
    }
}

/// Result of a successfully received and verified transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFile {
    pub name: String,
    pub path: PathBuf,
    pub total_len: u64,
    pub checksum: u64,
}

/// Validate a manifest before creating any file or allocating buffers.
fn validate_manifest(manifest: &FileManifest) -> Result<(), FileError> {
    validate_file_name(&manifest.name)?;
    if manifest.chunk_size == 0 || manifest.chunk_size as usize > MAX_CHUNK_SIZE {
        return Err(FileError::InvalidChunkSize(manifest.chunk_size));
    }
    if manifest.total_len > MAX_TRANSFER_LEN {
        return Err(FileError::TooLarge(manifest.total_len));
    }
    let expected_chunks = if manifest.total_len == 0 {
        0
    } else {
        manifest.total_len.div_ceil(manifest.chunk_size as u64)
    };
    let expected_chunks = u32::try_from(expected_chunks)
        .map_err(|_| FileError::InvalidManifest("too many chunks".into()))?;
    if manifest.chunk_count != expected_chunks {
        return Err(FileError::InvalidManifest(format!(
            "chunk_count {} does not match total_len/chunk_size ({expected_chunks})",
            manifest.chunk_count
        )));
    }
    Ok(())
}

/// Resolve `name` inside `dir`, creating `dir` if needed, and verify the
/// resulting path is a direct child of the canonical directory.
pub fn destination_path(dir: &Path, name: &str) -> Result<PathBuf, FileError> {
    validate_file_name(name)?;
    fs::create_dir_all(dir).map_err(|e| FileError::Io(format!("create_dir_all: {e}")))?;
    let canonical =
        fs::canonicalize(dir).map_err(|e| FileError::Io(format!("canonicalize: {e}")))?;
    let path = canonical.join(name);
    if path.parent() != Some(canonical.as_path()) {
        return Err(FileError::Destination(
            "path escapes receive directory".into(),
        ));
    }
    Ok(path)
}

/// Incremental, disk-backed stream receiver for one file transfer.
///
/// Chunks must arrive sequentially. Data is written to a private temporary
/// file in the receive directory and only linked to the final name after the
/// total length and checksum verify. The temporary file is removed on error
/// or drop. The final file is created without overwriting an existing file.
pub struct TransferReceiver {
    manifest: FileManifest,
    final_path: PathBuf,
    temp_path: PathBuf,
    file: Option<File>,
    hasher: Fnv1a64,
    next_index: u32,
    bytes_written: u64,
    finished: bool,
}

impl core::fmt::Debug for TransferReceiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransferReceiver")
            .field("manifest", &self.manifest)
            .field("final_path", &self.final_path)
            .field("next_index", &self.next_index)
            .field("bytes_written", &self.bytes_written)
            .field("finished", &self.finished)
            .finish()
    }
}

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn create_temp_file(dir: &Path, transfer_id: u32) -> Result<(PathBuf, File), FileError> {
    for _ in 0..16 {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            ".deskomega-recv-{}-{}-{}.part",
            std::process::id(),
            transfer_id,
            id
        );
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(FileError::Io(format!("create temp file: {e}"))),
        }
    }
    Err(FileError::Io("could not allocate unique temp file".into()))
}

impl TransferReceiver {
    /// Validate the manifest, check the quota and create the temp file.
    pub fn begin(
        dir: &Path,
        manifest: FileManifest,
        quota: &TransferQuota,
        transfer_id: u32,
    ) -> Result<Self, FileError> {
        validate_manifest(&manifest)?;
        quota.check(manifest.total_len)?;
        let final_path = destination_path(dir, &manifest.name)?;
        if final_path.exists() {
            return Err(FileError::AlreadyExists(manifest.name.clone()));
        }
        let canonical_dir = final_path
            .parent()
            .ok_or_else(|| FileError::Destination("missing parent directory".into()))?
            .to_path_buf();
        let (temp_path, file) = create_temp_file(&canonical_dir, transfer_id)?;
        Ok(Self {
            manifest,
            final_path,
            temp_path,
            file: Some(file),
            hasher: Fnv1a64::new(),
            next_index: 0,
            bytes_written: 0,
            finished: false,
        })
    }

    pub fn manifest(&self) -> &FileManifest {
        &self.manifest
    }

    pub fn next_index(&self) -> u32 {
        self.next_index
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn is_complete(&self) -> bool {
        self.next_index == self.manifest.chunk_count
    }

    /// Append the next sequential chunk, enforcing exact expected length.
    pub fn push_chunk(&mut self, index: u32, data: &[u8]) -> Result<(), FileError> {
        if self.finished {
            return Err(FileError::InvalidManifest(
                "transfer receiver already finished".into(),
            ));
        }
        if index != self.next_index || index >= self.manifest.chunk_count {
            return Err(FileError::UnexpectedChunk {
                expected: self.next_index,
                got: index,
            });
        }
        if data.len() > MAX_CHUNK_SIZE {
            return Err(FileError::ChunkTooLarge {
                len: data.len(),
                max: MAX_CHUNK_SIZE,
            });
        }
        let chunk_start = index as u64 * self.manifest.chunk_size as u64;
        let expected_len = if index + 1 == self.manifest.chunk_count {
            (self.manifest.total_len - chunk_start) as usize
        } else {
            self.manifest.chunk_size as usize
        };
        if data.len() != expected_len {
            return Err(FileError::ChunkLength {
                index,
                expected: expected_len,
                actual: data.len(),
            });
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| FileError::Io("temp file handle missing".into()))?;
        file.write_all(data)
            .map_err(|e| FileError::Io(format!("write chunk: {e}")))?;
        self.hasher.update(data);
        self.next_index += 1;
        self.bytes_written += data.len() as u64;
        Ok(())
    }

    /// Verify the transfer, close the temp file, link the final file and
    /// account the bytes in `quota`.
    pub fn finish(mut self, quota: &mut TransferQuota) -> Result<CompletedFile, FileError> {
        if self.finished {
            return Err(FileError::InvalidManifest(
                "transfer receiver already finished".into(),
            ));
        }
        if self.next_index != self.manifest.chunk_count {
            return Err(FileError::ChunkCountMismatch {
                expected: self.manifest.chunk_count,
                actual: self.next_index as usize,
            });
        }
        if self.bytes_written != self.manifest.total_len {
            return Err(FileError::LengthMismatch {
                expected: self.manifest.total_len,
                actual: self.bytes_written,
            });
        }
        let actual = self.hasher.finish();
        if actual != self.manifest.checksum {
            return Err(FileError::ChecksumMismatch {
                expected: self.manifest.checksum,
                actual,
            });
        }
        quota.check(self.manifest.total_len)?;

        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|e| FileError::Io(format!("sync temp file: {e}")))?;
        }
        match fs::hard_link(&self.temp_path, &self.final_path) {
            Ok(()) => {
                let _ = fs::remove_file(&self.temp_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(FileError::AlreadyExists(self.manifest.name.clone()));
            }
            Err(_) => {
                // Fallback for filesystems without hard links: copy into a
                // freshly created final file (never overwriting) and remove
                // the temp file on success.
                let mut src = File::open(&self.temp_path)
                    .map_err(|e| FileError::Io(format!("open temp file: {e}")))?;
                let mut dst = match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&self.final_path)
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(FileError::AlreadyExists(self.manifest.name.clone()));
                    }
                    Err(e) => return Err(FileError::Io(format!("create destination: {e}"))),
                };
                if let Err(e) = std::io::copy(&mut src, &mut dst) {
                    drop(dst);
                    let _ = fs::remove_file(&self.final_path);
                    return Err(FileError::Io(format!("copy to destination: {e}")));
                }
                if let Err(e) = dst.sync_all() {
                    drop(dst);
                    let _ = fs::remove_file(&self.final_path);
                    return Err(FileError::Io(format!("sync destination: {e}")));
                }
                drop(dst);
                let _ = fs::remove_file(&self.temp_path);
            }
        }
        if let Err(e) = quota.record_completed(self.manifest.total_len) {
            let _ = fs::remove_file(&self.final_path);
            return Err(e);
        }
        self.finished = true;
        Ok(CompletedFile {
            name: self.manifest.name.clone(),
            path: self.final_path.clone(),
            total_len: self.manifest.total_len,
            checksum: self.manifest.checksum,
        })
    }

    /// Abort the transfer and remove the temp file.
    pub fn abort(mut self) {
        self.cleanup();
    }

    fn cleanup(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.temp_path);
        self.finished = true;
    }
}

impl Drop for TransferReceiver {
    fn drop(&mut self) {
        if !self.finished {
            self.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(data: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
        data.chunks(chunk_size).map(|c| c.to_vec()).collect()
    }

    #[test]
    fn roundtrip_manifest_and_chunks() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let m = FileManifest::for_data("report.bin", &data, 32 * 1024).unwrap();
        assert_eq!(m.total_len, 100_000);
        assert_eq!(m.chunk_count, 4);
        let chunks: Vec<Vec<u8>> = (0..m.chunk_count)
            .map(|i| m.chunk(&data, i).unwrap().to_vec())
            .collect();
        assert_eq!(chunks[0].len(), 32 * 1024);
        assert_eq!(chunks[3].len(), 100_000 - 3 * 32 * 1024);
        assert_eq!(m.reassemble(&chunks).unwrap(), data);
    }

    #[test]
    fn empty_file_is_valid() {
        let m = FileManifest::for_data("empty.txt", &[], 4096).unwrap();
        assert_eq!(m.chunk_count, 0);
        assert_eq!(m.reassemble(&[]).unwrap(), Vec::<u8>::new());
        assert!(m.chunk(&[], 0).is_err());
    }

    #[test]
    fn corrupt_chunk_fails_checksum() {
        let data = b"deskomega-file-transfer-payload".to_vec();
        let m = FileManifest::for_data("a.txt", &data, 8).unwrap();
        let mut chunks = split(&data, 8);
        chunks[1][0] ^= 0xFF;
        assert!(matches!(
            m.reassemble(&chunks).unwrap_err(),
            FileError::ChecksumMismatch { .. }
        ));
    }

    #[test]
    fn wrong_chunk_count_or_size_rejected() {
        let data = vec![7u8; 64];
        let m = FileManifest::for_data("a.bin", &data, 16).unwrap();
        let chunks = split(&data, 16);
        assert!(matches!(
            m.reassemble(&chunks[..3]).unwrap_err(),
            FileError::ChunkCountMismatch { .. }
        ));
        let mut big = chunks.clone();
        big[0].extend_from_slice(&[0u8; 33]);
        assert!(matches!(
            m.reassemble(&big).unwrap_err(),
            FileError::ChunkTooLarge { .. }
        ));
    }

    #[test]
    fn chunk_size_and_name_validation() {
        assert!(matches!(
            FileManifest::for_data("a.bin", b"x", 0).unwrap_err(),
            FileError::InvalidChunkSize(0)
        ));
        assert!(matches!(
            FileManifest::for_data("a.bin", b"x", (MAX_CHUNK_SIZE + 1) as u32).unwrap_err(),
            FileError::InvalidChunkSize(_)
        ));
        for bad in ["", "..", ".", "a/b", "a\\b", "C:evil", "bad\nname"] {
            assert!(
                matches!(
                    FileManifest::for_data(bad, b"x", 16).unwrap_err(),
                    FileError::InvalidName
                ),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(validate_file_name("normal file (1).txt").is_ok());
    }

    #[test]
    fn chunk_index_bounds_checked() {
        let data = b"0123456789".to_vec();
        let m = FileManifest::for_data("n.txt", &data, 4).unwrap();
        assert_eq!(m.chunk_count, 3);
        assert_eq!(m.chunk(&data, 0).unwrap(), b"0123");
        assert_eq!(m.chunk(&data, 2).unwrap(), b"89");
        assert!(matches!(
            m.chunk(&data, 3).unwrap_err(),
            FileError::ChunkIndexOutOfRange { index: 3, count: 3 }
        ));
    }

    #[test]
    fn reserved_and_trailing_names_rejected() {
        for bad in [
            "CON",
            "con.txt",
            "NUL",
            "PRN.bin",
            "AUX",
            "COM1",
            "lpt9.log",
            "trailing.",
            "space ",
        ] {
            assert!(
                matches!(validate_file_name(bad).unwrap_err(), FileError::InvalidName),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(validate_file_name("COM0").is_ok());
        assert!(validate_file_name("console.txt").is_ok());
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let n = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("deskomega-ft-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn push_all(
        rx: &mut TransferReceiver,
        data: &[u8],
        manifest: &FileManifest,
    ) -> Result<(), FileError> {
        for i in 0..manifest.chunk_count {
            rx.push_chunk(i, manifest.chunk(data, i)?)?;
        }
        Ok(())
    }

    #[test]
    fn receiver_writes_verified_file_and_enforces_quota() {
        let dir = temp_dir("ok");
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 239) as u8).collect();
        let m = FileManifest::for_data("report.bin", &data, 32 * 1024).unwrap();
        let mut quota = TransferQuota::new(200_000);
        let mut rx = TransferReceiver::begin(&dir, m.clone(), &quota, 7).unwrap();
        push_all(&mut rx, &data, &m).unwrap();
        assert!(rx.is_complete());
        let done = rx.finish(&mut quota).unwrap();
        assert_eq!(done.name, "report.bin");
        assert_eq!(
            done.path,
            fs::canonicalize(&dir).unwrap().join("report.bin")
        );
        assert_eq!(fs::read(&done.path).unwrap(), data);
        assert_eq!(quota.used_bytes(), data.len() as u64);
        // Only the final file remains; no temp files left behind.
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        // Duplicate destination is refused without overwriting.
        assert!(matches!(
            TransferReceiver::begin(&dir, m.clone(), &quota, 8),
            Err(FileError::AlreadyExists(_))
        ));
        // Quota rejects a transfer that would exceed the limit.
        let big = FileManifest::for_data("big.bin", &vec![0u8; 140_000], 32 * 1024).unwrap();
        let err = TransferReceiver::begin(&dir, big, &quota, 9).unwrap_err();
        assert!(matches!(err, FileError::QuotaExceeded { .. }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn receiver_rejects_out_of_order_wrong_length_and_checksum() {
        let dir = temp_dir("bad");
        let data = b"abcdefghij".to_vec();
        let m = FileManifest::for_data("a.txt", &data, 4).unwrap();
        let quota = TransferQuota::default();

        // Out-of-order chunk.
        let mut rx = TransferReceiver::begin(&dir, m.clone(), &quota, 1).unwrap();
        assert!(matches!(
            rx.push_chunk(1, b"efgh").unwrap_err(),
            FileError::UnexpectedChunk {
                expected: 0,
                got: 1
            }
        ));
        // Wrong chunk length.
        assert!(matches!(
            rx.push_chunk(0, b"abc").unwrap_err(),
            FileError::ChunkLength { index: 0, .. }
        ));
        rx.abort();
        assert!(!dir.join("a.txt").exists());

        // Bad checksum fails on finish and leaves no files behind.
        let mut bad_manifest = m.clone();
        bad_manifest.checksum ^= 0xFF;
        let mut rx = TransferReceiver::begin(&dir, bad_manifest, &quota, 2).unwrap();
        push_all(&mut rx, &data, &m).unwrap();
        assert!(matches!(
            rx.finish(&mut TransferQuota::default()).unwrap_err(),
            FileError::ChecksumMismatch { .. }
        ));
        assert!(!dir.join("a.txt").exists());
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert!(entries.is_empty(), "temp files must be cleaned up");

        // Inconsistent manifest chunk_count is rejected before allocation.
        let mut bad_count = m.clone();
        bad_count.chunk_count = 99;
        assert!(matches!(
            TransferReceiver::begin(&dir, bad_count, &quota, 3).unwrap_err(),
            FileError::InvalidManifest(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn destination_path_confines_to_directory() {
        let dir = temp_dir("dest");
        let p = destination_path(&dir, "child.bin").unwrap();
        assert_eq!(p.parent(), Some(fs::canonicalize(&dir).unwrap().as_path()));
        for bad in ["../escape", "sub/child", "C:\\evil", ".."] {
            assert!(destination_path(&dir, bad).is_err(), "accepted {bad:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_transfer_completes() {
        let dir = temp_dir("empty");
        let m = FileManifest::for_data("empty.txt", &[], 4096).unwrap();
        let mut quota = TransferQuota::default();
        let rx = TransferReceiver::begin(&dir, m, &quota, 1).unwrap();
        let done = rx.finish(&mut quota).unwrap();
        assert_eq!(fs::read(&done.path).unwrap(), Vec::<u8>::new());
        assert_eq!(done.total_len, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sender_streams_chunks_into_receiver_roundtrip() {
        let dir = temp_dir("sender");
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("payload.bin");
        let data: Vec<u8> = (0..(32 * 1024 + 777u32)).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();
        let mut sender = FileSender::open(&src_path, 16 * 1024).unwrap();
        let m = sender.manifest().clone();
        assert_eq!(m.name, "payload.bin");
        assert_eq!(m.total_len, data.len() as u64);
        assert_eq!(m.chunk_count, 3);
        assert_eq!(m.checksum, fnv1a64(&data));
        let receive_dir = dir.join("recv");
        let mut quota = TransferQuota::default();
        let mut rx = TransferReceiver::begin(&receive_dir, m.clone(), &quota, 1).unwrap();
        for index in 0..m.chunk_count {
            let chunk = sender.read_chunk(index).unwrap();
            rx.push_chunk(index, &chunk).unwrap();
        }
        assert!(matches!(
            sender.read_chunk(m.chunk_count).unwrap_err(),
            FileError::ChunkIndexOutOfRange { .. }
        ));
        let done = rx.finish(&mut quota).unwrap();
        assert_eq!(fs::read(&done.path).unwrap(), data);
        assert_eq!(quota.used_bytes(), data.len() as u64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sender_handles_empty_file_and_rejects_bad_names() {
        let dir = temp_dir("sender-empty");
        fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let sender = FileSender::open(&empty, 4096).unwrap();
        assert_eq!(sender.manifest().chunk_count, 0);
        assert_eq!(sender.manifest().checksum, fnv1a64(&[]));
        assert!(FileSender::open(&dir, 4096).is_err());
        let missing = dir.join("missing.bin");
        assert!(FileSender::open(&missing, 4096).is_err());
        assert!(FileSender::open(&empty, 0).is_err());
        assert!(FileSender::open(&empty, MAX_CHUNK_SIZE as u32 + 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
