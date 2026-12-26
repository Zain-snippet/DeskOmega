//! File transfer chunking and integrity checks.
//!
//! Transfers are split into bounded chunks (`<= 32 KiB`), described by a
//! [`FileManifest`] carrying total length, chunk count and an FNV-1a checksum.
//! All size arithmetic is checked and reassembly is capped by the manifest.

use core::fmt;

pub const MAX_CHUNK_SIZE: usize = 32 * 1024;
pub const MAX_FILE_NAME_LEN: usize = 255;
/// Refuse manifests claiming absurd totals before any allocation.
pub const MAX_TRANSFER_LEN: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    InvalidName,
    InvalidChunkSize(u32),
    TooLarge(u64),
    Overflow,
    ChunkIndexOutOfRange { index: u32, count: u32 },
    ChunkTooLarge { len: usize, max: usize },
    ChunkCountMismatch { expected: u32, actual: usize },
    LengthMismatch { expected: u64, actual: u64 },
    ChecksumMismatch { expected: u64, actual: u64 },
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileError::InvalidName => write!(f, "invalid file name (must be a bare file name)"),
            FileError::InvalidChunkSize(n) => write!(
                f,
                "invalid chunk size {n} (must be 1..={MAX_CHUNK_SIZE})"
            ),
            FileError::TooLarge(n) => write!(f, "file of {n} bytes exceeds limit {MAX_TRANSFER_LEN}"),
            FileError::Overflow => write!(f, "arithmetic overflow in file manifest"),
            FileError::ChunkIndexOutOfRange { index, count } => {
                write!(f, "chunk index {index} out of range (count {count})")
            }
            FileError::ChunkTooLarge { len, max } => {
                write!(f, "chunk of {len} bytes exceeds max {max}")
            }
            FileError::ChunkCountMismatch { expected, actual } => {
                write!(f, "expected {expected} chunks, got {actual}")
            }
            FileError::LengthMismatch { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            FileError::ChecksumMismatch { expected, actual } => {
                write!(f, "checksum mismatch: expected {expected:016x}, got {actual:016x}")
            }
        }
    }
}

impl std::error::Error for FileError {}

/// FNV-1a 64-bit checksum (integrity only, not a cryptographic MAC).
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Validate that `name` is a bare file name with no path separators or
/// traversal components.
pub fn validate_file_name(name: &str) -> Result<(), FileError> {
    if name.is_empty()
        || name.len() > MAX_FILE_NAME_LEN
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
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
            total = total.checked_add(c.len() as u64).ok_or(FileError::Overflow)?;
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
}
