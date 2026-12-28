//! Short, human-friendly Connection ID derived from the agent TLS
//! certificate's SHA-256 digest.
//!
//! The six-character code is the first 30 bits of the certificate digest
//! encoded with an unambiguous uppercase alphabet (no `0`, `1`, `I`, or `O`).
//! It gives users a short code to read and type while the QUIC/TLS handshake
//! still verifies the certificate signature and the agent still enforces
//! Argon2id password authentication. Callers that support full cert pinning
//! should prefer the 64-hex SHA-256 fingerprint where available.

/// Number of characters in a Connection ID.
pub const CONNECTION_CODE_LEN: usize = 6;

const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Derive the 6-character Connection ID from a certificate SHA-256 digest.
pub fn connection_code(digest: &[u8; 32]) -> String {
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) >> 2;
    let mut out = String::with_capacity(CONNECTION_CODE_LEN);
    for shift in (0..CONNECTION_CODE_LEN).rev() {
        let index = ((value >> (shift * 5)) & 31) as usize;
        out.push(ALPHABET[index] as char);
    }
    out
}

/// Validate and normalize a user-entered Connection ID.
///
/// Input is trimmed and converted to uppercase; it must contain exactly six
/// characters from the Connection ID alphabet. Returns `None` otherwise.
pub fn normalize_connection_code(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.len() != CONNECTION_CODE_LEN {
        return None;
    }
    let mut out = String::with_capacity(CONNECTION_CODE_LEN);
    for byte in trimmed.bytes() {
        let upper = byte.to_ascii_uppercase();
        if !ALPHABET.contains(&upper) {
            return None;
        }
        out.push(upper as char);
    }
    Some(out)
}

/// Constant-time comparison of a certificate digest's Connection ID with an
/// already-normalized expected code.
pub fn connection_code_matches(digest: &[u8; 32], expected: &str) -> bool {
    if expected.len() != CONNECTION_CODE_LEN {
        return false;
    }
    let actual = connection_code(digest);
    let mut diff = 0u8;
    for (a, b) in actual.as_bytes().iter().zip(expected.as_bytes()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_six_unambiguous_characters() {
        assert_eq!(connection_code(&[0u8; 32]), "AAAAAA");
        assert_eq!(connection_code(&[0xffu8; 32]), "999999");

        let digest = [
            0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ];
        let code = connection_code(&digest);
        assert_eq!(code.len(), CONNECTION_CODE_LEN);
        assert!(code
            .bytes()
            .all(|b| ALPHABET.contains(&b) && !matches!(b, b'0' | b'1' | b'I' | b'O')));
        assert!(connection_code_matches(&digest, &code));
        assert!(!connection_code_matches(&digest, "AAAAAA"));
    }

    #[test]
    fn normalizes_case_and_rejects_invalid_codes() {
        let digest = [0x9au8; 32];
        let code = connection_code(&digest);
        assert_eq!(
            normalize_connection_code(&format!("  {}  ", code.to_lowercase())).as_deref(),
            Some(code.as_str())
        );
        assert!(normalize_connection_code("ABCDE").is_none());
        assert!(normalize_connection_code("ABCDEFG").is_none());
        assert!(normalize_connection_code("AAAAA0").is_none());
        assert!(normalize_connection_code("AAAAAI").is_none());
        assert!(normalize_connection_code("AAAAAO").is_none());
        assert!(normalize_connection_code("AAAAA1").is_none());
        assert!(!connection_code_matches(&digest, &code.to_lowercase()));
    }
}
