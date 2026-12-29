//! Clipboard plane logic and bounded Win32 text integration.
//!
//! Payloads are validated as UTF-8 and capped at [`MAX_CLIPBOARD_TEXT`] bytes
//! before encode, decode, or any Win32 clipboard operation. Win32 clipboard
//! text is exchanged as null-terminated UTF-16 (`CF_UNICODETEXT`) and copied
//! into/out of `HGLOBAL` memory with explicit size checks.

use core::fmt;
use std::time::Duration;

pub const MAX_CLIPBOARD_TEXT: usize = 64 * 1024;

const CF_UNICODETEXT: u32 = 0x000D; // Win32 CF_UNICODETEXT (CF_TEXT is 1)
const GMEM_MOVEABLE: u32 = 0x0002;
const GMEM_ZEROINIT: u32 = 0x0040;
const ERROR_SUCCESS: u32 = 0;

#[allow(non_snake_case)]
mod raw {
    use core::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
        pub fn SetLastError(dwErrCode: u32);
        pub fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> *mut c_void;
        pub fn GlobalLock(pv: *mut c_void) -> *mut c_void;
        pub fn GlobalUnlock(pv: *mut c_void) -> i32;
        pub fn GlobalFree(pv: *mut c_void) -> *mut c_void;
        pub fn GlobalSize(hMem: *mut c_void) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn OpenClipboard(hWndNewOwner: *mut c_void) -> i32;
        pub fn EmptyClipboard() -> i32;
        pub fn SetClipboardData(uFormat: u32, hMem: *mut c_void) -> *mut c_void;
        pub fn GetClipboardData(uFormat: u32) -> *mut c_void;
        pub fn CloseClipboard() -> i32;
        pub fn GetClipboardSequenceNumber() -> u32;
    }
}

/// Side-effect-free clipboard change counter. Returns 0 when no window
/// station is available.
pub fn clipboard_sequence_number() -> u32 {
    unsafe { raw::GetClipboardSequenceNumber() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardError {
    TooLarge { len: usize, max: usize },
    Truncated,
    InvalidUtf8,
    TrailingBytes,
    InvalidUtf16,
    Empty,
    Win32(&'static str),
}

impl fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClipboardError::TooLarge { len, max } => {
                write!(f, "clipboard text of {len} bytes exceeds max {max}")
            }
            ClipboardError::Truncated => write!(f, "truncated clipboard payload"),
            ClipboardError::InvalidUtf8 => write!(f, "clipboard payload is not valid UTF-8"),
            ClipboardError::TrailingBytes => write!(f, "trailing bytes after clipboard payload"),
            ClipboardError::InvalidUtf16 => write!(f, "clipboard data is not valid UTF-16"),
            ClipboardError::Empty => write!(f, "clipboard contains no unicode text"),
            ClipboardError::Win32(op) => write!(f, "Win32 clipboard operation failed: {op}"),
        }
    }
}

impl std::error::Error for ClipboardError {}

/// Validate bounded clipboard text before encode or Win32 write.
pub fn validate_text(text: &str) -> Result<(), ClipboardError> {
    if text.len() > MAX_CLIPBOARD_TEXT {
        return Err(ClipboardError::TooLarge {
            len: text.len(),
            max: MAX_CLIPBOARD_TEXT,
        });
    }
    Ok(())
}

/// Closes the clipboard on all exit paths once `OpenClipboard` succeeded.
struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            raw::CloseClipboard();
        }
    }
}

fn open_clipboard() -> Result<ClipboardGuard, ClipboardError> {
    let opened = unsafe { raw::OpenClipboard(core::ptr::null_mut()) };
    if opened == 0 {
        return Err(ClipboardError::Win32("OpenClipboard"));
    }
    Ok(ClipboardGuard)
}

/// Read bounded Unicode text from the Win32 clipboard.
///
/// The returned string is re-validated against [`MAX_CLIPBOARD_TEXT`] in UTF-8
/// bytes after UTF-16 decoding. The caller owns the returned `String`.
pub fn read_clipboard_text() -> Result<String, ClipboardError> {
    let _guard = open_clipboard()?;
    let handle = unsafe { raw::GetClipboardData(CF_UNICODETEXT) };
    if handle.is_null() {
        // A clipboard that holds no Unicode text (empty, or only bitmaps/files/
        // other formats) is a normal no-text state, not an I/O failure.
        return Err(ClipboardError::Empty);
    }
    let byte_len = unsafe { raw::GlobalSize(handle) };
    if byte_len == 0 {
        return Err(ClipboardError::Win32("GlobalSize"));
    }
    // Bound the read to MAX_CLIPBOARD_TEXT UTF-16 code units plus terminator
    // before creating any slice, so a hostile giant clipboard block cannot
    // cause an unbounded allocation.
    let max_words = MAX_CLIPBOARD_TEXT + 1;
    let words = (byte_len / 2).min(max_words);
    let locked = unsafe { raw::GlobalLock(handle) };
    if locked.is_null() {
        return Err(ClipboardError::Win32("GlobalLock"));
    }
    let slice = unsafe { core::slice::from_raw_parts(locked as *const u16, words) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = String::from_utf16(&slice[..end]).map_err(|_| ClipboardError::InvalidUtf16);
    let _ = unsafe { raw::GlobalUnlock(handle) };
    let text = text?;
    validate_text(&text)?;
    Ok(text)
}

/// Write bounded UTF-8 text to the Win32 clipboard as `CF_UNICODETEXT`.
pub fn write_clipboard_text(text: &str) -> Result<(), ClipboardError> {
    validate_text(text)?;
    let wide: Vec<u16> = text.encode_utf16().collect();
    let total_units = wide.len().checked_add(1).ok_or(ClipboardError::TooLarge {
        len: usize::MAX,
        max: MAX_CLIPBOARD_TEXT,
    })?;
    let total_bytes = total_units.checked_mul(2).ok_or(ClipboardError::TooLarge {
        len: usize::MAX,
        max: MAX_CLIPBOARD_TEXT,
    })?;

    // Allocate and fill the global block before touching the current
    // clipboard contents, so an allocation failure cannot empty the user's
    // clipboard.
    let h_global = unsafe { raw::GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes) };
    if h_global.is_null() {
        return Err(ClipboardError::Win32("GlobalAlloc"));
    }
    let locked = unsafe { raw::GlobalLock(h_global) };
    if locked.is_null() {
        unsafe { raw::GlobalFree(h_global) };
        return Err(ClipboardError::Win32("GlobalLock"));
    }
    let dest = locked as *mut u16;
    unsafe {
        for (i, unit) in wide.iter().enumerate() {
            *dest.add(i) = *unit;
        }
        *dest.add(wide.len()) = 0;
    }
    unsafe { raw::SetLastError(ERROR_SUCCESS) };
    let unlocked = unsafe { raw::GlobalUnlock(h_global) };
    if unlocked == 0 && unsafe { raw::GetLastError() } != ERROR_SUCCESS {
        unsafe { raw::GlobalFree(h_global) };
        return Err(ClipboardError::Win32("GlobalUnlock"));
    }

    let _guard = open_clipboard()?;
    if unsafe { raw::EmptyClipboard() } == 0 {
        unsafe { raw::GlobalFree(h_global) };
        return Err(ClipboardError::Win32("EmptyClipboard"));
    }
    let set = unsafe { raw::SetClipboardData(CF_UNICODETEXT, h_global) };
    if set.is_null() {
        unsafe { raw::GlobalFree(h_global) };
        return Err(ClipboardError::Win32("SetClipboardData"));
    }
    // On success the clipboard owns h_global; it must not be freed here.
    Ok(())
}

/// Read the clipboard, retrying transient Win32 failures (another process
/// holding the clipboard open is normal on Windows). `ClipboardError::Empty`
/// is returned immediately: it means there is simply no Unicode text.
pub fn read_clipboard_text_with_retry(
    attempts: usize,
    delay: Duration,
) -> Result<String, ClipboardError> {
    let attempts = attempts.max(1);
    let mut last = ClipboardError::Empty;
    for attempt in 0..attempts {
        match read_clipboard_text() {
            Ok(text) => return Ok(text),
            Err(e @ ClipboardError::Empty) => return Err(e),
            Err(e) => last = e,
        }
        if attempt + 1 < attempts && !delay.is_zero() {
            std::thread::sleep(delay);
        }
    }
    Err(last)
}

/// Write the clipboard, retrying only transient Win32 failures with a bounded
/// delay. Validation errors (`TooLarge`) are returned immediately without
/// touching the clipboard. Transient errors are `Win32` variants — typically
/// `OpenClipboard` / `GlobalAlloc` / `GlobalLock` / `SetClipboardData` when
/// another process briefly holds the clipboard.
pub fn write_clipboard_text_with_retry(
    text: &str,
    attempts: usize,
    delay: Duration,
) -> Result<(), ClipboardError> {
    validate_text(text)?;
    let attempts = attempts.max(1);
    let mut last = ClipboardError::Win32("write");
    for attempt in 0..attempts {
        match write_clipboard_text(text) {
            Ok(()) => return Ok(()),
            Err(e @ ClipboardError::Win32(_)) => {
                last = e;
                if attempt + 1 < attempts && !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Bounded UTF-8 clipboard text with explicit length-prefixed encoding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClipboardPayload {
    text: String,
}

impl ClipboardPayload {
    pub fn new(text: impl Into<String>) -> Result<Self, ClipboardError> {
        let text = text.into();
        validate_text(&text)?;
        Ok(Self { text })
    }

    /// Decode a raw UTF-8 clipboard body (from a trusted length frame) with
    /// explicit max-size and UTF-8 validation.
    pub fn from_utf8(bytes: &[u8]) -> Result<Self, ClipboardError> {
        if bytes.len() > MAX_CLIPBOARD_TEXT {
            return Err(ClipboardError::TooLarge {
                len: bytes.len(),
                max: MAX_CLIPBOARD_TEXT,
            });
        }
        let text = core::str::from_utf8(bytes)
            .map_err(|_| ClipboardError::InvalidUtf8)?
            .to_owned();
        Ok(Self { text })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn len(&self) -> usize {
        self.text.len()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Wire format: `[len u32 LE][utf8 bytes]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.text.len());
        out.extend_from_slice(&(self.text.len() as u32).to_le_bytes());
        out.extend_from_slice(self.text.as_bytes());
        out
    }

    /// Decode, checking length and UTF-8 before allocating the string.
    pub fn decode(bytes: &[u8]) -> Result<Self, ClipboardError> {
        if bytes.len() < 4 {
            return Err(ClipboardError::Truncated);
        }
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if len > MAX_CLIPBOARD_TEXT {
            return Err(ClipboardError::TooLarge {
                len,
                max: MAX_CLIPBOARD_TEXT,
            });
        }
        let body = &bytes[4..];
        if body.len() < len {
            return Err(ClipboardError::Truncated);
        }
        if body.len() > len {
            return Err(ClipboardError::TrailingBytes);
        }
        let text = core::str::from_utf8(&body[..len])
            .map_err(|_| ClipboardError::InvalidUtf8)?
            .to_owned();
        Ok(Self { text })
    }
}

/// Suppresses echoing a clipboard change back to the peer that just sent it.
///
/// Continuous sync writes remote text into the local clipboard, which bumps
/// the Win32 clipboard sequence number. The poller must recognize that change
/// as a mirror of the text it just sent or applied instead of forwarding it
/// back forever. Entries expire after a short window so a genuine local copy
/// of the same text later still propagates.
#[derive(Debug, Default)]
pub struct ClipboardEchoGuard {
    last: Option<(String, std::time::Instant)>,
}

impl ClipboardEchoGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember text that was just sent to or received from the peer.
    pub fn record(&mut self, text: &str) {
        self.last = Some((text.to_owned(), std::time::Instant::now()));
    }

    /// True when `text` matches the protected text within `window`.
    pub fn is_suppressed(&mut self, text: &str, window: std::time::Duration) -> bool {
        match &self.last {
            Some((protected, at)) if protected == text => {
                if at.elapsed() <= window {
                    true
                } else {
                    self.last = None;
                    false
                }
            }
            _ => false,
        }
    }
}

/// Detects clipboard sequence-number changes by polling.
#[derive(Debug, Clone, Default)]
pub struct ClipboardMonitor {
    last_seen: Option<u32>,
}

impl ClipboardMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an observed sequence number; returns `Some(seq)` when it differs
    /// from the previously observed non-zero value.
    pub fn observe(&mut self, seq: u32) -> Option<u32> {
        if seq == 0 {
            return None;
        }
        if self.last_seen == Some(seq) {
            return None;
        }
        self.last_seen = Some(seq);
        Some(seq)
    }

    /// Poll the real Win32 clipboard sequence number.
    pub fn poll(&mut self) -> Option<u32> {
        self.observe(clipboard_sequence_number())
    }

    pub fn last_seen(&self) -> Option<u32> {
        self.last_seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip_including_unicode() {
        let p = ClipboardPayload::new("hello clipboard — 日本語 ✓").unwrap();
        let bytes = p.encode();
        assert_eq!(ClipboardPayload::decode(&bytes).unwrap(), p);
        assert_eq!(p.len(), "hello clipboard — 日本語 ✓".len());
        assert_eq!(ClipboardPayload::from_utf8(p.text().as_bytes()).unwrap(), p);
    }

    #[test]
    fn oversize_payload_rejected() {
        let big = "a".repeat(MAX_CLIPBOARD_TEXT + 1);
        assert!(matches!(
            ClipboardPayload::new(big.clone()).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        assert!(matches!(
            validate_text(&big).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        assert!(matches!(
            ClipboardPayload::from_utf8(big.as_bytes()).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        // Hostile length prefix must be rejected without allocating.
        let mut bytes = ((MAX_CLIPBOARD_TEXT + 1) as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(b"tiny");
        assert!(matches!(
            ClipboardPayload::decode(&bytes).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
        // Exactly at cap is allowed.
        let max = "a".repeat(MAX_CLIPBOARD_TEXT);
        let p = ClipboardPayload::new(max).unwrap();
        assert_eq!(ClipboardPayload::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn malformed_payloads_rejected() {
        assert!(matches!(
            ClipboardPayload::decode(&[1, 2]).unwrap_err(),
            ClipboardError::Truncated
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[5, 0, 0, 0, b'a']).unwrap_err(),
            ClipboardError::Truncated
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[1, 0, 0, 0, b'a', b'b']).unwrap_err(),
            ClipboardError::TrailingBytes
        ));
        assert!(matches!(
            ClipboardPayload::decode(&[2, 0, 0, 0, 0xFF, 0xFE]).unwrap_err(),
            ClipboardError::InvalidUtf8
        ));
        assert!(matches!(
            ClipboardPayload::from_utf8(&[0xC3, 0x28]).unwrap_err(),
            ClipboardError::InvalidUtf8
        ));
    }

    #[test]
    fn monitor_reports_only_changes() {
        let mut m = ClipboardMonitor::new();
        assert_eq!(m.observe(7), Some(7));
        assert_eq!(m.observe(7), None);
        assert_eq!(m.observe(0), None);
        assert_eq!(m.observe(8), Some(8));
        assert_eq!(m.last_seen(), Some(8));
    }

    #[test]
    fn win32_sequence_number_does_not_panic() {
        let mut m = ClipboardMonitor::new();
        let _ = m.poll();
        // The clipboard is shared with other concurrently running tests/processes,
        // so the sequence number may change at any time; just exercise it.
        let seq = clipboard_sequence_number();
        let _ = m.observe(seq);
    }

    // Both live clipboard tests run against the one shared desktop clipboard;
    // serialize them so they cannot observe each other's intermediate state.
    static LIVE_CLIPBOARD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn win32_read_write_fails_gracefully_without_desktop() {
        let _guard = LIVE_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // On a real interactive desktop this may succeed; in a service/CI
        // session it returns a Win32 error. It must never panic or allocate
        // out of bounds.
        let text = "deskomega clipboard self-test ✓";
        let result = write_clipboard_text_with_retry(text, 8, Duration::from_millis(25));
        if let Err(error) = result {
            assert!(
                matches!(error, ClipboardError::Win32(_) | ClipboardError::Empty),
                "unexpected error"
            );
        } else {
            let read = read_clipboard_text_with_retry(8, Duration::from_millis(25)).unwrap();
            assert_eq!(read, text);
        }
    }
    #[test]
    fn echo_guard_suppresses_own_text_only_within_window() {
        let mut g = ClipboardEchoGuard::new();
        assert!(!g.is_suppressed("hello", std::time::Duration::from_secs(5)));
        g.record("hello");
        assert!(g.is_suppressed("hello", std::time::Duration::from_secs(5)));
        assert!(!g.is_suppressed("hello!", std::time::Duration::from_secs(5)));
        assert!(!g.is_suppressed("hello", std::time::Duration::from_millis(0)));
        g.record("other");
        assert!(!g.is_suppressed("hello", std::time::Duration::from_secs(5)));
        assert!(g.is_suppressed("other", std::time::Duration::from_secs(5)));
    }

    #[test]
    fn retry_helpers_reject_oversize_without_touching_clipboard() {
        let big = "a".repeat(MAX_CLIPBOARD_TEXT + 1);
        assert!(matches!(
            write_clipboard_text_with_retry(&big, 3, Duration::from_millis(1)).unwrap_err(),
            ClipboardError::TooLarge { .. }
        ));
    }

    #[test]
    fn win32_retry_write_and_read_roundtrip() {
        let _guard = LIVE_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Runs against the real desktop clipboard when one is available; in a
        // headless service session the Win32 calls fail and must be surfaced
        // as typed errors rather than panicking.
        let first = "deskomega clipboard retry roundtrip ✓ 1";
        match write_clipboard_text_with_retry(first, 8, Duration::from_millis(25)) {
            Ok(()) => {
                let read = read_clipboard_text_with_retry(8, Duration::from_millis(25)).unwrap();
                assert_eq!(read, first);
                // Second consecutive write exercises EmptyClipboard + realloc.
                let second = "deskomega clipboard retry roundtrip ✓ 2";
                write_clipboard_text_with_retry(second, 8, Duration::from_millis(25)).unwrap();
                let read = read_clipboard_text_with_retry(8, Duration::from_millis(25)).unwrap();
                assert_eq!(read, second);
            }
            Err(e) => assert!(
                matches!(e, ClipboardError::Win32(_) | ClipboardError::Empty),
                "unexpected error: {e:?}"
            ),
        }
    }
}
