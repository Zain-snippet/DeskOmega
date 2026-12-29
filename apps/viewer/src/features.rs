//! Viewer-side Phase 9 feature requests (clipboard, file transfer, chat) sent
//! over reliable QUIC streams and gated by the agent-issued `SessionGrant`.
//!
//! The viewer never assumes local UI state grants anything: each request is
//! sent on its own channel and the agent's reply (`Heartbeat`, `FileResult` or
//! `Goodbye`) is reported verbatim as a rejection reason. Clipboard/chat
//! content is never printed or logged; only lengths are.

use clipboard::MAX_CLIPBOARD_TEXT;
use file_transfer::{FileSender, MAX_CHUNK_SIZE};
use protocol::{Message, MAX_CHAT_PAYLOAD};
use quinn::Connection;
use std::path::PathBuf;
use std::time::Duration;

const FEATURE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default)]
pub struct FeatureRequests {
    pub clipboard: Option<String>,
    pub clipboard_local: bool,
    pub files: Vec<PathBuf>,
    pub chat: Vec<String>,
}

impl FeatureRequests {
    pub fn is_empty(&self) -> bool {
        self.clipboard.is_none()
            && !self.clipboard_local
            && self.files.is_empty()
            && self.chat.is_empty()
    }
}

async fn request_feature(
    conn: &Connection,
    epoch: u64,
    msg: &Message,
    what: &str,
) -> Result<Message, String> {
    match tokio::time::timeout(FEATURE_TIMEOUT, networking::request(conn, epoch, msg)).await {
        Ok(Ok((_, reply))) => Ok(reply),
        Ok(Err(e)) => Err(format!("{what} request failed: {e}")),
        Err(_) => Err(format!(
            "{what} timed out after {}s",
            FEATURE_TIMEOUT.as_secs()
        )),
    }
}

fn expect_ack(reply: Message, what: &str) -> Result<(), String> {
    match reply {
        Message::Heartbeat { .. } => Ok(()),
        Message::Goodbye { reason } => Err(format!(
            "{what} rejected by agent (Goodbye reason={reason})"
        )),
        other => Err(format!(
            "{what}: unexpected reply type {}",
            other.type_code()
        )),
    }
}

fn expect_file_ok(reply: Message, transfer_id: u32, what: &str) -> Result<String, String> {
    match reply {
        Message::FileResult {
            transfer_id: tid,
            ok: true,
            detail,
        } if tid == transfer_id => Ok(detail),
        Message::FileResult {
            transfer_id: tid,
            ok: false,
            detail,
        } => Err(format!("{what} rejected (transfer_id={tid}): {detail}")),
        Message::FileResult {
            transfer_id: tid, ..
        } => Err(format!(
            "{what}: reply transfer_id {tid} does not match {transfer_id}"
        )),
        Message::Goodbye { reason } => Err(format!(
            "{what} rejected by agent (Goodbye reason={reason})"
        )),
        other => Err(format!(
            "{what}: unexpected reply type {}",
            other.type_code()
        )),
    }
}

pub async fn send_clipboard(conn: &Connection, epoch: u64, text: &str) -> Result<(), String> {
    if text.len() > MAX_CLIPBOARD_TEXT {
        return Err(format!(
            "clipboard text of {} bytes exceeds {MAX_CLIPBOARD_TEXT}",
            text.len()
        ));
    }
    let reply = request_feature(
        conn,
        epoch,
        &Message::ClipboardText {
            text: text.to_owned(),
        },
        "clipboard",
    )
    .await?;
    expect_ack(reply, "clipboard")?;
    eprintln!(
        "[viewer] clipboard accepted by agent (text_len={} bytes; contents not logged)",
        text.len()
    );
    Ok(())
}

pub async fn send_chat(conn: &Connection, epoch: u64, text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_CHAT_PAYLOAD {
        return Err(format!(
            "chat message length {} must be in 1..={MAX_CHAT_PAYLOAD}",
            text.len()
        ));
    }
    let reply = request_feature(
        conn,
        epoch,
        &Message::ChatText {
            text: text.to_owned(),
        },
        "chat",
    )
    .await?;
    expect_ack(reply, "chat")?;
    eprintln!(
        "[viewer] chat accepted by agent (text_len={} bytes; contents not logged)",
        text.len()
    );
    Ok(())
}

pub async fn send_file(
    conn: &Connection,
    epoch: u64,
    transfer_id: u32,
    path: &std::path::Path,
) -> Result<(), String> {
    send_file_with_active(conn, epoch, transfer_id, path, || true).await
}

/// Send a file while polling `is_active` between grant-gated chunks so a
/// session-level toggle can stop an in-flight transfer without reconnecting.
pub async fn send_file_with_active<F>(
    conn: &Connection,
    epoch: u64,
    transfer_id: u32,
    path: &std::path::Path,
    is_active: F,
) -> Result<(), String>
where
    F: Fn() -> bool + Send + Sync,
{
    if !is_active() {
        return Err("file transfer is disabled in this session".into());
    }
    let mut sender = FileSender::open(path, MAX_CHUNK_SIZE as u32)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let manifest = sender.manifest().clone();
    eprintln!(
        "[viewer] sending file '{}' ({} bytes, {} chunks of {}): checksum={:016x}",
        manifest.name,
        manifest.total_len,
        manifest.chunk_count,
        manifest.chunk_size,
        manifest.checksum
    );
    let reply = request_feature(
        conn,
        epoch,
        &Message::FileOffer {
            transfer_id,
            name: manifest.name.clone(),
            total_len: manifest.total_len,
            chunk_size: manifest.chunk_size,
            chunk_count: manifest.chunk_count,
            checksum: manifest.checksum,
        },
        "file offer",
    )
    .await?;
    expect_file_ok(reply, transfer_id, "file offer")?;
    for index in 0..manifest.chunk_count {
        if !is_active() {
            // Best effort: tell the agent to discard the partial receiver so
            // the next file offer is not blocked by a stale active transfer.
            let _ = request_feature(
                conn,
                epoch,
                &Message::FileComplete { transfer_id },
                "file transfer abort",
            )
            .await;
            return Err("file transfer was disabled during the session".into());
        }
        let data = sender
            .read_chunk(index)
            .map_err(|e| format!("read chunk {index}: {e}"))?;
        let reply = request_feature(
            conn,
            epoch,
            &Message::FileChunk {
                transfer_id,
                index,
                data,
            },
            &format!("file chunk {index}"),
        )
        .await?;
        expect_file_ok(reply, transfer_id, &format!("file chunk {index}"))?;
    }
    let reply = request_feature(
        conn,
        epoch,
        &Message::FileComplete { transfer_id },
        "file complete",
    )
    .await?;
    let detail = expect_file_ok(reply, transfer_id, "file complete")?;
    eprintln!(
        "[viewer] file transfer complete: name='{}' bytes={} detail='{detail}'",
        manifest.name, manifest.total_len
    );
    Ok(())
}

/// Execute every requested feature in deterministic order. Any rejection or
/// transport failure aborts the connected session with a clear error.
pub async fn run_requested(
    conn: &Connection,
    epoch: u64,
    req: &FeatureRequests,
) -> Result<(), String> {
    if req.is_empty() {
        return Ok(());
    }
    if req.clipboard_local {
        let text = clipboard::read_clipboard_text()
            .map_err(|e| format!("cannot read local clipboard: {e}"))?;
        send_clipboard(conn, epoch, &text).await?;
    }
    if let Some(text) = req.clipboard.as_deref() {
        send_clipboard(conn, epoch, text).await?;
    }
    for (index, path) in req.files.iter().enumerate() {
        let transfer_id = u32::try_from(index + 1).map_err(|_| "too many files".to_string())?;
        send_file(conn, epoch, transfer_id, path).await?;
    }
    for text in &req.chat {
        send_chat(conn, epoch, text).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_requests_empty_detection() {
        let mut r = FeatureRequests::default();
        assert!(r.is_empty());
        r.chat.push("hi".into());
        assert!(!r.is_empty());
    }

    #[test]
    fn ack_and_file_result_error_handling_hides_payload() {
        assert!(expect_ack(Message::Heartbeat { seq: 0 }, "chat").is_ok());
        let err = expect_ack(Message::Goodbye { reason: 3 }, "chat").unwrap_err();
        assert!(err.contains("reason=3"));
        let ok = expect_file_ok(
            Message::FileResult {
                transfer_id: 4,
                ok: true,
                detail: "stored as a.bin".into(),
            },
            4,
            "file chunk",
        )
        .unwrap();
        assert!(ok.contains("stored"));
        let err = expect_file_ok(
            Message::FileResult {
                transfer_id: 4,
                ok: false,
                detail: "quota exceeded".into(),
            },
            4,
            "file chunk",
        )
        .unwrap_err();
        assert!(err.contains("rejected"));
        let mismatch = expect_file_ok(
            Message::FileResult {
                transfer_id: 5,
                ok: true,
                detail: String::new(),
            },
            4,
            "file chunk",
        )
        .unwrap_err();
        assert!(mismatch.contains("does not match"));
    }
}
