//! Grant-gated agent audio workers: WASAPI loopback -> Opus -> QUIC DATAGRAM,
//! and incoming Opus DATAGRAM -> jitter/playout -> WASAPI playback.
//!
//! Every loopback frame is only captured/sent after
//! `grant.require(now, epoch, Capability::Audio)` passes; incoming datagrams
//! are checked the same way before entering the jitter buffer. Audio content is
//! never logged — only packet/frame counters and error reasons are audited.

use audio::{
    AudioEncoder, AudioPacket, AudioPlayer, AudioPlayout, WasapiCapture, AUDIO_FRAME_SAMPLES,
};
use protocol::MAX_AUDIO_PAYLOAD;
use quinn::Connection;
use security::{Capability, SessionGrant};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use telemetry::audit::AuditLog;

const MAX_PENDING_PCM_SAMPLES: usize = AUDIO_FRAME_SAMPLES * 10;

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// True only when the session grant explicitly carries `Audio`.
pub fn audio_granted(grant: &SessionGrant) -> bool {
    grant.has_permission(Capability::Audio)
}

/// Owns the audio workers for one agent session.
pub struct AgentAudioSession {
    stop: Arc<AtomicBool>,
    send_thread: Option<std::thread::JoinHandle<()>>,
    recv_task: Option<tokio::task::JoinHandle<()>>,
}

impl AgentAudioSession {
    /// Start audio workers only when the issued grant carries `Audio`.
    /// `audio_enabled` controls loopback capture/send (agent -> viewer) and
    /// `mic_enabled` controls incoming mic playout (viewer -> agent); both
    /// default to `false` and are toggled by the viewer's `MediaState` message.
    pub fn start(
        conn: Connection,
        epoch: u64,
        grant: SessionGrant,
        audit: Arc<AuditLog>,
        audio_enabled: Arc<AtomicBool>,
        mic_enabled: Arc<AtomicBool>,
    ) -> Option<Self> {
        if !audio_granted(&grant) {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));

        let send_conn = conn.clone();
        let send_grant = grant.clone();
        let send_audit = audit.clone();
        let send_stop = stop.clone();
        let send_enabled = audio_enabled.clone();
        let send_thread = std::thread::Builder::new()
            .name("agent-audio-send".into())
            .spawn(move || {
                run_send_worker(
                    send_conn,
                    epoch,
                    send_grant,
                    send_audit,
                    send_stop,
                    send_enabled,
                );
            })
            .ok();

        let recv_stop = stop.clone();
        let recv_task = Some(tokio::spawn(async move {
            run_receive_worker(conn, epoch, grant, audit, recv_stop, mic_enabled).await;
        }));

        Some(Self {
            stop,
            send_thread,
            recv_task,
        })
    }

    /// Stop workers and release audio devices. Safe to call once at teardown.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(task) = self.recv_task.take() {
            task.abort();
        }
        // The send thread notices `stop` within a few milliseconds; do not
        // block the async session loop joining it.
        let _ = self.send_thread.take();
    }
}

impl Drop for AgentAudioSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_send_worker(
    conn: Connection,
    epoch: u64,
    grant: SessionGrant,
    audit: Arc<AuditLog>,
    stop: Arc<AtomicBool>,
    audio_enabled: Arc<AtomicBool>,
) {
    let epoch_s = epoch.to_string();
    let mut capture: Option<WasapiCapture> = None;
    let mut encoder: Option<AudioEncoder> = None;
    let mut active_logged = false;

    let mut pending: Vec<i16> = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 2);
    let mut seq: u32 = 0;
    let mut packets: u64 = 0;
    let mut send_errors: u64 = 0;
    let mut encode_errors: u64 = 0;
    let mut dropped_samples: u64 = 0;
    let mut permission_revoked = false;
    let started = Instant::now();

    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        if let Err(e) = grant.require(unix_ms(), epoch, Capability::Audio) {
            let reason = e.to_string();
            audit.record(
                "audio.permission_revoked",
                &[
                    ("session_epoch", epoch_s.as_str()),
                    ("reason", reason.as_str()),
                ],
            );
            permission_revoked = true;
            break;
        }
        if !audio_enabled.load(Ordering::Relaxed) {
            // Viewer toggled Audio OFF: release the loopback device and send
            // nothing. The encoder/capture are recreated on the next enable.
            if capture.take().is_some() {
                encoder = None;
                pending.clear();
                active_logged = false;
                eprintln!("[agent] audio capture stopped (Audio toggled off)");
                audit.record("audio.send_paused", &[("session_epoch", epoch_s.as_str())]);
            }
            std::thread::sleep(Duration::from_millis(15));
            continue;
        }
        if capture.is_none() || encoder.is_none() {
            let cap = match WasapiCapture::new_loopback() {
                Ok(c) => c,
                Err(e) => {
                    let reason = e.to_string();
                    if send_errors < 3 {
                        eprintln!("[agent] audio send unavailable: {reason}");
                    }
                    send_errors += 1;
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            };
            let enc = match AudioEncoder::new() {
                Ok(e) => e,
                Err(e) => {
                    let reason = e.to_string();
                    if send_errors < 3 {
                        eprintln!("[agent] audio encoder unavailable: {reason}");
                    }
                    send_errors += 1;
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            };
            if !active_logged {
                active_logged = true;
                let rate_s = cap.device_sample_rate().to_string();
                let channels_s = cap.device_channels().to_string();
                eprintln!(
                    "[agent] audio send started: loopback device_rate={rate_s}Hz channels={channels_s} -> Opus 48kHz mono 20ms"
                );
                audit.record(
                    "audio.send_started",
                    &[
                        ("session_epoch", epoch_s.as_str()),
                        ("device_rate", rate_s.as_str()),
                        ("device_channels", channels_s.as_str()),
                        ("sample_rate", "48000"),
                        ("channels", "1"),
                        ("frame_samples", "960"),
                    ],
                );
            }
            capture = Some(cap);
            encoder = Some(enc);
            pending.clear();
        }
        let cap = capture.as_mut().expect("capture initialized");
        let enc = encoder.as_mut().expect("encoder initialized");
        match cap.read_available() {
            Ok(samples) => {
                if !samples.is_empty() {
                    pending.extend_from_slice(&samples);
                }
            }
            Err(e) => {
                send_errors += 1;
                if send_errors <= 3 {
                    eprintln!("[agent] audio capture error: {e}");
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        }
        if pending.len() > MAX_PENDING_PCM_SAMPLES {
            let excess = pending.len() - AUDIO_FRAME_SAMPLES * 2;
            pending.drain(..excess);
            dropped_samples += excess as u64;
            continue;
        }
        while pending.len() >= AUDIO_FRAME_SAMPLES
            && !stop.load(Ordering::Relaxed)
            && audio_enabled.load(Ordering::Relaxed)
            && conn.close_reason().is_none()
        {
            let frame: Vec<i16> = pending.drain(..AUDIO_FRAME_SAMPLES).collect();
            let opus = match enc.encode(&frame) {
                Ok(p) => p,
                Err(e) => {
                    encode_errors += 1;
                    if encode_errors <= 3 {
                        eprintln!("[agent] audio encode error: {e}");
                    }
                    continue;
                }
            };
            if opus.is_empty() || opus.len() > MAX_AUDIO_PAYLOAD {
                encode_errors += 1;
                continue;
            }
            let timestamp_us = (started.elapsed().as_micros() as u64).max(seq as u64 * 20_000);
            match networking::send_audio_packet(&conn, epoch, seq, timestamp_us, &opus) {
                Ok(()) => {
                    seq = seq.wrapping_add(1);
                    packets += 1;
                    if packets <= 3 || packets.is_multiple_of(100) {
                        eprintln!(
                            "[agent] audio packet seq={} opus_bytes={} captured_packets={}",
                            seq,
                            opus.len(),
                            cap.packets_captured()
                        );
                    }
                }
                Err(e) => {
                    send_errors += 1;
                    if conn.close_reason().is_some() {
                        break;
                    }
                    if send_errors <= 5 {
                        eprintln!("[agent] audio datagram send error: {e}");
                    }
                }
            }
        }
        if pending.len() < AUDIO_FRAME_SAMPLES {
            std::thread::sleep(Duration::from_millis(4));
        }
    }

    let packets_s = packets.to_string();
    let errors_s = (send_errors + encode_errors).to_string();
    let dropped_s = dropped_samples.to_string();
    let capture_s = capture
        .as_ref()
        .map(|c| c.packets_captured().to_string())
        .unwrap_or_else(|| "0".to_string());
    let silent_s = capture
        .as_ref()
        .map(|c| c.silent_packets().to_string())
        .unwrap_or_else(|| "0".to_string());
    let revoked_s = if permission_revoked { "true" } else { "false" };
    eprintln!(
        "[agent] audio send stopped: packets={packets} errors={} dropped_samples={dropped_samples} permission_revoked={revoked_s}",
        send_errors + encode_errors
    );
    audit.record(
        "audio.send_stopped",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("packets", packets_s.as_str()),
            ("errors", errors_s.as_str()),
            ("dropped_samples", dropped_s.as_str()),
            ("captured_packets", capture_s.as_str()),
            ("silent_packets", silent_s.as_str()),
            ("permission_revoked", revoked_s),
        ],
    );
}

async fn run_receive_worker(
    conn: Connection,
    epoch: u64,
    grant: SessionGrant,
    audit: Arc<AuditLog>,
    stop: Arc<AtomicBool>,
    mic_enabled: Arc<AtomicBool>,
) {
    let epoch_s = epoch.to_string();
    let mut playout = match AudioPlayout::new(8) {
        Ok(p) => p,
        Err(e) => {
            let reason = e.to_string();
            eprintln!("[agent] audio playout init failed: {reason}");
            audit.record(
                "audio.receive_unavailable",
                &[
                    ("session_epoch", epoch_s.as_str()),
                    ("reason", reason.as_str()),
                ],
            );
            return;
        }
    };
    let mut player: Option<AudioPlayer> = None;
    let mut playback_attempted = false;
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    let mut received: u64 = 0;
    let mut rejected: u64 = 0;
    let mut playback_dropped: u64 = 0;
    let mut permission_denied = false;
    let mut mic_was_enabled = false;

    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        tokio::select! {
            _ = ticker.tick() => {
                if let Err(e) = grant.require(unix_ms(), epoch, Capability::Mic) {
                    let reason = e.to_string();
                    audit.record(
                        "audio.permission_revoked",
                        &[("session_epoch", epoch_s.as_str()), ("reason", reason.as_str())],
                    );
                    permission_denied = true;
                    break;
                }
                if !mic_enabled.load(Ordering::Relaxed) {
                    if mic_was_enabled {
                        mic_was_enabled = false;
                        if let Some(p) = player.take() {
                            p.stop();
                            eprintln!("[agent] mic playback stopped (Mic toggled off)");
                        }
                        if let Ok(fresh) = AudioPlayout::new(8) {
                            playout = fresh;
                        }
                        playback_attempted = false;
                        audit.record(
                            "audio.playback_paused",
                            &[("session_epoch", epoch_s.as_str())],
                        );
                    }
                    continue;
                }
                mic_was_enabled = true;
                if let Ok(frames) = playout.tick(unix_ms()) {
                    dispatch_frames(&mut player, frames, &mut playback_dropped);
                }
            }
            dg = conn.read_datagram() => {
                let bytes = match dg {
                    Ok(b) => b,
                    Err(_) => break,
                };
                if let Err(e) = grant.require(unix_ms(), epoch, Capability::Mic) {
                    rejected += 1;
                    let reason = e.to_string();
                    audit.record(
                        "audio.datagram_rejected",
                        &[("session_epoch", epoch_s.as_str()), ("reason", reason.as_str())],
                    );
                    permission_denied = true;
                    break;
                }
                if !mic_enabled.load(Ordering::Relaxed) {
                    // Viewer mic is OFF: discard any in-flight mic datagrams and
                    // do not start playback.
                    rejected += 1;
                    continue;
                }
                mic_was_enabled = true;
                let audio_dg = match networking::recv_audio_datagram(&bytes) {
                    Ok(a) => a,
                    Err(_) => {
                        // Not an audio datagram (e.g. stray/experimental frame).
                        rejected += 1;
                        continue;
                    }
                };
                if audio_dg.session_epoch != epoch {
                    rejected += 1;
                    continue;
                }
                if audio_dg.payload.is_empty() || audio_dg.payload.len() > MAX_AUDIO_PAYLOAD {
                    rejected += 1;
                    continue;
                }
                if !playback_attempted {
                    playback_attempted = true;
                    match AudioPlayer::start() {
                        Ok(p) => {
                            let rate_s = p.device_rate().to_string();
                            let channels_s = p.device_channels().to_string();
                            eprintln!(
                                "[agent] audio playback started: device_rate={rate_s}Hz channels={channels_s}"
                            );
                            audit.record(
                                "audio.playback_started",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("device_rate", rate_s.as_str()),
                                    ("device_channels", channels_s.as_str()),
                                ],
                            );
                            player = Some(p);
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            eprintln!("[agent] audio playback unavailable: {reason}");
                            audit.record(
                                "audio.playback_unavailable",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("reason", reason.as_str()),
                                ],
                            );
                        }
                    }
                }
                let packet = AudioPacket {
                    seq: audio_dg.header.seq,
                    timestamp_us: audio_dg.header.timestamp_us,
                    opus: audio_dg.payload,
                };
                match playout.push_packet(packet, unix_ms()) {
                    Ok(frames) => {
                        received += 1;
                        dispatch_frames(&mut player, frames, &mut playback_dropped);
                    }
                    Err(_) => {
                        rejected += 1;
                    }
                }
            }
        }
    }

    if let Some(p) = player.take() {
        let queued_s = p.frames_queued().to_string();
        let dropped_s = p.frames_dropped().to_string();
        let written_s = p.frames_written().to_string();
        let errors_s = p.write_errors().to_string();
        p.stop();
        audit.record(
            "audio.playback_stopped",
            &[
                ("session_epoch", epoch_s.as_str()),
                ("frames_queued", queued_s.as_str()),
                ("frames_dropped", dropped_s.as_str()),
                ("frames_written", written_s.as_str()),
                ("write_errors", errors_s.as_str()),
            ],
        );
    }
    let received_s = received.to_string();
    let rejected_s = rejected.to_string();
    let frames_s = playout.frames().to_string();
    let concealed_s = playout.concealed_frames().to_string();
    let decode_errors_s = playout.decode_errors().to_string();
    let playback_dropped_s = playback_dropped.to_string();
    let denied_s = if permission_denied { "true" } else { "false" };
    eprintln!(
        "[agent] audio receive stopped: packets={received} rejected={rejected} frames={} concealed={} decode_errors={} playback_dropped={playback_dropped} permission_denied={denied_s}",
        playout.frames(),
        playout.concealed_frames(),
        playout.decode_errors()
    );
    audit.record(
        "audio.receive_stopped",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("packets", received_s.as_str()),
            ("rejected", rejected_s.as_str()),
            ("frames", frames_s.as_str()),
            ("concealed_frames", concealed_s.as_str()),
            ("decode_errors", decode_errors_s.as_str()),
            ("playback_dropped", playback_dropped_s.as_str()),
            ("permission_denied", denied_s),
        ],
    );
}

fn dispatch_frames(
    player: &mut Option<AudioPlayer>,
    frames: Vec<Vec<i16>>,
    playback_dropped: &mut u64,
) {
    let Some(p) = player.as_mut() else {
        return;
    };
    for frame in frames {
        if !p.try_push(frame) {
            // Endpoint was lost; stop trying to render, keep the playout
            // pipeline alive (and counted) for the remainder of the session.
            *playback_dropped += 1;
            *player = None;
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use security::Permissions;

    #[test]
    fn audio_session_requires_audio_capability() {
        let perms = Permissions::from_bits(Permissions::SCREEN_VIEW);
        let grant = SessionGrant::issue(
            [7u8; 16],
            1,
            perms,
            unix_ms().saturating_sub(1_000),
            unix_ms().saturating_add(60_000),
        )
        .unwrap();
        assert!(!audio_granted(&grant));
        // With no Audio capability the session must not start audio workers.
        assert!(!audio_granted(&grant));
        assert!(grant.require(unix_ms(), 1, Capability::Audio).is_err());
    }

    #[test]
    fn audio_grant_detects_audio_capability_and_epoch() {
        let now = unix_ms();
        let grant = SessionGrant::issue(
            [8u8; 16],
            42,
            Permissions::from_bits(Permissions::AUDIO),
            now.saturating_sub(1_000),
            now.saturating_add(60_000),
        )
        .unwrap();
        assert!(grant.has_permission(Capability::Audio));
        assert!(audio_granted(&grant));
        assert!(grant.require(now, 42, Capability::Audio).is_ok());
        assert!(grant.require(now, 41, Capability::Audio).is_err());
        assert!(SessionGrant::issue(
            [9u8; 16],
            43,
            Permissions::from_bits(Permissions::SCREEN_VIEW),
            now.saturating_sub(1_000),
            now.saturating_add(60_000),
        )
        .unwrap()
        .require(now, 43, Capability::Audio)
        .is_err());
    }
}
