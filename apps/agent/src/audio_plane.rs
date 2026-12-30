//! Grant-gated agent audio workers.
//!
//! Four independent media planes are available, split by role:
//!
//! * `user_audio` (agent -> viewer): host loopback capture -> Opus DATAGRAM.
//! * `user_mic`   (agent -> viewer): host microphone -> Opus DATAGRAM.
//! * `admin_audio` (viewer -> agent): viewer loopback capture -> agent playback.
//! * `admin_mic`   (viewer -> agent): viewer microphone -> agent playback.
//!
//! Every capture loop and incoming datagram re-checks the grant and only runs
//! while the viewer's `MediaState` has the matching plane enabled. Turning a
//! plane off releases the WASAPI device immediately and transmits/serves zero
//! audio for it. Audio content is never logged — only counters and reasons.

use audio::{
    AudioEncoder, AudioPacket, AudioReceiver, WasapiCapture, AUDIO_FRAME_SAMPLES, RECEIVE_STREAMS,
};
use protocol::{AUDIO_STREAM_MIC, AUDIO_STREAM_SYSTEM, MAX_AUDIO_PAYLOAD};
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

/// True only when the session grant explicitly carries `Audio` or `Mic`.
pub fn audio_granted(grant: &SessionGrant) -> bool {
    grant.has_permission(Capability::Audio) || grant.has_permission(Capability::Mic)
}

/// Owns the audio workers for one agent session.
pub struct AgentAudioSession {
    stop: Arc<AtomicBool>,
    send_threads: Vec<std::thread::JoinHandle<()>>,
    recv_task: Option<tokio::task::JoinHandle<()>>,
}

impl AgentAudioSession {
    /// Start workers only for planes the grant allows. All four flags default
    /// to `false` and are toggled by the viewer's `MediaState` message.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        conn: Connection,
        epoch: u64,
        grant: SessionGrant,
        audit: Arc<AuditLog>,
        user_audio_enabled: Arc<AtomicBool>,
        user_mic_enabled: Arc<AtomicBool>,
        admin_audio_enabled: Arc<AtomicBool>,
        admin_mic_enabled: Arc<AtomicBool>,
    ) -> Option<Self> {
        if !audio_granted(&grant) {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let mut send_threads = Vec::new();

        if grant.has_permission(Capability::Audio) {
            let conn = conn.clone();
            let grant = grant.clone();
            let audit = audit.clone();
            let stop = stop.clone();
            let enabled = user_audio_enabled.clone();
            if let Ok(handle) = std::thread::Builder::new()
                .name("agent-audio-send".into())
                .spawn(move || {
                    run_send_worker(
                        conn,
                        epoch,
                        grant,
                        audit,
                        stop,
                        enabled,
                        AUDIO_STREAM_SYSTEM,
                        false,
                    );
                })
            {
                send_threads.push(handle);
            }
        }
        if grant.has_permission(Capability::Mic) {
            let conn = conn.clone();
            let grant = grant.clone();
            let audit = audit.clone();
            let stop = stop.clone();
            let enabled = user_mic_enabled.clone();
            if let Ok(handle) = std::thread::Builder::new()
                .name("agent-mic-send".into())
                .spawn(move || {
                    run_send_worker(
                        conn,
                        epoch,
                        grant,
                        audit,
                        stop,
                        enabled,
                        AUDIO_STREAM_MIC,
                        true,
                    );
                })
            {
                send_threads.push(handle);
            }
        }

        let recv_stop = stop.clone();
        let recv_task = Some(tokio::spawn(async move {
            run_receive_worker(
                conn,
                epoch,
                grant,
                audit,
                recv_stop,
                admin_audio_enabled,
                admin_mic_enabled,
            )
            .await;
        }));

        Some(Self {
            stop,
            send_threads,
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
        // The send threads notice `stop` within a few milliseconds; do not
        // block the async session loop joining them.
        self.send_threads.clear();
    }
}

impl Drop for AgentAudioSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_send_worker(
    conn: Connection,
    epoch: u64,
    grant: SessionGrant,
    audit: Arc<AuditLog>,
    stop: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    stream: u8,
    microphone: bool,
) {
    let epoch_s = epoch.to_string();
    let stream_s = if microphone { "mic" } else { "audio" };
    let capability = if microphone {
        Capability::Mic
    } else {
        Capability::Audio
    };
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
        if let Err(e) = grant.require(unix_ms(), epoch, capability) {
            let reason = e.to_string();
            audit.record(
                "audio.permission_revoked",
                &[
                    ("session_epoch", epoch_s.as_str()),
                    ("stream", stream_s),
                    ("reason", reason.as_str()),
                ],
            );
            permission_revoked = true;
            break;
        }
        if !enabled.load(Ordering::Relaxed) {
            // Viewer toggled this plane OFF: release the WASAPI device and
            // send nothing. Capture/encoder are recreated on the next enable.
            if capture.take().is_some() {
                encoder = None;
                pending.clear();
                active_logged = false;
                eprintln!("[agent] {stream_s} capture stopped (toggled off)");
                audit.record(
                    "audio.send_paused",
                    &[("session_epoch", epoch_s.as_str()), ("stream", stream_s)],
                );
            }
            std::thread::sleep(Duration::from_millis(15));
            continue;
        }
        if capture.is_none() || encoder.is_none() {
            let cap = match if microphone {
                WasapiCapture::new_microphone()
            } else {
                WasapiCapture::new_loopback()
            } {
                Ok(c) => c,
                Err(e) => {
                    let reason = e.to_string();
                    if send_errors < 3 {
                        eprintln!("[agent] {stream_s} send unavailable: {reason}");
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
                        eprintln!("[agent] {stream_s} encoder unavailable: {reason}");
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
                    "[agent] {stream_s} send started: device_rate={rate_s}Hz channels={channels_s} -> Opus 48kHz mono 20ms"
                );
                audit.record(
                    "audio.send_started",
                    &[
                        ("session_epoch", epoch_s.as_str()),
                        ("stream", stream_s),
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
                    eprintln!("[agent] {stream_s} capture error: {e}");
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
            && enabled.load(Ordering::Relaxed)
            && conn.close_reason().is_none()
        {
            let frame: Vec<i16> = pending.drain(..AUDIO_FRAME_SAMPLES).collect();
            let opus = match enc.encode(&frame) {
                Ok(p) => p,
                Err(e) => {
                    encode_errors += 1;
                    if encode_errors <= 3 {
                        eprintln!("[agent] {stream_s} encode error: {e}");
                    }
                    continue;
                }
            };
            if opus.is_empty() || opus.len() > MAX_AUDIO_PAYLOAD {
                encode_errors += 1;
                continue;
            }
            let timestamp_us = (started.elapsed().as_micros() as u64).max(seq as u64 * 20_000);
            match networking::send_audio_packet(&conn, epoch, stream, seq, timestamp_us, &opus) {
                Ok(()) => {
                    seq = seq.wrapping_add(1);
                    packets += 1;
                    if packets <= 3 || packets.is_multiple_of(100) {
                        eprintln!(
                            "[agent] {stream_s} packet seq={} opus_bytes={} captured_packets={}",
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
                        eprintln!("[agent] {stream_s} datagram send error: {e}");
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
        "[agent] {stream_s} send stopped: packets={packets} errors={} dropped_samples={dropped_samples} permission_revoked={revoked_s}",
        send_errors + encode_errors
    );
    audit.record(
        "audio.send_stopped",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("stream", stream_s),
            ("packets", packets_s.as_str()),
            ("errors", errors_s.as_str()),
            ("dropped_samples", dropped_s.as_str()),
            ("captured_packets", capture_s.as_str()),
            ("silent_packets", silent_s.as_str()),
            ("permission_revoked", revoked_s),
        ],
    );
}

#[allow(clippy::too_many_arguments)]
async fn run_receive_worker(
    conn: Connection,
    epoch: u64,
    grant: SessionGrant,
    audit: Arc<AuditLog>,
    stop: Arc<AtomicBool>,
    admin_audio_enabled: Arc<AtomicBool>,
    admin_mic_enabled: Arc<AtomicBool>,
) {
    let epoch_s = epoch.to_string();
    let mut receiver = match AudioReceiver::new() {
        Ok(r) => r,
        Err(e) => {
            let reason = e.to_string();
            eprintln!("[agent] audio receiver init failed: {reason}");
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
    let mut playback_started = false;
    let mut playback_attempted = false;
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut received: u64 = 0;
    let mut rejected: u64 = 0;
    let mut prev_active = [false; RECEIVE_STREAMS];

    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        let flags = [&admin_audio_enabled, &admin_mic_enabled];
        let caps = [Capability::Audio, Capability::Mic];
        let names = ["admin_audio", "admin_mic"];
        tokio::select! {
            _ = ticker.tick() => {
                let mut active = [false; RECEIVE_STREAMS];
                for i in 0..RECEIVE_STREAMS {
                    if flags[i].load(Ordering::SeqCst) {
                        if grant.require(unix_ms(), epoch, caps[i]).is_ok() {
                            active[i] = true;
                        } else {
                            // Capability revoked/expired: stop consuming this
                            // plane without tearing down the session.
                            flags[i].store(false, Ordering::SeqCst);
                            let reason = format!("{} grant no longer valid", names[i]);
                            audit.record(
                                "audio.permission_revoked",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("stream", names[i]),
                                    ("reason", reason.as_str()),
                                ],
                            );
                        }
                    }
                    if prev_active[i] && !active[i] {
                        receiver.reset_stream(i);
                    }
                }
                if active[0] || active[1] {
                    if playback_started {
                        receiver.tick(unix_ms(), active);
                    }
                } else if playback_started {
                    let mixed_s = receiver.frames_mixed().to_string();
                    let dropped_s = receiver.frames_dropped().to_string();
                    let decode_s = receiver.decode_errors().to_string();
                    let concealed_s = receiver.concealed_frames().to_string();
                    receiver.stop_playback();
                    playback_started = false;
                    playback_attempted = false;
                    eprintln!("[agent] audio playback stopped (both admin planes off)");
                    audit.record(
                        "audio.playback_stopped",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("frames_mixed", mixed_s.as_str()),
                            ("frames_dropped", dropped_s.as_str()),
                            ("decode_errors", decode_s.as_str()),
                            ("concealed_frames", concealed_s.as_str()),
                        ],
                    );
                }
                prev_active = active;
            }
            dg = conn.read_datagram() => {
                let bytes = match dg {
                    Ok(b) => b,
                    Err(_) => break,
                };
                let audio_dg = match networking::recv_audio_datagram(&bytes) {
                    Ok(a) => a,
                    Err(_) => {
                        rejected += 1;
                        continue;
                    }
                };
                if audio_dg.session_epoch != epoch {
                    rejected += 1;
                    continue;
                }
                let idx = match audio_dg.header.stream {
                    AUDIO_STREAM_SYSTEM => 0usize,
                    AUDIO_STREAM_MIC => 1usize,
                    _ => {
                        rejected += 1;
                        continue;
                    }
                };
                if !flags[idx].load(Ordering::SeqCst) {
                    // Viewer side toggled this plane OFF: keep serving zero
                    // audio and never start playback for in-flight packets.
                    rejected += 1;
                    continue;
                }
                if let Err(e) = grant.require(unix_ms(), epoch, caps[idx]) {
                    rejected += 1;
                    let reason = e.to_string();
                    audit.record(
                        "audio.datagram_rejected",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("stream", names[idx]),
                            ("reason", reason.as_str()),
                        ],
                    );
                    flags[idx].store(false, Ordering::SeqCst);
                    continue;
                }
                if audio_dg.payload.is_empty() || audio_dg.payload.len() > MAX_AUDIO_PAYLOAD {
                    rejected += 1;
                    continue;
                }
                if !playback_attempted {
                    playback_attempted = true;
                    match receiver.ensure_playback() {
                        Ok(()) => {
                            playback_started = true;
                            eprintln!(
                                "[agent] audio playback started (default endpoint, 48kHz mono frames)"
                            );
                            audit.record(
                                "audio.playback_started",
                                &[("session_epoch", epoch_s.as_str())],
                            );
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
                if playback_started {
                    let packet = AudioPacket {
                        seq: audio_dg.header.seq,
                        timestamp_us: audio_dg.header.timestamp_us,
                        opus: audio_dg.payload,
                    };
                    match receiver.push_packet(idx, packet, unix_ms()) {
                        Ok(_) => {
                            received += 1;
                        }
                        Err(_) => {
                            rejected += 1;
                        }
                    }
                }
            }
        }
    }

    let mut mixed = receiver.frames_mixed();
    let mut dropped = receiver.frames_dropped();
    let mut decode_errors = receiver.decode_errors();
    let mut concealed = receiver.concealed_frames();
    if playback_started {
        mixed = receiver.frames_mixed();
        dropped = receiver.frames_dropped();
        decode_errors = receiver.decode_errors();
        concealed = receiver.concealed_frames();
        receiver.stop_playback();
        audit.record(
            "audio.playback_stopped",
            &[
                ("session_epoch", epoch_s.as_str()),
                ("frames_mixed", mixed.to_string().as_str()),
                ("frames_dropped", dropped.to_string().as_str()),
                ("decode_errors", decode_errors.to_string().as_str()),
                ("concealed_frames", concealed.to_string().as_str()),
            ],
        );
    }
    let received_s = received.to_string();
    let rejected_s = rejected.to_string();
    let mixed_s = mixed.to_string();
    let dropped_s = dropped.to_string();
    let decode_s = decode_errors.to_string();
    let concealed_s = concealed.to_string();
    eprintln!(
        "[agent] audio receive stopped: packets={received} rejected={rejected} frames_mixed={mixed} frames_dropped={dropped} decode_errors={decode_errors} concealed={concealed}"
    );
    audit.record(
        "audio.receive_stopped",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("packets", received_s.as_str()),
            ("rejected", rejected_s.as_str()),
            ("frames_mixed", mixed_s.as_str()),
            ("frames_dropped", dropped_s.as_str()),
            ("decode_errors", decode_s.as_str()),
            ("concealed_frames", concealed_s.as_str()),
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use security::Permissions;

    #[test]
    fn audio_session_requires_audio_or_mic_capability() {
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
        assert!(grant.require(unix_ms(), 1, Capability::Audio).is_err());
        assert!(grant.require(unix_ms(), 1, Capability::Mic).is_err());
    }

    #[test]
    fn audio_grant_detects_audio_and_mic_capabilities() {
        let now = unix_ms();
        let grant = SessionGrant::issue(
            [8u8; 16],
            42,
            Permissions::from_bits(Permissions::AUDIO | Permissions::MIC),
            now.saturating_sub(1_000),
            now.saturating_add(60_000),
        )
        .unwrap();
        assert!(grant.has_permission(Capability::Audio));
        assert!(grant.has_permission(Capability::Mic));
        assert!(audio_granted(&grant));
        assert!(grant.require(now, 42, Capability::Audio).is_ok());
        assert!(grant.require(now, 42, Capability::Mic).is_ok());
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
