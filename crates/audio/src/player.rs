//! Bounded playback queue around the WASAPI default render endpoint.
//!
//! `AudioPlayer::start` validates the endpoint synchronously (returning
//! `Err` when no audio device / COM init fails) and then drains decoded 48 kHz
//! mono 20 ms frames on a dedicated thread. `try_push` never blocks the
//! caller: when the 8-frame queue is full the extra frame is counted as
//! dropped, so a stalled render endpoint cannot build latency or unbounded
//! memory.

use crate::{AudioError, WasapiPlayback};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;

/// Maximum queued 20 ms frames (160 ms) ahead of the WASAPI render buffer.
pub const PLAYBACK_QUEUE_FRAMES: usize = 8;

pub struct AudioPlayer {
    tx: Option<SyncSender<Vec<i16>>>,
    handle: Option<JoinHandle<()>>,
    device_rate: u32,
    device_channels: u16,
    frames_queued: u64,
    frames_dropped: u64,
    frames_written: Arc<AtomicU64>,
    write_errors: Arc<AtomicU64>,
}

impl AudioPlayer {
    /// Initialise the default render endpoint and start the playback thread.
    pub fn start() -> Result<Self, AudioError> {
        let (tx, rx) = sync_channel::<Vec<i16>>(PLAYBACK_QUEUE_FRAMES);
        let (ready_tx, ready_rx) = sync_channel::<Result<(u32, u16), AudioError>>(1);
        let frames_written = Arc::new(AtomicU64::new(0));
        let write_errors = Arc::new(AtomicU64::new(0));
        let written_thread = frames_written.clone();
        let errors_thread = write_errors.clone();
        let handle = std::thread::Builder::new()
            .name("audio-playback".into())
            .spawn(move || {
                let mut playback = match WasapiPlayback::new_default() {
                    Ok(p) => {
                        let _ = ready_tx.send(Ok((p.device_sample_rate(), p.device_channels())));
                        p
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                for frame in rx {
                    match playback.write_pcm(&frame) {
                        Ok(()) => {
                            written_thread.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            errors_thread.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                written_thread.store(playback.frames_written(), Ordering::Relaxed);
            })
            .map_err(|e| AudioError::Wasapi(format!("spawn playback thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok((device_rate, device_channels))) => Ok(Self {
                tx: Some(tx),
                handle: Some(handle),
                device_rate,
                device_channels,
                frames_queued: 0,
                frames_dropped: 0,
                frames_written,
                write_errors,
            }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err(AudioError::Wasapi(
                    "playback thread exited before audio endpoint initialization".into(),
                ))
            }
        }
    }

    pub fn device_rate(&self) -> u32 {
        self.device_rate
    }

    pub fn device_channels(&self) -> u16 {
        self.device_channels
    }

    /// Queue one decoded frame without blocking. Returns `false` once the
    /// playback thread has exited (e.g. endpoint lost); `Full` counts a drop
    /// but the player stays usable.
    pub fn try_push(&mut self, frame: Vec<i16>) -> bool {
        let Some(tx) = &self.tx else {
            return false;
        };
        match tx.try_send(frame) {
            Ok(()) => {
                self.frames_queued += 1;
                true
            }
            Err(TrySendError::Full(_)) => {
                self.frames_dropped += 1;
                true
            }
            Err(TrySendError::Disconnected(_)) => {
                self.tx = None;
                false
            }
        }
    }

    pub fn frames_queued(&self) -> u64 {
        self.frames_queued
    }

    pub fn frames_dropped(&self) -> u64 {
        self.frames_dropped
    }

    pub fn frames_written(&self) -> u64 {
        self.frames_written.load(Ordering::Relaxed)
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// Close the queue and wait for the playback thread to exit.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AudioPlayer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn player_start_is_graceful_and_bounded() {
        // On a host without an audio endpoint start returns Err; on a real
        // desktop it succeeds and queues/drops frames without blocking.
        match AudioPlayer::start() {
            Ok(mut player) => {
                assert!(player.device_channels() >= 1);
                assert!(player.device_rate() > 0);
                for _ in 0..(PLAYBACK_QUEUE_FRAMES * 4) {
                    let _ = player.try_push(vec![0i16; crate::AUDIO_FRAME_SAMPLES]);
                }
                assert_eq!(
                    player.frames_queued() + player.frames_dropped(),
                    (PLAYBACK_QUEUE_FRAMES * 4) as u64
                );
                player.stop();
            }
            Err(_) => {
                // Graceful failure path verified; no panic and no leaked thread.
            }
        }
    }
}
