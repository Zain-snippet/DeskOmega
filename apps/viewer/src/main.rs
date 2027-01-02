//! DeskOmega viewer (overlay host).
//!
//! Creates the Win32 overlay window, applies the stealth overlay styles
//! (`WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED`, alpha via
//! `SetLayeredWindowAttributes(..., LWA_ALPHA)`, optional `WS_EX_TRANSPARENT`,
//! `SetWindowDisplayAffinity(..., WDA_EXCLUDEFROMCAPTURE)`) and serves the
//! runtime hotkeys:
//!
//! * `Ctrl+Alt+Up` / `Ctrl+Alt+Down` — opacity +-15 (clamped 0..=255)
//! * `Ctrl+Alt+O` — toggle opacity preset (160 <-> 255)
//! * `Ctrl+Alt+T` — toggle mouse click-through
//! * `Ctrl+Alt+H` — hide / show overlay
//!
//! `--connect <ip:port> --connection-id <6-char>` / `--cert <der>` /
//! `--fingerprint <sha256hex>` connects to
//! an agent over pinned-certificate QUIC, performs the mutual Ed25519
//! handshake, accepts the agent-issued `SessionGrant`, receives fragmented
//! video datagrams, decodes H.264/HEVC via Media Foundation and renders the
//! newest frame into the overlay window through GDI (bounded 1-frame queue).
//!
//! Run `viewer --smoke` for an automated self-test that validates styles,
//! opacity stepping, click-through, visibility and capture affinity.

use core::ffi::c_void;
use decoder::MfVideoDecoder;
use encoder::Codec;
use file_transfer::{FileManifest, TransferQuota, TransferReceiver};
use networking::{read_frame_from_stream, request, CertPin, QuicClient, VideoReassembler};
use overlay_win32::ffi::*;
use overlay_win32::window;
use overlay_win32::{
    apply_overlay_styles, check_wda_supported, current_capture_affinity, current_opacity,
    current_os_build, default_hotkeys, is_click_through, register_hotkeys, set_click_through,
    set_opacity, step_opacity, toggle_visibility, unregister_hotkeys, Hwnd, OverlayConfig,
    OverlayError, OPACITY_STEP, OS_BUILD_WDA_EXCLUDEFROMCAPTURE,
};
use protocol::{decode_video_datagram, Message, Permissions, PROTOCOL_VERSION};
use security::unattended::{self, Argon2Params, UNATTENDED_PROTOCOL_VERSION};
use security::{
    create_client_proof, parse_hex_key, store, verify_server_proof, Capability, SessionGrant,
};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::io::BufRead;
use std::net::SocketAddr;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod features;

const CLASS_NAME: &str = "DeskOmegaViewerOverlayWindow";
const PRESET_LOW: u8 = 160;
const PRESET_HIGH: u8 = 255;

const WM_APP_NEW_FRAME: u32 = WM_APP + 1;
const WM_APP_FAILURE: u32 = WM_APP + 2;
const TIMER_TIMEOUT_ID: usize = 1;
const WM_APP_FEATURE_CAPS: u32 = WM_APP + 3;
const BN_CLICKED: u16 = 0;
const MAX_DROP_FILES: usize = 64;

/// IDs for the floating dock's pill buttons.
const FLOAT_PILL_USER_AUDIO_ID: u32 = 101;
const FLOAT_PILL_USER_MIC_ID: u32 = 102;
const FLOAT_PILL_ADMIN_AUDIO_ID: u32 = 103;
const FLOAT_PILL_ADMIN_MIC_ID: u32 = 104;
const FLOAT_PILL_CLIPBOARD_ID: u32 = 105;
const FLOAT_PILL_FILES_ID: u32 = 106;
const ADMIN_AUDIO: u16 = 1 << 14;
const ADMIN_MIC: u16 = 1 << 15;

/// Opacity for the collapsed floating toggle icon (75 %).
const FLOAT_ICON_ALPHA: u8 = 191;
/// Opacity for the expanded frosted pill dock (~91%).
const FLOAT_DOCK_ALPHA: u8 = 232;
/// Window class for the layered floating dock.
const FLOAT_CLASS_NAME: &str = "DeskOmegaFloatDock";

/// Compact radial fan, following the supplied frontend reference. Four
/// controller actions sit above the center icon and two user actions below.
const FLOAT_ICON_SIZE: i32 = 52;
const FLOAT_PILL_W: i32 = 106;
const FLOAT_PILL_H: i32 = 34;
const FLOAT_GAP: i32 = 8;
const FLOAT_MARGIN: i32 = 6;
const FLOAT_DOCK_W: i32 = FLOAT_PILL_W * 4 + FLOAT_GAP * 3 + FLOAT_MARGIN * 2;
const FLOAT_DOCK_H: i32 = 198;
const FLOAT_DOCK_ICON_CX: i32 = FLOAT_DOCK_W / 2;
const FLOAT_DOCK_ICON_CY: i32 = 98;
/// Magenta color key painted behind the icon/pills; those pixels are made
/// fully transparent by `LWA_COLORKEY` so only the rounded shapes show.
const FLOAT_COLOR_KEY: u32 = 0x00FF_00FF;
/// `COLORREF` helper: `RGB(r, g, b)` is stored as `0x00BBGGRR`.
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}
const DOCK_ICON_BG: u32 = rgb(30, 32, 44);
const DOCK_ICON_RING: u32 = rgb(202, 207, 212);
const DOCK_PILL_IDLE: u32 = rgb(248, 249, 250);
const DOCK_PILL_HOVER: u32 = rgb(232, 235, 238);
const DOCK_PILL_ON: u32 = rgb(43, 100, 235);
const DOCK_PILL_ON_HOVER: u32 = rgb(31, 83, 211);
const DOCK_PILL_BORDER: u32 = rgb(210, 214, 218);
const DOCK_PILL_ON_BORDER: u32 = rgb(27, 78, 194);
const DOCK_TEXT: u32 = rgb(34, 38, 42);
const DOCK_TEXT_ON: u32 = rgb(250, 251, 252);
const FLOAT_ANIMATION_TIMER: usize = 2;

static FEATURE_ALLOWED: AtomicU16 = AtomicU16::new(0);
static FEATURE_ACTIVE: AtomicU16 = AtomicU16::new(0);
/// Viewer-local checkbox preference (survives a temporary host permission
/// disable so re-enabling resumes automatically without reconnecting).
static FEATURE_DESIRED: AtomicU16 = AtomicU16::new(0);
/// User-side incoming Audio/Mic state requested by the viewer.
static MEDIA_STATE_REQUESTED: AtomicU16 = AtomicU16::new(0);
/// Outbound one-way MediaState channel (viewer -> agent activation).
static MEDIA_STATE_TX: OnceLock<Mutex<Option<tokio::sync::mpsc::UnboundedSender<Message>>>> =
    OnceLock::new();
/// HWND of the layered floating dock (icon + expanding pill buttons).
static FLOAT_DOCK_HWND: AtomicIsize = AtomicIsize::new(0);
/// Owner/main viewer window the dock belongs to.
static FLOAT_DOCK_MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
/// Whether the pill buttons are currently expanded around the icon.
static FLOAT_DOCK_EXPANDED: AtomicBool = AtomicBool::new(false);
/// Drag state for the floating dock icon.
static FLOAT_DOCK_DRAGGING: AtomicBool = AtomicBool::new(false);
static FLOAT_DOCK_DRAG_MOVED: AtomicBool = AtomicBool::new(false);
/// Grab offset (cursor minus window origin) at drag start (packed x|y).
static FLOAT_DOCK_DRAG_OFFSET: AtomicU64 = AtomicU64::new(0);
/// Screen cursor position at press, used to distinguish click from drag.
static FLOAT_DOCK_PRESS_POS: AtomicU64 = AtomicU64::new(0);
/// Currently hovered control index (-1 none, 0 icon, 1..4 pills).
static FLOAT_DOCK_HOVER: AtomicIsize = AtomicIsize::new(-1);
static FLOAT_DOCK_PROGRESS: AtomicU16 = AtomicU16::new(0);
/// Lazily-created, independently buffered receiver for host audio streams.
static AUDIO_RECEIVER: OnceLock<Mutex<Option<audio::AudioReceiver>>> = OnceLock::new();
/// Mic worker guard (set when Mic toggle is turned ON).
static MIC_GUARD: OnceLock<Mutex<[Option<MicGuard>; 2]>> = OnceLock::new();
/// Stored QUIC connection for lazy mic/audio startup.
static AUDIO_CONN: OnceLock<Mutex<Option<quinn::Connection>>> = OnceLock::new();
/// Stored session epoch for lazy mic/audio startup.
static AUDIO_EPOCH: OnceLock<Mutex<u64>> = OnceLock::new();
/// Stored session grant for lazy mic/audio startup.
static AUDIO_GRANT: OnceLock<Mutex<Option<SessionGrant>>> = OnceLock::new();
static FILE_SEND_TX: OnceLock<Mutex<Option<tokio::sync::mpsc::UnboundedSender<PathBuf>>>> =
    OnceLock::new();

fn audio_conn_slot() -> MutexGuard<'static, Option<quinn::Connection>> {
    AUDIO_CONN
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn audio_epoch_slot() -> MutexGuard<'static, u64> {
    AUDIO_EPOCH
        .get_or_init(|| Mutex::new(0))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn audio_grant_slot() -> MutexGuard<'static, Option<SessionGrant>> {
    AUDIO_GRANT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn audio_receiver_slot() -> MutexGuard<'static, Option<audio::AudioReceiver>> {
    AUDIO_RECEIVER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn mic_guard_slot() -> MutexGuard<'static, [Option<MicGuard>; 2]> {
    MIC_GUARD
        .get_or_init(|| Mutex::new([None, None]))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Host/grant revoked Audio/Mic mid-session: stop workers immediately, turn
/// the viewer toggles off, and tell the agent to stop streaming/capturing.
fn revoke_media_features() {
    let audio_bits = Permissions::AUDIO | Permissions::MIC | ADMIN_AUDIO | ADMIN_MIC;
    FEATURE_DESIRED.fetch_and(!audio_bits, Ordering::SeqCst);
    FEATURE_ACTIVE.fetch_and(!audio_bits, Ordering::SeqCst);
    stop_audio_playback();
    stop_mic_capture(0);
    stop_mic_capture(1);
    send_media_state_from_flags();
    invalidate_float_dock();
}

/// Clear all audio-session state when the viewer session ends so a reconnect
/// starts clean (Audio/Mic default OFF, no stale grant/epoch/connection).
fn clear_audio_session_state() {
    FEATURE_ACTIVE.store(0, Ordering::SeqCst);
    FEATURE_ALLOWED.store(0, Ordering::SeqCst);
    FEATURE_DESIRED.fetch_and(
        !(Permissions::AUDIO | Permissions::MIC | ADMIN_AUDIO | ADMIN_MIC),
        Ordering::SeqCst,
    );
    stop_audio_playback();
    stop_mic_capture(0);
    stop_mic_capture(1);
    *audio_conn_slot() = None;
    *audio_epoch_slot() = 0;
    *audio_grant_slot() = None;
    MEDIA_STATE_REQUESTED.store(0, Ordering::SeqCst);
    invalidate_float_dock();
}

struct VideoInfo {
    codec: String,
    width: u32,
    height: u32,
    fps: u16,
}

#[derive(Clone)]
struct FrameBuf {
    width: u32,
    height: u32,
    bgra: Arc<Vec<u8>>,
}

#[derive(Default)]
struct RenderState {
    active: bool,
    hwnd: Hwnd,
    frame: Option<FrameBuf>,
    generation: u64,
    painted_generation: u64,
    painted_frames: u64,
    decoded_frames: u64,
    replaced_frames: u64,
    target_frames: Option<u64>,
    bmp_path: Option<PathBuf>,
    exit_code: i32,
    failed: bool,
    completed: bool,
    error: Option<String>,
    server_device_id: Option<String>,
    video: Option<VideoInfo>,
}

static RENDER: OnceLock<Mutex<RenderState>> = OnceLock::new();
/// Keep the UI message queue bounded when video arrives faster than painting.
static FRAME_NOTIFY_PENDING: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
struct Backbuffer {
    dc: usize,
    bitmap: usize,
    previous_bitmap: usize,
    width: i32,
    height: i32,
}

impl Backbuffer {
    unsafe fn ensure(&mut self, reference: Hdc, width: i32, height: i32) -> Hdc {
        if self.dc != 0 && self.width == width && self.height == height {
            return self.dc as Hdc;
        }
        self.release();
        let dc = CreateCompatibleDC(reference);
        if dc.is_null() {
            return core::ptr::null_mut();
        }
        let bitmap = CreateCompatibleBitmap(reference, width, height);
        if bitmap.is_null() {
            DeleteDC(dc);
            return core::ptr::null_mut();
        }
        let previous = SelectObject(dc, bitmap);
        if previous.is_null() || previous as isize == -1 {
            DeleteObject(bitmap);
            DeleteDC(dc);
            return core::ptr::null_mut();
        }
        self.dc = dc as usize;
        self.bitmap = bitmap as usize;
        self.previous_bitmap = previous as usize;
        self.width = width;
        self.height = height;
        dc
    }

    unsafe fn release(&mut self) {
        if self.dc != 0 {
            let dc = self.dc as Hdc;
            if self.previous_bitmap != 0 {
                SelectObject(dc, self.previous_bitmap as *mut c_void);
            }
            if self.bitmap != 0 {
                DeleteObject(self.bitmap as *mut c_void);
            }
            DeleteDC(dc);
        }
        *self = Self::default();
    }
}

static BACKBUFFER: OnceLock<Mutex<Backbuffer>> = OnceLock::new();

fn render_state() -> MutexGuard<'static, RenderState> {
    RENDER
        .get_or_init(|| Mutex::new(RenderState::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn render_active() -> bool {
    RENDER
        .get()
        .map(|m| m.lock().map(|s| s.active).unwrap_or(false))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Viewer-side input capture (grant-gated, opt-in with --control)
// ---------------------------------------------------------------------------

/// Bit values match `protocol::Permissions::KEYBOARD_INPUT` / `MOUSE_INPUT`.
const INPUT_CAP_KEYBOARD: u16 = 1 << 1;
const INPUT_CAP_MOUSE: u16 = 1 << 2;

/// Capabilities the viewer is currently allowed to send, derived from the
/// agent-issued grant and updated by `PermissionUpdate` (0 = input disabled).
static INPUT_ALLOWED: AtomicU16 = AtomicU16::new(0);
/// Monotonic sequence shared by every input message in this viewer session.
static INPUT_SEQ: AtomicU64 = AtomicU64::new(1);
static INPUT_TX: OnceLock<Mutex<Option<Arc<InputQueue>>>> = OnceLock::new();
static HELD_KEYS: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();

/// Bounded-latency input queue shared between the window procedure and the
/// async input sender task.
///
/// Mouse moves are high-frequency and only the latest position matters, so a
/// pending move at the back of the queue is replaced by newer moves instead of
/// forming an unbounded backlog. Every replacement carries a newer sequence
/// number, so the agent's strict sequence check still sees strictly increasing
/// values. Keyboard, button, wheel and focus-release messages are never
/// coalesced or dropped and retain their order relative to moves.
struct InputQueue {
    queue: Mutex<VecDeque<Message>>,
    notify: tokio::sync::Notify,
}

impl InputQueue {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn push(&self, msg: Message) {
        {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(msg, Message::MouseMove { .. }) {
                if let Some(back) = queue.back_mut() {
                    if matches!(back, Message::MouseMove { .. }) {
                        *back = msg;
                        drop(queue);
                        self.notify.notify_one();
                        return;
                    }
                }
            }
            queue.push_back(msg);
        }
        self.notify.notify_one();
    }

    fn take_pending_mouse_move(&self) -> Option<Message> {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut latest = None;
        while matches!(queue.front(), Some(Message::MouseMove { .. })) {
            latest = queue.pop_front();
        }
        latest
    }

    async fn recv(&self) -> Option<Message> {
        loop {
            {
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(msg) = queue.pop_front() {
                    return Some(msg);
                }
            }
            self.notify.notified().await;
        }
    }
}

fn held_keys() -> MutexGuard<'static, BTreeSet<u16>> {
    HELD_KEYS
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn next_input_seq() -> u64 {
    INPUT_SEQ.fetch_add(1, Ordering::SeqCst)
}

fn input_tx_slot() -> MutexGuard<'static, Option<Arc<InputQueue>>> {
    INPUT_TX
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn file_send_slot() -> MutexGuard<'static, Option<tokio::sync::mpsc::UnboundedSender<PathBuf>>> {
    FILE_SEND_TX
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn media_state_slot() -> MutexGuard<'static, Option<tokio::sync::mpsc::UnboundedSender<Message>>> {
    MEDIA_STATE_TX
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn invalidate_float_dock() {
    let dock = FLOAT_DOCK_HWND.load(Ordering::SeqCst);
    if dock != 0 {
        unsafe {
            InvalidateRect(dock as *mut c_void, core::ptr::null(), 0);
        }
    }
}

/// Tell the agent which audio planes are currently active. Audio/Mic OFF
/// means the agent must not capture, play back, or transmit any audio data.
fn send_media_state_from_flags() {
    let active = FEATURE_ACTIVE.load(Ordering::SeqCst);
    let user_audio = active & Permissions::AUDIO != 0;
    let user_mic = active & Permissions::MIC != 0;
    let admin_audio = active & ADMIN_AUDIO != 0;
    let admin_mic = active & ADMIN_MIC != 0;
    let bits = (if user_audio { Permissions::AUDIO } else { 0 })
        | (if user_mic { Permissions::MIC } else { 0 });
    MEDIA_STATE_REQUESTED.store(bits, Ordering::SeqCst);
    if let Some(tx) = media_state_slot().as_ref() {
        let _ = tx.send(Message::MediaState {
            user_audio,
            user_mic,
            admin_audio,
            admin_mic,
        });
    }
}

fn feature_enabled(bit: u16) -> bool {
    FEATURE_ACTIVE.load(Ordering::SeqCst) & bit != 0
}

/// Recompute active features from the host-allowed mask and the viewer's
/// desired mask. Audio/Mic worker transitions are applied lazily here, and
/// the resulting media state is sent to the agent (both OFF by default).
fn recompute_features() {
    const MANAGED: u16 = Permissions::CLIPBOARD
        | Permissions::FILE_TRANSFER
        | Permissions::AUDIO
        | Permissions::MIC
        | ADMIN_AUDIO
        | ADMIN_MIC;
    let allowed = FEATURE_ALLOWED.load(Ordering::SeqCst);
    let desired = FEATURE_DESIRED.load(Ordering::SeqCst);
    let mut active = desired & allowed & MANAGED;
    let prev = FEATURE_ACTIVE.swap(active, Ordering::SeqCst);

    let playback_bits = Permissions::AUDIO | Permissions::MIC;
    let playback_was = prev & playback_bits != 0;
    let playback_now = active & playback_bits != 0;
    for (index, bit) in [(0, Permissions::AUDIO), (1, Permissions::MIC)] {
        if prev & bit != 0 && active & bit == 0 {
            if let Some(receiver) = audio_receiver_slot().as_mut() {
                receiver.reset_stream(index);
            }
        }
    }
    if playback_now && !playback_was {
        if !start_audio_playback() {
            FEATURE_DESIRED.fetch_and(!playback_bits, Ordering::SeqCst);
            active &= !playback_bits;
        }
    } else if !playback_now && playback_was {
        stop_audio_playback();
    }

    for (bit, stream, microphone, capability) in [
        (ADMIN_AUDIO, 0, false, Capability::Audio),
        (ADMIN_MIC, 1, true, Capability::Mic),
    ] {
        let was = prev & bit != 0;
        let now = active & bit != 0;
        if now && !was {
            if !start_mic_capture(stream, microphone, capability) {
                FEATURE_DESIRED.fetch_and(!bit, Ordering::SeqCst);
                active &= !bit;
            }
        } else if !now && was {
            stop_mic_capture(stream);
        }
    }

    FEATURE_ACTIVE.store(active, Ordering::SeqCst);
    send_media_state_from_flags();
    invalidate_float_dock();
}

fn update_feature_controls(_hwnd: Hwnd, permissions: u16) {
    let mut allowed = permissions;
    if permissions & Permissions::AUDIO != 0 {
        allowed |= ADMIN_AUDIO;
    }
    if permissions & Permissions::MIC != 0 {
        allowed |= ADMIN_MIC;
    }
    FEATURE_ALLOWED.store(allowed, Ordering::SeqCst);
    recompute_features();
}

fn set_feature_toggle(bit: u16, enabled: bool, label: &str) {
    if enabled && FEATURE_ALLOWED.load(Ordering::SeqCst) & bit == 0 {
        eprintln!("[viewer] session feature {label} is not permitted by the host");
        invalidate_float_dock();
        return;
    }
    if enabled {
        // The output loopback endpoint also hears remote audio played here.
        // Keep system audio one-way at a time to prevent a captured echo.
        let opposite = if bit == ADMIN_AUDIO {
            Permissions::AUDIO
        } else if bit == Permissions::AUDIO {
            ADMIN_AUDIO
        } else {
            0
        };
        if opposite != 0 {
            FEATURE_DESIRED.fetch_and(!opposite, Ordering::SeqCst);
        }
        FEATURE_DESIRED.fetch_or(bit, Ordering::SeqCst);
    } else {
        FEATURE_DESIRED.fetch_and(!bit, Ordering::SeqCst);
    }
    recompute_features();
    let active = FEATURE_ACTIVE.load(Ordering::SeqCst) & bit != 0;
    eprintln!(
        "[viewer] session feature {label} {}",
        if active { "enabled" } else { "disabled" }
    );
}

fn handle_feature_toggle(_hwnd: Hwnd, command_id: u32, _control: Hwnd) {
    let (bit, label) = match command_id {
        FLOAT_PILL_USER_AUDIO_ID => (Permissions::AUDIO, "user audio"),
        FLOAT_PILL_USER_MIC_ID => (Permissions::MIC, "user mic"),
        FLOAT_PILL_ADMIN_AUDIO_ID => (ADMIN_AUDIO, "controller audio"),
        FLOAT_PILL_ADMIN_MIC_ID => (ADMIN_MIC, "controller mic"),
        FLOAT_PILL_CLIPBOARD_ID => (Permissions::CLIPBOARD, "clipboard"),
        FLOAT_PILL_FILES_ID => (Permissions::FILE_TRANSFER, "file transfer"),
        _ => return,
    };
    let on = FEATURE_ACTIVE.load(Ordering::SeqCst) & bit != 0;
    set_feature_toggle(bit, !on, label);
}

/// True when the active session grant currently permits `capability`.
fn grant_allows(capability: Capability) -> bool {
    let epoch = *audio_epoch_slot();
    audio_grant_slot()
        .as_ref()
        .map(|g| g.require(unix_ms(), epoch, capability).is_ok())
        .unwrap_or(false)
}

/// Lazily create audio playout + player when the Audio toggle is turned ON.
/// Returns `true` when playback is active (or was already running).
fn start_audio_playback() -> bool {
    let active = FEATURE_ACTIVE.load(Ordering::SeqCst);
    let user_audio = active & Permissions::AUDIO != 0;
    let user_mic = active & Permissions::MIC != 0;
    if (user_audio && !grant_allows(Capability::Audio))
        || (user_mic && !grant_allows(Capability::Mic))
    {
        eprintln!("[viewer] audio playback: host grant does not permit the selected user stream");
        return false;
    }
    if audio_receiver_slot().is_some() {
        return true; // already running
    }
    let mut receiver = match audio::AudioReceiver::new() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[viewer] audio receiver unavailable: {e}");
            return false;
        }
    };
    if let Err(e) = receiver.ensure_playback() {
        eprintln!("[viewer] audio playback unavailable: {e}");
        return false;
    }
    *audio_receiver_slot() = Some(receiver);
    eprintln!("[viewer] audio playback enabled");
    true
}

/// Stop audio playback and release resources when the Audio toggle is OFF.
fn stop_audio_playback() {
    if let Some(mut receiver) = audio_receiver_slot().take() {
        receiver.stop_playback();
    }
    eprintln!("[viewer] audio playback disabled");
}

/// Returns true if an audio playout has been lazily created (Audio toggle ON).
fn audio_has_playout_static() -> bool {
    audio_receiver_slot().is_some()
}

/// Lazily spawn mic capture worker when the Mic toggle is turned ON.
/// Returns `true` when the worker is running (or was already running).
fn start_mic_capture(stream: usize, microphone: bool, capability: Capability) -> bool {
    if !grant_allows(capability) {
        eprintln!("[viewer] controller capture: host grant does not permit the selected stream");
        return false;
    }
    if mic_guard_slot()[stream].is_some() {
        return true; // already running
    }
    let conn = match audio_conn_slot().clone() {
        Some(c) => c,
        None => {
            eprintln!("[viewer] controller capture: no connection available");
            return false;
        }
    };
    let epoch = *audio_epoch_slot();
    let grant = match audio_grant_slot().clone() {
        Some(g) => g,
        None => {
            eprintln!("[viewer] controller capture: no grant available");
            return false;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mic_stop = stop.clone();
    let mic_grant = grant.clone();
    match std::thread::Builder::new()
        .name(
            if microphone {
                "viewer-mic"
            } else {
                "viewer-loopback"
            }
            .into(),
        )
        .spawn(move || run_viewer_mic_worker(conn, epoch, mic_grant, mic_stop, stream, microphone))
    {
        Ok(handle) => {
            let guard = MicGuard {
                stop,
                handle: Some(handle),
            };
            mic_guard_slot()[stream] = Some(guard);
            eprintln!("[viewer] controller capture enabled (stream={stream})");
            true
        }
        Err(e) => {
            eprintln!("[viewer] mic worker failed to start: {e}");
            false
        }
    }
}

/// Stop mic capture when the Mic toggle is turned OFF.
fn stop_mic_capture(stream: usize) {
    if let Some(g) = mic_guard_slot()[stream].take() {
        drop(g); // MicGuard::Drop sets stop flag and joins thread
    }
    eprintln!("[viewer] mic capture disabled");
}

/// Pack two `i32` screen/client coordinates into one atomic `u64`.
fn pack_point(x: i32, y: i32) -> u64 {
    ((x as u32 as u64) << 32) | (y as u32 as u64)
}

fn unpack_point(packed: u64) -> (i32, i32) {
    ((packed >> 32) as u32 as i32, packed as u32 as i32)
}

/// Creates the layered floating dock with frosted appearance.
/// Called once during viewer initialization.
fn create_float_dock(hwnd: Hwnd) -> Hwnd {
    // Register the dock window class once.
    let class_wide = FLOAT_CLASS_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    unsafe {
        let wc = WndClassExW {
            cbSize: core::mem::size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(float_dock_wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: GetModuleHandleW(core::ptr::null()),
            hIcon: core::ptr::null_mut(),
            hCursor: LoadCursorW(core::ptr::null_mut(), IDC_ARROW),
            hbrBackground: core::ptr::null_mut(),
            lpszMenuName: core::ptr::null(),
            lpszClassName: class_wide.as_ptr(),
            hIconSm: core::ptr::null_mut(),
        };
        let _ = RegisterClassExW(&wc);
    }

    // Position near the owner's top-right corner, keeping the whole expanded
    // dock (pills included) on screen so pills are never clipped.
    let (mut x, mut y) = (0i32, 0i32);
    unsafe {
        let mut owner_rect = WinRect::zeroed();
        if GetWindowRect(hwnd as *mut c_void, &mut owner_rect) != 0 {
            x = owner_rect.right - FLOAT_DOCK_W - 12;
            y = owner_rect.top + 12;
        }
        let screen_w = GetSystemMetrics(0);
        let screen_h = GetSystemMetrics(1);
        if screen_w > 0 {
            x = x.clamp(0, (screen_w - FLOAT_DOCK_W).max(0));
        }
        if screen_h > 0 {
            y = y.clamp(0, (screen_h - FLOAT_DOCK_H).max(0));
        }
    }

    let dock_hwnd = unsafe {
        let title = "".encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        CreateWindowExW(
            (WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE) as u32,
            class_wide.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            x,
            y,
            FLOAT_DOCK_W,
            FLOAT_DOCK_H,
            hwnd as *mut c_void,
            core::ptr::null_mut(),
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        ) as Hwnd
    };
    if dock_hwnd == 0 {
        eprintln!("[viewer] failed to create floating dock window");
        return 0;
    }

    // Collapsed state: only the icon circle is painted (75% opacity); the
    // rest of the window is color-keyed fully transparent.
    unsafe {
        SetLayeredWindowAttributes(
            dock_hwnd as *mut c_void,
            FLOAT_COLOR_KEY,
            FLOAT_ICON_ALPHA,
            LWA_COLORKEY | LWA_ALPHA,
        );
    }

    // Store the dock HWND and remember main window.
    FLOAT_DOCK_HWND.store(dock_hwnd as isize, Ordering::SeqCst);
    FLOAT_DOCK_MAIN_HWND.store(hwnd, Ordering::SeqCst);

    dock_hwnd
}

/// Floating dock window procedure: custom GDI painting of the icon + pills,
/// hit-testing, drag, hover, and pill toggle clicks.
unsafe extern "system" fn float_dock_wndproc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    match msg {
        WM_PAINT => {
            paint_float_dock(hwnd);
            0
        }
        WM_ERASEBKGND => 1, // suppress background erase for smooth layering
        WM_MOUSEACTIVATE => MA_NOACTIVATE as Lresult,
        WM_NCHITTEST => {
            // Only painted shapes are interactive; transparent pixels pass
            // clicks straight through to whatever is underneath.
            let mut pt = Point { x: 0, y: 0 };
            let _ = GetCursorPos(core::ptr::addr_of_mut!(pt));
            let _ = ScreenToClient(hwnd as *mut c_void, core::ptr::addr_of_mut!(pt));
            if hit_test_dock(pt.x, pt.y) >= 0 {
                HTCLIENT as Lresult
            } else {
                HTTRANSPARENT
            }
        }
        WM_MOUSEMOVE => {
            let mut screen = Point { x: 0, y: 0 };
            let _ = GetCursorPos(core::ptr::addr_of_mut!(screen));
            let mut client = screen;
            let _ = ScreenToClient(hwnd as *mut c_void, core::ptr::addr_of_mut!(client));
            let hovered = hit_test_dock(client.x, client.y);
            let prev = FLOAT_DOCK_HOVER.swap(hovered, Ordering::SeqCst);
            if prev != hovered {
                InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
            }
            if FLOAT_DOCK_DRAGGING.load(Ordering::SeqCst) {
                let (px, py) = unpack_point(FLOAT_DOCK_PRESS_POS.load(Ordering::SeqCst));
                if !FLOAT_DOCK_DRAG_MOVED.load(Ordering::SeqCst) {
                    let dx = screen.x - px;
                    let dy = screen.y - py;
                    if dx * dx + dy * dy < 16 {
                        return 0; // still within click jitter threshold
                    }
                    FLOAT_DOCK_DRAG_MOVED.store(true, Ordering::SeqCst);
                }
                let (ox, oy) = unpack_point(FLOAT_DOCK_DRAG_OFFSET.load(Ordering::SeqCst));
                let mut nx = screen.x - ox;
                let mut ny = screen.y - oy;
                let owner = FLOAT_DOCK_MAIN_HWND.load(Ordering::SeqCst);
                if owner != 0 {
                    let mut bounds = WinRect::zeroed();
                    if GetWindowRect(owner as *mut c_void, &mut bounds) != 0 {
                        nx = nx.clamp(bounds.left, (bounds.right - FLOAT_DOCK_W).max(bounds.left));
                        ny = ny.clamp(bounds.top, (bounds.bottom - FLOAT_DOCK_H).max(bounds.top));
                    }
                }
                SetWindowPos(
                    hwnd as *mut c_void,
                    core::ptr::null_mut(),
                    nx,
                    ny,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            0
        }
        WM_LBUTTONDOWN => {
            let mut screen = Point { x: 0, y: 0 };
            let _ = GetCursorPos(core::ptr::addr_of_mut!(screen));
            let mut client = screen;
            let _ = ScreenToClient(hwnd as *mut c_void, core::ptr::addr_of_mut!(client));
            let hit = hit_test_dock(client.x, client.y);
            match hit {
                0 => {
                    // Icon press: defer expand/collapse to button-up so a
                    // press-and-move drags the dock without toggling it.
                    let mut wr = WinRect::zeroed();
                    let _ = GetWindowRect(hwnd as *mut c_void, &mut wr);
                    FLOAT_DOCK_DRAG_OFFSET.store(
                        pack_point(screen.x - wr.left, screen.y - wr.top),
                        Ordering::SeqCst,
                    );
                    FLOAT_DOCK_PRESS_POS.store(pack_point(screen.x, screen.y), Ordering::SeqCst);
                    FLOAT_DOCK_DRAG_MOVED.store(false, Ordering::SeqCst);
                    FLOAT_DOCK_DRAGGING.store(true, Ordering::SeqCst);
                    let _ = SetCapture(hwnd as *mut c_void);
                }
                1..=6 => {
                    // Pill clicked: toggle the corresponding feature.
                    let (bit, label) = match hit {
                        1 => (ADMIN_AUDIO, "controller audio"),
                        2 => (ADMIN_MIC, "controller mic"),
                        3 => (Permissions::CLIPBOARD, "clipboard"),
                        4 => (Permissions::FILE_TRANSFER, "file transfer"),
                        5 => (Permissions::AUDIO, "user audio"),
                        6 => (Permissions::MIC, "user mic"),
                        _ => (0, ""),
                    };
                    if bit != 0 {
                        let on = FEATURE_ACTIVE.load(Ordering::SeqCst) & bit != 0;
                        set_feature_toggle(bit, !on, label);
                    }
                }
                _ => {}
            }
            0
        }
        WM_LBUTTONUP => {
            if FLOAT_DOCK_DRAGGING.swap(false, Ordering::SeqCst) {
                let moved = FLOAT_DOCK_DRAG_MOVED.load(Ordering::SeqCst);
                let _ = ReleaseCapture();
                if !moved {
                    // Plain click on the icon: expand/collapse the pill dock.
                    let expanded = !FLOAT_DOCK_EXPANDED.load(Ordering::SeqCst);
                    FLOAT_DOCK_EXPANDED.store(expanded, Ordering::SeqCst);
                    let _ = SetTimer(hwnd as *mut c_void, FLOAT_ANIMATION_TIMER, 15, None);
                    FLOAT_DOCK_HOVER.store(-1, Ordering::SeqCst);
                    InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
                }
            }
            0
        }
        WM_TIMER if wparam == FLOAT_ANIMATION_TIMER => {
            let target = if FLOAT_DOCK_EXPANDED.load(Ordering::SeqCst) {
                10
            } else {
                0
            };
            let current = FLOAT_DOCK_PROGRESS.load(Ordering::SeqCst);
            let next = if current < target {
                current + 1
            } else {
                current.saturating_sub(1)
            };
            FLOAT_DOCK_PROGRESS.store(next, Ordering::SeqCst);
            let alpha = FLOAT_ICON_ALPHA as u16
                + ((FLOAT_DOCK_ALPHA - FLOAT_ICON_ALPHA) as u16 * next / 10);
            SetLayeredWindowAttributes(
                hwnd as *mut c_void,
                FLOAT_COLOR_KEY,
                alpha as u8,
                LWA_COLORKEY | LWA_ALPHA,
            );
            InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
            if next == target {
                KillTimer(hwnd as *mut c_void, FLOAT_ANIMATION_TIMER);
            }
            0
        }
        WM_CAPTURECHANGED => {
            FLOAT_DOCK_DRAGGING.store(false, Ordering::SeqCst);
            0
        }
        WM_DESTROY => {
            FLOAT_DOCK_HWND.store(0, Ordering::SeqCst);
            0
        }
        _ => DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam),
    }
}

/// Pill rectangles shared by painting and hit-testing; the icon separates the
/// user controls from the controller controls.
fn dock_pill_rects() -> [(i32, i32, i32, i32); 6] {
    let top = 24;
    let bottom = 142;
    let center_x = FLOAT_DOCK_W / 2;
    let first_top = FLOAT_MARGIN;
    let first_user = center_x - FLOAT_PILL_W - FLOAT_GAP / 2;
    [
        (first_top, top, FLOAT_PILL_W, FLOAT_PILL_H),
        (
            first_top + FLOAT_PILL_W + FLOAT_GAP,
            top,
            FLOAT_PILL_W,
            FLOAT_PILL_H,
        ),
        (
            first_top + (FLOAT_PILL_W + FLOAT_GAP) * 2,
            top,
            FLOAT_PILL_W,
            FLOAT_PILL_H,
        ),
        (
            first_top + (FLOAT_PILL_W + FLOAT_GAP) * 3,
            top,
            FLOAT_PILL_W,
            FLOAT_PILL_H,
        ),
        (first_user, bottom, FLOAT_PILL_W, FLOAT_PILL_H),
        (
            first_user + FLOAT_PILL_W + FLOAT_GAP,
            bottom,
            FLOAT_PILL_W,
            FLOAT_PILL_H,
        ),
    ]
}

const DOCK_PILLS: [(u32, u16, &str); 6] = [
    (FLOAT_PILL_ADMIN_AUDIO_ID, ADMIN_AUDIO, "Admin · Audio"),
    (FLOAT_PILL_ADMIN_MIC_ID, ADMIN_MIC, "Admin · Mic"),
    (FLOAT_PILL_CLIPBOARD_ID, Permissions::CLIPBOARD, "Clipboard"),
    (
        FLOAT_PILL_FILES_ID,
        Permissions::FILE_TRANSFER,
        "File Transfer",
    ),
    (FLOAT_PILL_USER_AUDIO_ID, Permissions::AUDIO, "User · Audio"),
    (FLOAT_PILL_USER_MIC_ID, Permissions::MIC, "User · Mic"),
];

/// Determine which control is under client coords (cx, cy):
/// 0 = icon, 1..=6 pills, -1 = none.
fn hit_test_dock(cx: i32, cy: i32) -> isize {
    // Icon is a circle centered at (ICON_CX, ICON_CY).
    let dx = cx - FLOAT_DOCK_ICON_CX;
    let dy = cy - FLOAT_DOCK_ICON_CY;
    let icon_r = FLOAT_ICON_SIZE / 2;
    if dx * dx + dy * dy <= icon_r * icon_r {
        return 0;
    }
    // Pills are only present when expanded.
    if !FLOAT_DOCK_EXPANDED.load(Ordering::SeqCst)
        || FLOAT_DOCK_PROGRESS.load(Ordering::SeqCst) < 10
    {
        return -1;
    }
    for (i, (px, py, pw, ph)) in dock_pill_rects().iter().enumerate() {
        if cx >= *px && cx < *px + pw && cy >= *py && cy < *py + ph {
            return (i + 1) as isize;
        }
    }
    -1
}

unsafe fn create_ui_font(height: i32, weight: i32) -> *mut c_void {
    let face: Vec<u16> = "Segoe UI".encode_utf16().chain(Some(0)).collect();
    CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH,
        face.as_ptr(),
    )
}

/// Paint the floating dock: frosted circular icon + rounded pill toggles.
/// The rest of the window is filled with `FLOAT_COLOR_KEY` (keyed transparent).
unsafe fn paint_float_dock(hwnd: Hwnd) {
    let mut ps = PaintStruct::zeroed();
    let hdc = BeginPaint(hwnd as *mut c_void, &mut ps);
    if hdc.is_null() {
        return;
    }

    // Fill with the color key so everything outside the shapes is transparent.
    let key_brush = CreateSolidBrush(FLOAT_COLOR_KEY);
    if !key_brush.is_null() {
        let full = WinRect {
            left: 0,
            top: 0,
            right: FLOAT_DOCK_W,
            bottom: FLOAT_DOCK_H,
        };
        FillRect(hdc, &full, key_brush);
        DeleteObject(key_brush);
    }

    let hover = FLOAT_DOCK_HOVER.load(Ordering::SeqCst);
    let ui_font = create_ui_font(-14, FW_SEMIBOLD);
    let icon_font = create_ui_font(-23, FW_SEMIBOLD);

    // Icon circle (centered in the dock).
    let icon_r = FLOAT_ICON_SIZE / 2;
    let icon_x = FLOAT_DOCK_ICON_CX - icon_r;
    let icon_y = FLOAT_DOCK_ICON_CY - icon_r;
    let icon_fill = if hover == 0 {
        DOCK_PILL_HOVER
    } else {
        DOCK_ICON_BG
    };
    let icon_pen = CreatePen(PS_SOLID, 2, DOCK_ICON_RING);
    let icon_brush = CreateSolidBrush(icon_fill);
    if !icon_pen.is_null() && !icon_brush.is_null() {
        let old_pen = SelectObject(hdc, icon_pen);
        let old_brush = SelectObject(hdc, icon_brush);
        let _ = Ellipse(
            hdc,
            icon_x,
            icon_y,
            icon_x + FLOAT_ICON_SIZE,
            icon_y + FLOAT_ICON_SIZE,
        );
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
    }
    if !icon_pen.is_null() {
        DeleteObject(icon_pen);
    }
    if !icon_brush.is_null() {
        DeleteObject(icon_brush);
    }

    // Use the supplied Ω brand mark as the center control. Clicking this
    // center target reverses the fan animation and folds every action inward.
    let old_font = if !icon_font.is_null() {
        SelectObject(hdc, icon_font)
    } else {
        core::ptr::null_mut()
    };
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, DOCK_TEXT_ON);
    let glyph: Vec<u16> = "Ω".encode_utf16().collect();
    let icon_rect = WinRect {
        left: icon_x,
        top: icon_y,
        right: icon_x + FLOAT_ICON_SIZE,
        bottom: icon_y + FLOAT_ICON_SIZE,
    };
    let _ = DrawTextW(
        hdc,
        glyph.as_ptr(),
        glyph.len() as i32,
        &icon_rect,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // Pill toggles when expanded.
    if FLOAT_DOCK_PROGRESS.load(Ordering::SeqCst) > 0 {
        if !ui_font.is_null() {
            SelectObject(hdc, ui_font);
        }
        let admin_header: Vec<u16> = "ADMIN / CONTROLLER".encode_utf16().collect();
        let admin_header_rect = WinRect {
            left: FLOAT_MARGIN,
            top: 5,
            right: FLOAT_DOCK_W - FLOAT_MARGIN,
            bottom: 20,
        };
        SetTextColor(hdc, DOCK_TEXT);
        let _ = DrawTextW(
            hdc,
            admin_header.as_ptr(),
            admin_header.len() as i32,
            &admin_header_rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        let user_header: Vec<u16> = "USER".encode_utf16().collect();
        let user_header_rect = WinRect {
            left: FLOAT_MARGIN,
            top: 179,
            right: FLOAT_DOCK_W - FLOAT_MARGIN,
            bottom: 196,
        };
        let _ = DrawTextW(
            hdc,
            user_header.as_ptr(),
            user_header.len() as i32,
            &user_header_rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        let rects = dock_pill_rects();
        let active = FEATURE_ACTIVE.load(Ordering::SeqCst);
        let progress = FLOAT_DOCK_PROGRESS.load(Ordering::SeqCst) as f32 / 10.0;
        let eased = progress * progress * (3.0 - 2.0 * progress);
        let (cx, cy) = (FLOAT_DOCK_ICON_CX, FLOAT_DOCK_ICON_CY);
        for (i, ((px, py, pw, ph), (_, bit, label))) in
            rects.iter().zip(DOCK_PILLS.iter()).enumerate()
        {
            let x = cx + ((*px - cx) as f32 * eased).round() as i32;
            let y = cy + ((*py - cy) as f32 * eased).round() as i32;
            let w = (*pw as f32 * eased).round() as i32;
            let h = (*ph as f32 * eased).round() as i32;
            if w < 3 || h < 3 {
                continue;
            }
            let on = active & *bit != 0;
            let hovered = hover == (i as isize + 1);
            let (fill, border) = match (on, hovered) {
                (true, true) => (DOCK_PILL_ON_HOVER, DOCK_PILL_ON_BORDER),
                (true, false) => (DOCK_PILL_ON, DOCK_PILL_ON_BORDER),
                (false, true) => (DOCK_PILL_HOVER, DOCK_PILL_BORDER),
                (false, false) => (DOCK_PILL_IDLE, DOCK_PILL_BORDER),
            };
            let pen = CreatePen(PS_SOLID, 1, border);
            let brush = CreateSolidBrush(fill);
            if !pen.is_null() && !brush.is_null() {
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, brush);
                let _ = RoundRect(hdc, x, y, x + w, y + h, h, h);
                SelectObject(hdc, old_p);
                SelectObject(hdc, old_b);
            }
            if !pen.is_null() {
                DeleteObject(pen);
            }
            if !brush.is_null() {
                DeleteObject(brush);
            }
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, if on { DOCK_TEXT_ON } else { DOCK_TEXT });
            let text: Vec<u16> = label.encode_utf16().collect();
            let pill_rect = WinRect {
                left: x,
                top: y,
                right: x + w,
                bottom: y + h,
            };
            let _ = DrawTextW(
                hdc,
                text.as_ptr(),
                text.len() as i32,
                &pill_rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }

    if !old_font.is_null() {
        SelectObject(hdc, old_font);
    }
    if !ui_font.is_null() {
        DeleteObject(ui_font);
    }
    if !icon_font.is_null() {
        DeleteObject(icon_font);
    }

    EndPaint(hwnd as *mut c_void, &ps);
}

fn handle_dropped_files(drop: *mut c_void) {
    unsafe {
        let count = DragQueryFileW(drop, u32::MAX, core::ptr::null_mut(), 0) as usize;
        if count > MAX_DROP_FILES {
            eprintln!("[viewer] accepting first {MAX_DROP_FILES} dropped files (limit per drop)");
        }
        for index in 0..count.min(MAX_DROP_FILES) {
            let mut buffer = vec![0u16; 32_768];
            let len = DragQueryFileW(drop, index as u32, buffer.as_mut_ptr(), buffer.len() as u32)
                as usize;
            if len > 0 && len < buffer.len() {
                enqueue_dropped_file(PathBuf::from(OsString::from_wide(&buffer[..len])));
            }
        }
        DragFinish(drop);
    }
}

fn enqueue_dropped_file(path: PathBuf) {
    if !feature_enabled(Permissions::FILE_TRANSFER) {
        eprintln!("[viewer] file drop ignored: enable File transfer in the session bar first");
        return;
    }
    if !path.is_file() {
        eprintln!("[viewer] file drop ignored: path is not a regular file");
        return;
    }
    if let Some(sender) = file_send_slot().as_ref() {
        if sender.send(path.clone()).is_ok() {
            eprintln!("[viewer] queued file transfer: {}", path.display());
        }
    }
}

fn input_allowed() -> u16 {
    INPUT_ALLOWED.load(Ordering::SeqCst)
}

fn input_set_allowed(bits: u16) {
    INPUT_ALLOWED.store(bits, Ordering::SeqCst);
}

fn clear_held_keys_local() {
    held_keys().clear();
}

/// Push an input protocol message to the dedicated input sender task.
fn push_input_message(msg: Message) {
    let guard = input_tx_slot();
    if let Some(queue) = guard.as_ref() {
        queue.push(msg);
    }
}

/// Send key-up events for every key the viewer believes is held (focus loss).
/// Only safe while the agent still grants keyboard input; otherwise keys were
/// already released on the agent side when the permission was revoked.
fn release_held_keys_to_agent() {
    let keys: Vec<u16> = held_keys().iter().copied().collect();
    if keys.is_empty() {
        return;
    }
    if input_allowed() & INPUT_CAP_KEYBOARD != 0 {
        for scan in &keys {
            push_input_message(Message::KeyEvent {
                seq: next_input_seq(),
                scan_code: *scan,
                key_down: false,
            });
        }
    }
    clear_held_keys_local();
}

/// Convert overlay client coordinates to agent desktop pixel coordinates using
/// the same aspect-preserving letterbox layout as `paint_overlay`.
fn client_to_remote(hwnd: Hwnd, cx: i32, cy: i32) -> Option<(i32, i32)> {
    let (fw, fh) = {
        let st = render_state();
        let v = st.video.as_ref()?;
        (v.width as i32, v.height as i32)
    };
    if fw <= 0 || fh <= 0 {
        return None;
    }
    let mut rc = WinRect::zeroed();
    unsafe {
        GetClientRect(hwnd as *mut c_void, &mut rc);
    }
    let cw = rc.width().max(1);
    let ch = rc.height().max(1);
    let scale = (cw as f64 / fw as f64).min(ch as f64 / fh as f64);
    let dw = ((fw as f64 * scale).round() as i32).clamp(1, cw);
    let dh = ((fh as f64 * scale).round() as i32).clamp(1, ch);
    let dx = (cw - dw) / 2;
    let dy = (ch - dh) / 2;
    let rx = (((cx - dx) as f64) * fw as f64 / dw as f64).round() as i32;
    let ry = (((cy - dy) as f64) * fh as f64 / dh as f64).round() as i32;
    Some((rx.clamp(0, fw - 1), ry.clamp(0, fh - 1)))
}

/// Handle input window messages in the overlay wndproc. Returns `Some(result)`
/// when the message was an input message (consumed), `None` otherwise.
unsafe fn handle_input_message(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Option<Lresult> {
    // Suppress DeskOmega-injected input so mutually connected viewers cannot
    // echo each other's synthetic mouse/keyboard events in a feedback loop.
    if matches!(
        msg,
        WM_MOUSEMOVE
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_RBUTTONDOWN
            | WM_RBUTTONUP
            | WM_MBUTTONDOWN
            | WM_MBUTTONUP
            | WM_MOUSEWHEEL
            | WM_KEYDOWN
            | WM_KEYUP
            | WM_SYSKEYDOWN
            | WM_SYSKEYUP
    ) && unsafe { GetMessageExtraInfo() as usize } == input::INJECTED_EXTRA_INFO
    {
        return Some(0);
    }
    let caps = input_allowed();
    match msg {
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            if caps & INPUT_CAP_KEYBOARD != 0 {
                let scan = ((lparam >> 16) & 0xFF) as u16;
                if scan != 0 {
                    held_keys().insert(scan);
                    push_input_message(Message::KeyEvent {
                        seq: next_input_seq(),
                        scan_code: scan,
                        key_down: true,
                    });
                }
            }
            Some(0)
        }
        WM_KEYUP | WM_SYSKEYUP => {
            if caps & INPUT_CAP_KEYBOARD != 0 {
                let scan = ((lparam >> 16) & 0xFF) as u16;
                if scan != 0 {
                    held_keys().remove(&scan);
                    push_input_message(Message::KeyEvent {
                        seq: next_input_seq(),
                        scan_code: scan,
                        key_down: false,
                    });
                }
            }
            Some(0)
        }
        WM_KILLFOCUS => {
            release_held_keys_to_agent();
            Some(0)
        }
        WM_MOUSEMOVE if caps & INPUT_CAP_MOUSE != 0 => {
            let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
            let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
            if let Some((x, y)) = client_to_remote(hwnd, cx, cy) {
                push_input_message(Message::MouseMove {
                    seq: next_input_seq(),
                    x,
                    y,
                });
            }
            Some(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP
            if caps & INPUT_CAP_MOUSE != 0 =>
        {
            let (button, down) = match msg {
                WM_LBUTTONDOWN => (0u8, true),
                WM_LBUTTONUP => (0u8, false),
                WM_RBUTTONDOWN => (1u8, true),
                WM_RBUTTONUP => (1u8, false),
                WM_MBUTTONDOWN => (2u8, true),
                _ => (2u8, false),
            };
            let cx = (lparam & 0xFFFF) as u16 as i16 as i32;
            let cy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
            if let Some((x, y)) = client_to_remote(hwnd, cx, cy) {
                push_input_message(Message::MouseMove {
                    seq: next_input_seq(),
                    x,
                    y,
                });
            }
            push_input_message(Message::MouseButton {
                seq: next_input_seq(),
                button,
                down,
            });
            Some(0)
        }
        WM_MOUSEWHEEL if caps & INPUT_CAP_MOUSE != 0 => {
            let delta = ((wparam >> 16) & 0xFFFF) as u16 as i16;
            push_input_message(Message::MouseWheel {
                seq: next_input_seq(),
                delta_x: 0,
                delta_y: delta,
            });
            Some(0)
        }
        _ => None,
    }
}

/// Clears viewer input state when the connected session ends.
struct InputSessionGuard;

impl InputSessionGuard {
    fn install(queue: Arc<InputQueue>) -> Self {
        *input_tx_slot() = Some(queue);
        Self
    }
}

impl Drop for InputSessionGuard {
    fn drop(&mut self) {
        input_set_allowed(0);
        clear_held_keys_local();
        *input_tx_slot() = None;
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn write_local_clipboard(text: &str) -> Result<(), String> {
    clipboard::write_clipboard_text_with_retry(text, 20, Duration::from_millis(25))
        .map_err(|e| e.to_string())
}

/// Handle dragging of the floating toggle icon and pill expand/collapse.
/// Returns `Some(result)` when the message was consumed by icon drag logic.
unsafe extern "system" fn overlay_wndproc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    if let Some(result) = handle_input_message(hwnd, msg, wparam, lparam) {
        return result;
    }
    match msg {
        WM_HOTKEY => {
            handle_hotkey(hwnd, wparam as i32);
            0
        }
        WM_SIZE => {
            // Repaint the current frame into the resized client area.
            if render_active() {
                InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
            }
            let dock = FLOAT_DOCK_HWND.load(Ordering::SeqCst);
            if dock != 0 {
                let mut owner = WinRect::zeroed();
                let mut current = WinRect::zeroed();
                if GetWindowRect(hwnd as *mut c_void, &mut owner) != 0
                    && GetWindowRect(dock as *mut c_void, &mut current) != 0
                {
                    let x = current
                        .left
                        .clamp(owner.left, (owner.right - FLOAT_DOCK_W).max(owner.left));
                    let y = current
                        .top
                        .clamp(owner.top, (owner.bottom - FLOAT_DOCK_H).max(owner.top));
                    SetWindowPos(
                        dock as *mut c_void,
                        core::ptr::null_mut(),
                        x,
                        y,
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            0
        }
        WM_COMMAND if (wparam >> 16) as u16 == BN_CLICKED => {
            handle_feature_toggle(hwnd, (wparam & 0xFFFF) as u32, lparam);
            0
        }
        WM_APP_FEATURE_CAPS => {
            update_feature_controls(hwnd, wparam as u16);
            0
        }
        WM_DROPFILES => {
            handle_dropped_files(wparam as *mut c_void);
            0
        }
        WM_GETMINMAXINFO if lparam != 0 => {
            let result = DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam);
            let info = &mut *(lparam as *mut MinMaxInfo);
            // Keep the window usable and the remote image legible.
            info.pt_min_track_size = Point { x: 640, y: 360 };
            result
        }
        WM_ERASEBKGND if render_active() => 1,
        WM_PAINT if render_active() => paint_overlay(hwnd),
        WM_APP_NEW_FRAME if render_active() => {
            FRAME_NOTIFY_PENDING.store(false, Ordering::Release);
            InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
            0
        }
        WM_TIMER if wparam == TIMER_TIMEOUT_ID && render_active() => {
            let code = {
                let mut st = render_state();
                if st.completed {
                    return 0;
                }
                st.failed = true;
                st.exit_code = 2;
                st.error = Some(format!(
                    "timed out waiting for target frames (painted={} decoded={} replaced={})",
                    st.painted_frames, st.decoded_frames, st.replaced_frames
                ));
                eprintln!("[viewer] {}", st.error.as_deref().unwrap_or("timeout"));
                KillTimer(hwnd as *mut c_void, TIMER_TIMEOUT_ID);
                st.exit_code
            };
            PostQuitMessage(code);
            0
        }
        WM_APP_FAILURE => {
            let code = {
                let st = render_state();
                st.exit_code
            };
            PostQuitMessage(code);
            0
        }
        WM_DESTROY => {
            unregister_hotkeys(hwnd, &default_hotkeys());
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam),
    }
}

/// Draw one complete frame to an off-screen compatible bitmap and blit it in a
/// single operation. This avoids exposing the black clear / partial GDI stretch
/// on screen and keeps the window thread free of the render-state mutex.
unsafe fn draw_frame_buffered(hdc: Hdc, hwnd: Hwnd, frame: &FrameBuf) {
    if frame.width == 0 || frame.height == 0 || frame.bgra.is_empty() {
        return;
    }
    let mut rc = WinRect::zeroed();
    GetClientRect(hwnd as *mut c_void, &mut rc);
    let cw = rc.width().max(1);
    let ch = rc.height().max(1);
    let fw = frame.width as i32;
    let fh = frame.height as i32;
    let scale = (cw as f64 / fw as f64).min(ch as f64 / fh as f64);
    let dw = ((fw as f64 * scale).round() as i32).clamp(1, cw);
    let dh = ((fh as f64 * scale).round() as i32).clamp(1, ch);
    let dx = (cw - dw) / 2;
    let dy = (ch - dh) / 2;
    let bmi = BitmapInfoHeader::top_down_bgra(fw, fh);

    let memory_dc = BACKBUFFER
        .get_or_init(|| Mutex::new(Backbuffer::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .ensure(hdc, cw, ch);
    let target_dc = if memory_dc.is_null() { hdc } else { memory_dc };
    PatBlt(target_dc, 0, 0, cw, ch, BLACKNESS);
    SetStretchBltMode(target_dc, HALFTONE);
    SetBrushOrgEx(target_dc, 0, 0, core::ptr::null_mut());
    StretchDIBits(
        target_dc,
        dx,
        dy,
        dw,
        dh,
        0,
        0,
        fw,
        fh,
        frame.bgra.as_ptr() as *const c_void,
        &bmi,
        DIB_RGB_COLORS,
        SRCCOPY,
    );
    if !memory_dc.is_null() {
        BitBlt(hdc, 0, 0, cw, ch, memory_dc, 0, 0, SRCCOPY);
    }
}

/// Small neutral session card keeps the live desktop readable while making
/// connection state and the viewer identity easy to recognize.
unsafe fn paint_session_hud(hdc: Hdc) {
    let rect = WinRect {
        left: 18,
        top: 16,
        right: 330,
        bottom: 70,
    };
    let pen = CreatePen(PS_SOLID, 1, rgb(215, 219, 223));
    let brush = CreateSolidBrush(rgb(249, 250, 251));
    if pen.is_null() || brush.is_null() {
        if !pen.is_null() {
            DeleteObject(pen);
        }
        if !brush.is_null() {
            DeleteObject(brush);
        }
        return;
    }
    let old_pen = SelectObject(hdc, pen);
    let old_brush = SelectObject(hdc, brush);
    let _ = RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, 14, 14);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    DeleteObject(pen);
    DeleteObject(brush);

    let status_brush = CreateSolidBrush(rgb(42, 168, 105));
    if !status_brush.is_null() {
        let old = SelectObject(hdc, status_brush);
        let _ = Ellipse(hdc, 34, 34, 44, 44);
        SelectObject(hdc, old);
        DeleteObject(status_brush);
    }
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, rgb(28, 32, 36));
    let title_font = create_ui_font(-16, FW_SEMIBOLD);
    let body_font = create_ui_font(-12, FW_NORMAL);
    let old_font = if !title_font.is_null() {
        SelectObject(hdc, title_font)
    } else {
        core::ptr::null_mut()
    };
    let title: Vec<u16> = "DeskOmega".encode_utf16().collect();
    let title_rect = WinRect {
        left: 54,
        top: 22,
        right: 184,
        bottom: 46,
    };
    let _ = DrawTextW(
        hdc,
        title.as_ptr(),
        title.len() as i32,
        &title_rect,
        DT_VCENTER | DT_SINGLELINE,
    );
    if !body_font.is_null() {
        SelectObject(hdc, body_font);
    }
    SetTextColor(hdc, rgb(95, 101, 108));
    let subtitle: Vec<u16> = "Connected · remote desktop".encode_utf16().collect();
    let subtitle_rect = WinRect {
        left: 54,
        top: 43,
        right: 310,
        bottom: 63,
    };
    let _ = DrawTextW(
        hdc,
        subtitle.as_ptr(),
        subtitle.len() as i32,
        &subtitle_rect,
        DT_VCENTER | DT_SINGLELINE,
    );
    if !old_font.is_null() {
        SelectObject(hdc, old_font);
    }
    if !body_font.is_null() {
        DeleteObject(body_font);
    }
    if !title_font.is_null() {
        DeleteObject(title_font);
    }
}

/// Paint the latest decoded frame, counting distinct painted generations for
/// automated `--frames N` runs. Frame storage is shared cheaply so painting
/// never holds the render mutex or blocks the network/decoder worker.
unsafe fn paint_overlay(hwnd: Hwnd) -> Lresult {
    let mut ps = PaintStruct::zeroed();
    let hdc = BeginPaint(hwnd as *mut c_void, &mut ps);
    if hdc.is_null() {
        return 0;
    }
    let snapshot = {
        let st = render_state();
        st.frame.clone().map(|frame| (frame, st.generation))
    };
    let mut done_code: Option<i32> = None;
    if let Some((frame, generation)) = snapshot {
        draw_frame_buffered(hdc, hwnd, &frame);
        paint_session_hud(hdc);
        let mut bmp_to_save = None;
        {
            let mut st = render_state();
            if generation != st.painted_generation {
                st.painted_generation = generation;
                st.painted_frames += 1;
                if st
                    .target_frames
                    .is_some_and(|target| st.painted_frames >= target)
                    && !st.completed
                {
                    bmp_to_save = st.bmp_path.clone().map(|path| (path, frame.clone()));
                    st.completed = true;
                    eprintln!(
                        "[viewer] painted target {} frames (decoded={} replaced={})",
                        st.painted_frames, st.decoded_frames, st.replaced_frames
                    );
                    KillTimer(hwnd as *mut c_void, TIMER_TIMEOUT_ID);
                    done_code = Some(st.exit_code);
                }
            }
        }
        if let Some((path, frame)) = bmp_to_save {
            if let Err(e) = save_bmp_bgra(&path, frame.width, frame.height, &frame.bgra) {
                let mut st = render_state();
                st.error = Some(format!("failed to write --bmp {}: {e}", path.display()));
                st.exit_code = 1;
                done_code = Some(1);
            } else {
                eprintln!(
                    "[viewer] wrote {} ({}x{} BGRA->BGR BMP)",
                    path.display(),
                    frame.width,
                    frame.height
                );
            }
        }
    }

    EndPaint(hwnd as *mut c_void, &ps);
    if let Some(code) = done_code {
        PostQuitMessage(code);
    }
    0
}

/// Write a top-down BGRA frame as an uncompressed 24-bit bottom-up BMP.
fn save_bmp_bgra(path: &Path, width: u32, height: u32, bgra: &[u8]) -> std::io::Result<()> {
    let w = width as usize;
    let h = height as usize;
    let stride = w * 4;
    if w == 0 || h == 0 || bgra.len() < stride * h {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid BGRA frame dimensions/length",
        ));
    }
    let row_bytes = w * 3;
    let row_padded = (row_bytes + 3) & !3;
    let pixel_bytes = row_padded
        .checked_mul(h)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    let file_size = 54usize
        .checked_add(pixel_bytes)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let pad = row_padded - row_bytes;
    for y in (0..h).rev() {
        let row = &bgra[y * stride..y * stride + stride];
        for px in row.as_chunks::<4>().0 {
            out.push(px[0]);
            out.push(px[1]);
            out.push(px[2]);
        }
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, out)
}

fn handle_hotkey(hwnd: Hwnd, id: i32) {
    match id {
        overlay_win32::HOTKEY_ID_OPACITY_UP => match step_opacity(hwnd, OPACITY_STEP) {
            Ok(a) => println!("[viewer] opacity -> {a}"),
            Err(e) => eprintln!("[viewer] opacity up failed: {e}"),
        },
        overlay_win32::HOTKEY_ID_OPACITY_DOWN => match step_opacity(hwnd, -OPACITY_STEP) {
            Ok(a) => println!("[viewer] opacity -> {a}"),
            Err(e) => eprintln!("[viewer] opacity down failed: {e}"),
        },
        overlay_win32::HOTKEY_ID_TOGGLE_OPACITY => {
            let current = current_opacity(hwnd).unwrap_or(PRESET_LOW);
            let next = if current == PRESET_LOW {
                PRESET_HIGH
            } else {
                PRESET_LOW
            };
            match set_opacity(hwnd, next) {
                Ok(()) => println!("[viewer] opacity preset -> {next}"),
                Err(e) => eprintln!("[viewer] opacity preset failed: {e}"),
            }
        }
        overlay_win32::HOTKEY_ID_TOGGLE_CLICK_THROUGH => {
            let current = is_click_through(hwnd).unwrap_or(false);
            match set_click_through(hwnd, !current) {
                Ok(()) => println!(
                    "[viewer] click-through {}",
                    if current { "disabled" } else { "enabled" }
                ),
                Err(e) => eprintln!("[viewer] click-through toggle failed: {e}"),
            }
        }
        overlay_win32::HOTKEY_ID_TOGGLE_VISIBILITY => match toggle_visibility(hwnd) {
            Ok(v) => println!("[viewer] overlay {}", if v { "visible" } else { "hidden" }),
            Err(e) => eprintln!("[viewer] visibility toggle failed: {e}"),
        },
        other => eprintln!("[viewer] unknown hotkey id {other}"),
    }
}

fn print_banner(hwnd: Hwnd, hotkeys_registered: bool) {
    let build = current_os_build();
    let wda = check_wda_supported();
    println!("[viewer] DeskOmega overlay host running (hwnd=0x{hwnd:X})");
    println!(
        "[viewer] Windows build: {:?} | WDA_EXCLUDEFROMCAPTURE supported: {wda} (requires >= {})",
        build, OS_BUILD_WDA_EXCLUDEFROMCAPTURE
    );
    match current_capture_affinity(hwnd) {
        Ok(a) => println!("[viewer] display affinity: 0x{a:X}"),
        Err(e) => eprintln!("[viewer] display affinity query failed: {e}"),
    }
    match current_opacity(hwnd) {
        Ok(a) => println!("[viewer] opacity: {a}/255"),
        Err(e) => eprintln!("[viewer] opacity query failed: {e}"),
    }
    println!(
        "[viewer] hotkeys {}: Ctrl+Alt+Up/Down opacity +-{}, Ctrl+Alt+O preset, Ctrl+Alt+T click-through, Ctrl+Alt+H hide/show",
        if hotkeys_registered {
            "registered"
        } else {
            "NOT registered (already in use?); controls unavailable"
        },
        OPACITY_STEP
    );
    println!("[viewer] press Ctrl+C in this console to exit");
}

/// Apply overlay styles for a viewer window. Windows intermittently refuses to
/// mark a freshly created window topmost (observed right after another overlay
/// window was destroyed). Always-on-top is cosmetic, so degrade to a normal
/// z-order window instead of aborting the whole session.
fn apply_viewer_overlay_styles(hwnd: Hwnd, config: &OverlayConfig) -> Result<(), OverlayError> {
    match apply_overlay_styles(hwnd, config) {
        Ok(()) => Ok(()),
        Err(e) if config.topmost && e.context == "verify WS_EX_TOPMOST" => {
            eprintln!(
                "[viewer] warning: window could not be kept always-on-top ({e}); continuing as a normal window"
            );
            let fallback = OverlayConfig {
                topmost: false,
                ..config.clone()
            };
            apply_overlay_styles(hwnd, &fallback)
        }
        Err(e) => Err(e),
    }
}

fn run_overlay() -> i32 {
    let _ = telemetry::init_tracing("info");
    window::register_window_class(CLASS_NAME, overlay_wndproc).expect("register window class");
    let hwnd = window::create_window(CLASS_NAME, "DeskOmega Overlay", 640, 200, true)
        .expect("create overlay window");

    let config = OverlayConfig::default();
    if let Err(e) = apply_viewer_overlay_styles(hwnd, &config) {
        eprintln!("[viewer] failed to apply overlay styles: {e}");
        window::destroy_window(hwnd);
        window::unregister_window_class(CLASS_NAME);
        return 1;
    }

    let hotkeys = default_hotkeys();
    let hotkeys_registered = match register_hotkeys(hwnd, &hotkeys) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[viewer] warning: could not register hotkeys: {e}");
            false
        }
    };

    print_banner(hwnd, hotkeys_registered);

    let quit_code = window::run_message_loop();
    unregister_hotkeys(hwnd, &hotkeys);
    window::destroy_window(hwnd);
    window::unregister_window_class(CLASS_NAME);
    quit_code
}

// ---------------------------------------------------------------------------
// Connected streaming mode
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ClientConfig {
    connect: SocketAddr,
    pin: CertPin,
    server_key: Option<[u8; 32]>,
    target_frames: Option<u64>,
    bmp: Option<PathBuf>,
    timeout_ms: u64,
    control: bool,
    input_demo: bool,
    identity_path: Option<PathBuf>,
    /// `--password-stdin`: unattended password read once from stdin, kept in
    /// zeroizing memory and never logged.
    password_stdin: bool,
    password: Option<Zeroizing<String>>,
    /// Phase 9 one-shot requests sent after the grant is received.
    clipboard: Option<String>,
    clipboard_local: bool,
    files: Vec<PathBuf>,
    chat: Vec<String>,
    /// `--chat-stdin`: read chat lines from stdin and send them interactively.
    chat_stdin: bool,
    /// Legacy `--audio-mic` flag (still accepted for CLI compatibility; Audio
    /// and Mic now start OFF and are driven by the floating toggle dock).
    #[allow(dead_code)]
    audio_mic: bool,
    /// Legacy `--no-audio` flag (still accepted; audio is OFF by default).
    #[allow(dead_code)]
    no_audio: bool,
    /// Phase 11: optional viewer-side listener for agent-initiated tunnels and
    /// the peer-side destination dialed on viewer's network.
    tunnel_listen: Option<SocketAddr>,
    tunnel_target: Option<(String, u16)>,
    tunnel_remote: bool,
    /// Destination directory for redirected virtual printer jobs.
    printer_dir: Option<PathBuf>,
    /// Continuous bidirectional clipboard synchronization (`--clipboard-sync`).
    clipboard_sync: bool,
    /// Destination directory for agent-initiated incoming files.
    receive_dir: Option<PathBuf>,
}

fn push_decoded_frame(frame: decoder::DecodedFrame) {
    let (width, height, ts) = (frame.width, frame.height, frame.timestamp_us);
    let mut st = render_state();
    if !st.active {
        return;
    }
    st.decoded_frames += 1;
    // Bounded queue depth = 1: replacing a frame that was never painted counts
    // as a stale-frame drop instead of building latency.
    if st.frame.is_some() && st.generation != st.painted_generation {
        st.replaced_frames += 1;
    }
    let n = st.decoded_frames;
    st.frame = Some(FrameBuf {
        width,
        height,
        bgra: Arc::new(frame.bgra),
    });
    st.generation += 1;
    let hwnd = st.hwnd;
    drop(st);
    if n <= 3 || n.is_multiple_of(30) {
        eprintln!("[viewer] decoded frame #{n} {width}x{height} ts_us={ts} (queue depth 1)");
    }
    if hwnd != 0 && !FRAME_NOTIFY_PENDING.swap(true, Ordering::AcqRel) {
        unsafe {
            PostMessageW(hwnd as *mut c_void, WM_APP_NEW_FRAME, 0, 0);
        }
    }
}

fn fail_render(message: String) {
    let hwnd = {
        let mut st = render_state();
        if st.completed || st.failed {
            return;
        }
        st.failed = true;
        st.exit_code = 1;
        st.error = Some(message);
        st.hwnd
    };
    if hwnd != 0 {
        unsafe {
            PostMessageW(hwnd as *mut c_void, WM_APP_FAILURE, 0, 0);
        }
    }
}

async fn send_keyframe_request(
    conn: &quinn::Connection,
    epoch: u64,
    reason: u16,
) -> Result<(), String> {
    match tokio::time::timeout(
        Duration::from_secs(2),
        request(conn, epoch, &Message::RequestKeyframe { reason }),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("RequestKeyframe failed: {e}")),
        Err(_) => Err("RequestKeyframe timed out".into()),
    }
}

fn goodbye_hint(reason: u16) -> &'static str {
    match reason {
        1 => "no grant",
        2 => "bad grant",
        3 => "permission denied",
        4 => "grant invalid",
        5 => "epoch mismatch",
        6 => "stale sequence",
        7 => "unsupported message",
        8 => "authentication failed",
        9 => "device not paired and no unattended profile configured",
        10 => "unattended authentication locked out",
        _ => "unknown reason",
    }
}

fn goodbye_reason_viewer_security(err: &security::SecurityError) -> u16 {
    match err {
        security::SecurityError::PermissionDenied(_) => 3,
        security::SecurityError::EpochMismatch { .. } => 5,
        _ => 4,
    }
}

/// Bound a `PrintJobResult.detail` string to the protocol's 1024-byte cap on a
/// UTF-8 boundary (the encoder rejects larger values outright).
fn truncated_detail(mut s: String) -> String {
    const MAX_DETAIL_LEN: usize = 1024;
    if s.len() > MAX_DETAIL_LEN {
        let mut end = MAX_DETAIL_LEN;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

struct MicGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MicGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run_viewer_mic_worker(
    conn: quinn::Connection,
    epoch: u64,
    grant: SessionGrant,
    stop: Arc<AtomicBool>,
    stream: usize,
    microphone: bool,
) {
    let mut capture = match if microphone {
        audio::WasapiCapture::new_microphone()
    } else {
        audio::WasapiCapture::new_loopback()
    } {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[viewer] audio mic unavailable: {e}");
            return;
        }
    };
    let mut encoder = match audio::AudioEncoder::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[viewer] audio mic encoder unavailable: {e}");
            return;
        }
    };
    let frame_samples = audio::AUDIO_FRAME_SAMPLES;
    let max_pending = frame_samples * 10;
    let mut pending: Vec<i16> = Vec::with_capacity(frame_samples * 2);
    let mut seq = 0u32;
    let mut sent = 0u64;
    let mut errors = 0u64;
    let started = Instant::now();
    let feature_bit = if microphone { ADMIN_MIC } else { ADMIN_AUDIO };
    let capability = if microphone {
        Capability::Mic
    } else {
        Capability::Audio
    };
    eprintln!("[viewer] controller audio capture started (stream={stream}, Opus 48kHz mono 20ms)");
    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        // This worker serves one controller-side audio plane and stays silent
        // whenever its matching pill is disabled.
        if FEATURE_ACTIVE.load(Ordering::SeqCst) & feature_bit == 0 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        if grant.require(unix_ms(), epoch, capability).is_err() {
            eprintln!("[viewer] controller audio stopped: grant no longer permits stream={stream}");
            break;
        }
        match capture.read_available() {
            Ok(samples) => pending.extend_from_slice(&samples),
            Err(e) => {
                errors += 1;
                if errors <= 3 {
                    eprintln!("[viewer] audio mic capture error: {e}");
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        }
        if pending.len() > max_pending {
            let excess = pending.len() - frame_samples * 2;
            pending.drain(..excess);
        }
        while pending.len() >= frame_samples
            && !stop.load(Ordering::Relaxed)
            && conn.close_reason().is_none()
        {
            let frame: Vec<i16> = pending.drain(..frame_samples).collect();
            let opus = match encoder.encode(&frame) {
                Ok(o) => o,
                Err(e) => {
                    errors += 1;
                    if errors <= 3 {
                        eprintln!("[viewer] audio mic encode error: {e}");
                    }
                    continue;
                }
            };
            if opus.is_empty() || opus.len() > protocol::MAX_AUDIO_PAYLOAD {
                errors += 1;
                continue;
            }
            let ts = started.elapsed().as_micros() as u64;
            match networking::send_audio_packet(&conn, epoch, stream as u8, seq, ts, &opus) {
                Ok(()) => {
                    seq = seq.wrapping_add(1);
                    sent += 1;
                }
                Err(e) => {
                    errors += 1;
                    if conn.close_reason().is_some() {
                        break;
                    }
                    if errors <= 5 {
                        eprintln!("[viewer] audio mic send error: {e}");
                    }
                }
            }
        }
        if pending.len() < frame_samples {
            std::thread::sleep(Duration::from_millis(4));
        }
    }
    eprintln!("[viewer] audio mic stopped: packets={sent} errors={errors}");
}

/// Receive the next handshake message, tolerating an initial
/// `PermissionUpdate` that the agent may send immediately after the grant on a
/// separate QUIC stream. If it arrives first, stash it so the caller can
/// intersect it with the grant once the grant is parsed.
async fn recv_handshake_message(
    conn: &quinn::Connection,
    what: &str,
    early_permissions: &mut Option<Permissions>,
) -> Result<Message, String> {
    loop {
        let (_, msg) =
            tokio::time::timeout(Duration::from_secs(10), networking::recv_message(conn))
                .await
                .map_err(|_| format!("timed out waiting for {what}"))?
                .map_err(|e| format!("{what} receive failed: {e}"))?;
        match msg {
            // The agent sends its current effective permissions immediately
            // after the grant; accept any number of early updates and keep the
            // latest state for intersection with the grant below.
            Message::PermissionUpdate { permissions, .. } => {
                *early_permissions = Some(permissions);
            }
            other => return Ok(other),
        }
    }
}

async fn run_client(
    cfg: &ClientConfig,
    hwnd: Hwnd,
    mut file_send_rx: tokio::sync::mpsc::UnboundedReceiver<PathBuf>,
    mut media_state_rx: tokio::sync::mpsc::UnboundedReceiver<Message>,
) -> Result<(), String> {
    // Persistent Ed25519 device identity, DPAPI-protected so pairing survives
    // viewer restarts. Corruption fails closed (never silently regenerated).
    let identity_path = match &cfg.identity_path {
        Some(p) => p.clone(),
        None => store::default_data_path("viewer-identity.bin")
            .map_err(|e| format!("identity path resolution failed: {e}"))?,
    };
    let (identity, identity_created) =
        store::load_or_create_identity(&identity_path).map_err(|e| {
            format!(
                "cannot load viewer identity {} (failing closed): {e}",
                identity_path.display()
            )
        })?;
    eprintln!(
        "[viewer] client device_id={} identity={} ({}) connecting to {}",
        identity.device_id(),
        if identity_created {
            "created"
        } else {
            "loaded"
        },
        identity_path.display(),
        cfg.connect
    );
    let client =
        QuicClient::bind_pinned(cfg.pin.clone()).map_err(|e| format!("client bind failed: {e}"))?;
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        client.connect(cfg.connect, "localhost"),
    )
    .await
    .map_err(|_| "QUIC connect timed out".to_string())?
    .map_err(|e| format!("QUIC connect failed: {e}"))?;
    eprintln!(
        "[viewer] connected to {} (server certificate pinned)",
        conn.remote_address()
    );

    // 1) Hello -> HelloAck
    let (_, ack) = request(
        &conn,
        0,
        &Message::Hello {
            device_id: identity.device_id(),
            versions: vec![PROTOCOL_VERSION],
        },
    )
    .await
    .map_err(|e| format!("Hello failed: {e}"))?;
    match ack {
        Message::HelloAck { accepted: true } => {}
        Message::HelloAck { accepted: false } => {
            return Err("agent rejected Hello (accepted=false)".into())
        }
        other => return Err(format!("unexpected Hello reply: {other:?}")),
    }

    // 2) AuthChallenge (agent sends on a server-initiated stream)
    let (_, challenge) =
        tokio::time::timeout(Duration::from_secs(10), networking::recv_message(&conn))
            .await
            .map_err(|_| "timed out waiting for AuthChallenge".to_string())?
            .map_err(|e| format!("AuthChallenge receive failed: {e}"))?;
    let server_nonce = match challenge {
        Message::AuthChallenge { nonce } => nonce,
        other => return Err(format!("expected AuthChallenge, got {other:?}")),
    };

    // 3) Client proof -> agent reply with server proof
    let (client_pk, client_nonce, response, signature) =
        create_client_proof(&identity, &server_nonce);
    let (_, proof_reply) = request(
        &conn,
        0,
        &Message::AuthResponse {
            response,
            signature,
        },
    )
    .await
    .map_err(|e| format!("AuthResponse failed: {e}"))?;
    let (srv_resp, srv_sig) = match proof_reply {
        Message::AuthResponse {
            response,
            signature,
        } => (response, signature),
        Message::Goodbye { reason } => {
            return Err(format!(
                "agent rejected authentication (Goodbye reason={reason})"
            ))
        }
        other => return Err(format!("expected server AuthResponse, got {other:?}")),
    };
    let server_pk = verify_server_proof(
        &server_nonce,
        &client_nonce,
        &client_pk,
        cfg.server_key.as_ref(),
        &srv_resp,
        &srv_sig,
    )
    .map_err(|e| format!("server authentication failed: {e}"))?;
    let server_device_id = security::hex_encode(&server_pk[..16]);
    eprintln!(
        "[viewer] agent authenticated: device_id={} public_key={}",
        server_device_id,
        security::hex_encode(&server_pk)
    );
    {
        let mut st = render_state();
        st.server_device_id = Some(server_device_id.clone());
    }

    // 4) Agent response: either an immediate SessionGrant (paired device) or
    //    an Argon2id PasswordChallenge (unattended login), or Goodbye (e.g.
    //    reason=9 not paired, reason=10 locked out).
    let mut early_permissions: Option<Permissions> = None;
    let first_after_auth =
        recv_handshake_message(&conn, "SessionGrant", &mut early_permissions).await?;
    let grant_msg = match first_after_auth {
        g @ Message::SessionGrant(_) => g,
        Message::PasswordChallenge {
            version,
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
        } => {
            if version != UNATTENDED_PROTOCOL_VERSION {
                return Err(format!(
                    "agent sent unsupported password challenge version {version}"
                ));
            }
            let params = Argon2Params {
                m_cost_kib,
                t_cost,
                p_cost,
            };
            params
                .validate()
                .map_err(|e| format!("agent sent invalid password challenge: {e}"))?;
            let Some(password) = cfg.password.as_ref() else {
                // No password supplied: decline cleanly instead of guessing.
                let _ = request(&conn, 0, &Message::Goodbye { reason: 0 }).await;
                return Err(
                    "agent requires unattended password authentication; supply it on stdin with --password-stdin"
                        .into(),
                );
            };
            eprintln!(
                "[viewer] agent requested unattended password (Argon2id m_cost_kib={} t_cost={} p_cost={}); deriving proof locally",
                m_cost_kib, t_cost, p_cost
            );
            let transcript = unattended::build_transcript(
                version,
                &client_nonce,
                &server_nonce,
                &client_pk,
                &params,
                &salt,
            );
            let proof = unattended::client_proof(password.as_bytes(), &params, &salt, &transcript)
                .map_err(|e| format!("password derivation failed: {e}"))?;
            let (_, reply) = request(
                &conn,
                0,
                &Message::PasswordResponse {
                    proof: proof.to_vec(),
                },
            )
            .await
            .map_err(|e| format!("PasswordResponse failed: {e}"))?;
            match reply {
                Message::Heartbeat { .. } => {}
                Message::Goodbye { reason } => {
                    return Err(format!(
                        "agent rejected unattended password (Goodbye reason={reason}: {})",
                        goodbye_hint(reason)
                    ))
                }
                other => return Err(format!("unexpected reply to PasswordResponse: {other:?}")),
            }
            eprintln!("[viewer] unattended password accepted; waiting for SessionGrant");
            let next =
                recv_handshake_message(&conn, "SessionGrant", &mut early_permissions).await?;
            match next {
                g @ Message::SessionGrant(_) => g,
                Message::Goodbye { reason } => {
                    return Err(format!(
                        "agent closed with Goodbye reason={reason}: {}",
                        goodbye_hint(reason)
                    ))
                }
                other => return Err(format!("expected SessionGrant, got {other:?}")),
            }
        }
        Message::Goodbye { reason } => {
            return Err(format!(
                "agent rejected session (Goodbye reason={reason}: {})",
                goodbye_hint(reason)
            ))
        }
        other => return Err(format!("expected SessionGrant, got {other:?}")),
    };
    let grant = SessionGrant::from_message(&grant_msg)
        .map_err(|e| format!("invalid SessionGrant from agent: {e}"))?;
    let epoch = grant.session_epoch();
    // Store conn/epoch/grant so audio/mic can be started lazily when toggles
    // are flipped ON (both start OFF by default). Re-settable slots so a
    // reconnect replaces the previous session's state cleanly.
    *audio_conn_slot() = Some(conn.clone());
    *audio_epoch_slot() = epoch;
    *audio_grant_slot() = Some(grant.clone());
    let mut perms: Permissions = grant.permissions();
    if let Some(early) = early_permissions {
        perms = Permissions::from_bits(perms.bits() & early.bits());
    }
    if cfg.clipboard_sync {
        FEATURE_DESIRED.fetch_or(Permissions::CLIPBOARD, Ordering::SeqCst);
    }
    // File transfer (including drag-and-drop) is ready as soon as the host
    // grants it; the host's live toggle still gates activation dynamically.
    if perms.contains(Permissions::FILE_TRANSFER) {
        FEATURE_DESIRED.fetch_or(Permissions::FILE_TRANSFER, Ordering::SeqCst);
    }
    unsafe {
        PostMessageW(
            hwnd as *mut c_void,
            WM_APP_FEATURE_CAPS,
            perms.bits() as Wparam,
            0,
        );
    }
    eprintln!(
        "[viewer] SessionGrant issued by agent: permissions=0x{:02X} (screen_view={} keyboard={} mouse={}) epoch={} expires_at_ms={}",
        perms.bits(),
        perms.contains(Permissions::SCREEN_VIEW),
        perms.contains(Permissions::KEYBOARD_INPUT),
        perms.contains(Permissions::MOUSE_INPUT),
        epoch,
        grant.expires_at_ms()
    );
    if !perms.contains(Permissions::SCREEN_VIEW) {
        return Err("agent grant does not include screen_view".into());
    }

    // Audio/Mic activation: draggable UI toggles publish the desired media
    // state into `MEDIA_STATE_TX`; this one-way task forwards it to the agent
    // so its capture/playback workers only run while the viewer has the
    // matching plane enabled (both default OFF on connect).
    let media_conn = conn.clone();
    let _media_state_task = tokio::spawn(async move {
        while let Some(msg) = media_state_rx.recv().await {
            if let Err(e) = networking::send_message(&media_conn, epoch, &msg).await {
                eprintln!("[viewer] MediaState send failed: {e}");
                break;
            }
        }
    });
    // Send the initial all-OFF state so the agent never assumes audio is on.
    send_media_state_from_flags();

    // Input path: opt-in with --control, only when the agent-issued grant
    // carries keyboard/mouse permissions. The sender task serializes every
    // input request so sequence numbers reach the agent in order.
    let initial_input = if cfg.control {
        perms.bits() & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT)
    } else {
        0
    };
    let input_queue = Arc::new(InputQueue::new());
    let _input_guard = InputSessionGuard::install(input_queue.clone());
    input_set_allowed(initial_input);
    eprintln!(
        "[viewer] input capture: {} (agent_granted=0x{:02X} local_allowed=0x{:02X})",
        if !cfg.control {
            "disabled (pass --control to send keyboard/mouse)"
        } else if initial_input == 0 {
            "control requested but grant has no keyboard/mouse permission"
        } else {
            "ARMED for keyboard/mouse when the overlay has focus"
        },
        perms.bits() & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT),
        initial_input
    );
    let input_conn = conn.clone();
    let _input_task = tokio::spawn(async move {
        while let Some(mut msg) = input_queue.recv().await {
            if matches!(&msg, Message::MouseMove { .. }) {
                // Drain any moves already queued while the previous stream was
                // opening, without adding an artificial coalescing delay; only
                // the newest location is useful to the remote desktop.
                if let Some(latest) = input_queue.take_pending_mouse_move() {
                    msg = latest;
                }
            }
            // Latency-sensitive: every input event is sent one-way. The agent
            // validates the grant/epoch/sequence and never replies to valid
            // input, so we do not wait for a round trip (a rejected/revoked
            // grant closes the connection or is noticed by the heartbeat loop).
            if let Err(e) = networking::send_message(&input_conn, epoch, &msg).await {
                eprintln!("[viewer] input send failed (type {}): {e}", msg.type_code());
                break;
            }
        }
    });

    // Phase 9 feature requests (clipboard / file transfer / chat). These use
    // dedicated reliable request/response channels and are refused by the
    // agent unless the grant carries the matching capability.
    let feature_requests = features::FeatureRequests {
        clipboard: cfg.clipboard.clone(),
        clipboard_local: cfg.clipboard_local,
        files: cfg.files.clone(),
        chat: cfg.chat.clone(),
    };
    if !feature_requests.is_empty() {
        features::run_requested(&conn, epoch, &feature_requests).await?;
    }

    // Interactive viewer-side chat (`--chat-stdin`). A blocking stdin reader
    // feeds an async sender that serializes ChatText requests to the agent;
    // the agent's idle control loop accepts them while streaming video.
    let _chat_stdin_task = if cfg.chat_stdin {
        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        std::thread::Builder::new()
            .name("viewer-chat-stdin".into())
            .spawn(move || {
                let stdin = std::io::stdin();
                for line in stdin.lock().lines() {
                    match line {
                        Ok(text) => {
                            if line_tx.send(text).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("[viewer] chat stdin read failed: {e}");
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("cannot spawn chat stdin reader: {e}"))?;
        let chat_conn = conn.clone();
        eprintln!(
            "[viewer] chat stdin ready: type a message and press Enter (chat capability={})",
            perms.contains(Permissions::CHAT)
        );
        Some(tokio::spawn(async move {
            while let Some(line) = line_rx.recv().await {
                if line.is_empty() {
                    continue;
                }
                if let Err(e) = features::send_chat(&chat_conn, epoch, &line).await {
                    eprintln!("[viewer] chat send failed: {e}");
                    break;
                }
            }
        }))
    } else {
        None
    };

    // Phase 11: isolated, grant-gated forward/reverse TCP tunnels. Transport
    // outbound requests are serialized over request/response so tunnel bytes
    // stay ordered; the hub re-checks Capability::TcpTunnel for every open,
    // data and close frame.
    let audit = Arc::new(telemetry::audit::AuditLog::stderr());
    let clipboard_monitor = Arc::new(Mutex::new(clipboard::ClipboardMonitor::new()));
    let clipboard_echo = Arc::new(Mutex::new(clipboard::ClipboardEchoGuard::new()));
    let _clipboard_sync_task = if cfg.clipboard_sync
        || grant.has_permission(Capability::ClipboardInput)
    {
        if grant.has_permission(Capability::ClipboardInput) {
            let sync_conn = conn.clone();
            let sync_grant = grant.clone();
            let sync_audit = audit.clone();
            let monitor = clipboard_monitor.clone();
            let echo = clipboard_echo.clone();
            eprintln!(
                "[viewer] clipboard sync enabled (polls local clipboard, grant allows Clipboard)"
            );
            Some(tokio::spawn(async move {
                if let Ok(mut m) = monitor.lock() {
                    let _ = m.poll();
                }
                loop {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if !sync_grant.is_valid(unix_ms()) {
                        eprintln!("[viewer] clipboard sync stopped: grant expired");
                        break;
                    }
                    if !feature_enabled(Permissions::CLIPBOARD) {
                        continue;
                    }
                    let seq = clipboard::clipboard_sequence_number();
                    let changed = monitor
                        .lock()
                        .map(|mut m| m.observe(seq).is_some())
                        .unwrap_or(false);
                    if !changed {
                        continue;
                    }
                    let text = match clipboard::read_clipboard_text_with_retry(
                        5,
                        Duration::from_millis(20),
                    ) {
                        Ok(t) => t,
                        Err(clipboard::ClipboardError::Empty) => continue,
                        Err(e) => {
                            eprintln!("[viewer] clipboard sync read skipped: {e}");
                            continue;
                        }
                    };
                    if text.is_empty() {
                        continue;
                    }
                    if let Ok(mut guard) = echo.lock() {
                        if guard.is_suppressed(&text, Duration::from_secs(5)) {
                            continue;
                        }
                        // Record before the await so a same-host mirror of this
                        // write cannot race back into the poller.
                        guard.record(&text);
                    }
                    let msg = Message::ClipboardText { text: text.clone() };
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        request(&sync_conn, epoch, &msg),
                    )
                    .await
                    {
                        Ok(Ok((_, Message::Heartbeat { seq: 0 }))) => {
                            let epoch_s = epoch.to_string();
                            let len_s = text.len().to_string();
                            sync_audit.record(
                                "clipboard.sent",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", len_s.as_str()),
                                    ("granted", "true"),
                                ],
                            );
                            eprintln!(
                                "[viewer] clipboard synced to agent (text_len={} bytes; contents not logged)",
                                text.len()
                            );
                        }
                        Ok(Ok((_, Message::Heartbeat { seq }))) => {
                            let epoch_s = epoch.to_string();
                            let len_s = text.len().to_string();
                            sync_audit.record(
                                "clipboard.rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", len_s.as_str()),
                                    ("granted", "true"),
                                    ("applied", "false"),
                                    ("reason", "agent_local_apply_failed"),
                                    ("ack_seq", seq.to_string().as_str()),
                                ],
                            );
                            eprintln!(
                                "[viewer] clipboard not applied by agent (ack seq={seq}); session continues"
                            );
                        }
                        Ok(Ok((_, Message::Goodbye { reason }))) => {
                            eprintln!(
                                "[viewer] clipboard sync rejected by agent (Goodbye reason={reason}); stopping"
                            );
                            break;
                        }
                        Ok(Ok((_, other))) => {
                            eprintln!(
                                "[viewer] clipboard sync: unexpected reply type {}",
                                other.type_code()
                            );
                        }
                        Ok(Err(e)) => {
                            eprintln!("[viewer] clipboard sync failed: {e}; stopping");
                            break;
                        }
                        Err(_) => {
                            eprintln!("[viewer] clipboard sync timed out; stopping");
                            break;
                        }
                    }
                }
            }))
        } else {
            eprintln!(
                "[viewer] clipboard sync not started: grant lacks Clipboard capability (agent must pass --allow-clipboard)"
            );
            None
        }
    } else {
        None
    };
    let (tunnel_tx, mut tunnel_rx) =
        tokio::sync::mpsc::unbounded_channel::<tunnel::TunnelOutbound>();
    let tunnel_hub = Arc::new(tunnel::TunnelHub::new(
        tunnel::policy_for_session(grant.permissions(), cfg.tunnel_remote),
        tunnel_tx,
        audit.clone(),
    ));
    let tunnel_pump = {
        let pump_conn = conn.clone();
        let pump_hub = tunnel_hub.clone();
        tokio::spawn(async move {
            while let Some(outbound) = tunnel_rx.recv().await {
                let (tunnel_id_for_reply, msg) = match outbound {
                    tunnel::TunnelOutbound::Open {
                        tunnel_id,
                        host,
                        port,
                    } => (
                        tunnel_id,
                        Message::TcpTunnelOpen {
                            tunnel_id,
                            host,
                            port,
                        },
                    ),
                    tunnel::TunnelOutbound::Data { tunnel_id, data } => {
                        (tunnel_id, Message::TcpTunnelData { tunnel_id, data })
                    }
                    tunnel::TunnelOutbound::Close { tunnel_id } => {
                        (tunnel_id, Message::TcpTunnelClose { tunnel_id })
                    }
                };
                match tokio::time::timeout(
                    Duration::from_secs(15),
                    request(&pump_conn, epoch, &msg),
                )
                .await
                {
                    Ok(Ok((_, Message::Heartbeat { .. }))) => {}
                    Ok(Ok((_, Message::TcpTunnelClose { tunnel_id }))) => {
                        pump_hub.abort_local(epoch, tunnel_id, "peer rejected tunnel");
                        eprintln!("[viewer] tunnel {tunnel_id} rejected/closed by agent");
                    }
                    Ok(Ok((_, Message::Goodbye { reason }))) => {
                        eprintln!(
                            "[viewer] tunnel {tunnel_id_for_reply} rejected by agent (Goodbye reason={reason})"
                        );
                        pump_hub.abort_local(epoch, tunnel_id_for_reply, "agent goodbye");
                        break;
                    }
                    Ok(Ok((_, other))) => {
                        eprintln!(
                            "[viewer] tunnel {tunnel_id_for_reply}: unexpected reply type {}",
                            other.type_code()
                        );
                    }
                    Ok(Err(e)) => {
                        eprintln!("[viewer] tunnel outbound request failed: {e}");
                        if pump_conn.close_reason().is_some() {
                            break;
                        }
                    }
                    Err(_) => {
                        eprintln!(
                            "[viewer] tunnel {tunnel_id_for_reply} request timed out; closing"
                        );
                        pump_hub.abort_local(epoch, tunnel_id_for_reply, "request timeout");
                    }
                }
            }
        })
    };
    let mut tunnel_listener_task: Option<tokio::task::JoinHandle<()>> = None;
    if let (Some(listen_addr), Some((target_host, target_port))) =
        (cfg.tunnel_listen, cfg.tunnel_target.clone())
    {
        if !grant.has_permission(Capability::TcpTunnel) {
            eprintln!(
                "[viewer] tunnel listener not started: grant lacks TcpTunnel capability (screen-view never implies tunnels)"
            );
        } else {
            match tokio::net::TcpListener::bind(listen_addr).await {
                Ok(listener) => {
                    let hub = tunnel_hub.clone();
                    let grant2 = grant.clone();
                    let audit2 = audit.clone();
                    let host2 = target_host.clone();
                    let port2_s = target_port.to_string();
                    tunnel_listener_task = Some(tokio::spawn(async move {
                        let mut next_rev: u32 = 0;
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    let id = 0x8000_0000u32 | (next_rev & 0x7FFF_FFFF);
                                    next_rev = next_rev.wrapping_add(1);
                                    match hub
                                        .open_reverse(
                                            epoch,
                                            &grant2,
                                            id,
                                            stream,
                                            &host2,
                                            target_port,
                                        )
                                        .await
                                    {
                                        Ok(()) => {
                                            let id_s = id.to_string();
                                            let epoch_s = epoch.to_string();
                                            audit2.record(
                                                "tunnel.listener_accepted",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("tunnel_id", id_s.as_str()),
                                                    ("target_host", host2.as_str()),
                                                    ("target_port", port2_s.as_str()),
                                                ],
                                            );
                                            eprintln!(
                                                "[viewer] tunnel listener accepted {peer} as tunnel_id={id} -> agent target {host2}:{target_port}"
                                            );
                                        }
                                        Err(tunnel::TunnelError::Security(e)) => {
                                            eprintln!("[viewer] tunnel listener stopped: {e}");
                                            break;
                                        }
                                        Err(e) => {
                                            eprintln!(
                                                "[viewer] tunnel listener accept rejected: {e}"
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    eprintln!("[viewer] tunnel listener accept failed: {e}");
                                    break;
                                }
                            }
                        }
                    }));
                    eprintln!(
                        "[viewer] tunnel listener bound {listen_addr} -> agent target {target_host}:{target_port}"
                    );
                }
                Err(e) => {
                    eprintln!("[viewer] tunnel listener bind {listen_addr} failed: {e}");
                }
            }
        }
    }

    // Audio plane: incoming Opus datagrams are decoded in the same datagram
    // dispatch as video and gated by the grant on every packet. Optional mic
    // capture streams Opus to the agent on an independent worker.
    // Both start OFF by default — they are lazily created when the user
    // toggles Audio/Mic ON via the floating pill buttons.
    let _audio_granted = grant.require(unix_ms(), epoch, Capability::Audio).is_ok();
    let mut audio_packets = 0u64;
    let mut audio_frames = 0u64;
    let mut audio_rejected = 0u64;
    let mut audio_revoked = false;
    // Mic starts OFF — the worker is spawned lazily when the Mic pill is toggled ON.
    // (Managed via MIC_GUARD static; no eager guard needed here.)

    // Incoming agent-initiated file transfers (`agent --send-file`).
    let viewer_receive_dir = cfg.receive_dir.clone().unwrap_or_else(|| {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("DeskOmega").join("ViewerReceived")
    });
    if grant.has_permission(Capability::FileTransfer) {
        eprintln!(
            "[viewer] file transfer receive dir: {}",
            viewer_receive_dir.display()
        );
    }
    let mut file_receiver: Option<TransferReceiver> = None;
    let mut file_transfer_id: Option<u32> = None;
    let mut file_quota = TransferQuota::default();

    // 5) Media loop: QUIC DATAGRAMs (video fragments + audio packets) + reliable control streams.
    let mut decoder: Option<MfVideoDecoder> = None;
    let mut reassembler = VideoReassembler::new();
    // Track when we last decoded a frame, used to pace fallback keyframe
    // requests when no frame is completing (fragment loss on keyframes).
    let mut last_frame_completed = Instant::now() - Duration::from_secs(10);
    let mut last_keyframe_req = Instant::now() - Duration::from_secs(10);
    let mut decode_failures = 0u64;
    let mut datagrams_ignored = 0u64;
    let mut file_send_open = true;
    let mut next_transfer_id = u32::try_from(cfg.files.len())
        .unwrap_or(u32::MAX)
        .wrapping_add(1)
        .max(1);

    loop {
        // Once the overlay reports completion (or failure) tear the QUIC
        // session down explicitly so the agent observes the disconnect
        // immediately and records `session.ended` instead of waiting for an
        // idle timeout.
        let (session_completed, session_failed, session_active) = {
            let st = render_state();
            (st.completed, st.failed, st.active)
        };
        if session_completed || session_failed || !session_active {
            conn.close(quinn::VarInt::from_u32(0), b"viewer-done");
            eprintln!(
                "[viewer] session closing (completed={} failed={} active={}); sent QUIC CONNECTION_CLOSE",
                session_completed, session_failed, session_active
            );
            if audio_packets > 0 || audio_rejected > 0 {
                eprintln!(
                    "[viewer] audio summary: packets={audio_packets} decoded_frames={audio_frames} rejected={audio_rejected} revoked={audio_revoked}"
                );
            }
            if let Some(task) = tunnel_listener_task.take() {
                task.abort();
            }
            tunnel_hub.shutdown(epoch, "session_end");
            tunnel_pump.abort();
            // Tear down media workers and clear the per-session audio state so
            // a later reconnect starts with Audio/Mic OFF and fresh slots.
            clear_audio_session_state();
            // Give the QUIC endpoint driver time to transmit the
            // CONNECTION_CLOSE frame before the runtime is dropped.
            tokio::time::sleep(Duration::from_millis(100)).await;
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(20)), if audio_has_playout_static() => {
                let active = FEATURE_ACTIVE.load(Ordering::SeqCst);
                let streams = [active & Permissions::AUDIO != 0, active & Permissions::MIC != 0];
                let grant_ok = (!streams[0] || grant.require(unix_ms(), epoch, Capability::Audio).is_ok())
                    && (!streams[1] || grant.require(unix_ms(), epoch, Capability::Mic).is_ok());
                if !grant_ok {
                    audio_revoked = true;
                    eprintln!("[viewer] audio playback stopped: grant no longer permits the selected user stream");
                    revoke_media_features();
                    continue;
                }
                if let Some(receiver) = audio_receiver_slot().as_mut() {
                    audio_frames += receiver.tick(unix_ms(), streams) as u64;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                // Fallback keyframe request: if the decoder is configured but
                // no frame has completed in the last 500ms (fragment loss on
                // keyframes), ask for another keyframe. Paced at 500ms to
                // avoid flooding the agent with requests.
                if decoder.is_some()
                    && last_frame_completed.elapsed() > Duration::from_millis(200)
                    && last_keyframe_req.elapsed() > Duration::from_millis(200)
                {
                    last_keyframe_req = Instant::now();
                    eprintln!(
                        "[viewer] no frame completed in {:?}, requesting keyframe",
                        last_frame_completed.elapsed()
                    );
                    let _ = send_keyframe_request(&conn, epoch, 3).await;
                }
                continue;
            }
            dropped = file_send_rx.recv(), if file_send_open => {
                match dropped {
                    Some(path) => {
                        if !feature_enabled(Permissions::FILE_TRANSFER)
                            || grant.require(unix_ms(), epoch, Capability::FileTransfer).is_err()
                        {
                            eprintln!("[viewer] cannot send dropped file: file transfer is disabled or not granted");
                            continue;
                        }
                        let transfer_id = next_transfer_id;
                        next_transfer_id = next_transfer_id.wrapping_add(1).max(1);
                        let file_conn = conn.clone();
                        tokio::spawn(async move {
                            match features::send_file_with_active(
                                &file_conn,
                                epoch,
                                transfer_id,
                                &path,
                                || feature_enabled(Permissions::FILE_TRANSFER),
                            )
                            .await
                            {
                                Ok(()) => eprintln!("[viewer] sent dropped file '{}'", path.display()),
                                Err(e) => eprintln!("[viewer] dropped file '{}' was not sent: {e}", path.display()),
                            }
                        });
                    }
                    None => file_send_open = false,
                }
            }
            dg = conn.read_datagram() => {
                let bytes = match dg {
                    Ok(b) => b,
                    Err(e) => return Err(format!("datagram channel closed: {e}")),
                };
                if let Ok(audio_dg) = networking::recv_audio_datagram(&bytes) {
                    let (stream, feature, capability) = match audio_dg.header.stream {
                        protocol::AUDIO_STREAM_SYSTEM => (0, Permissions::AUDIO, Capability::Audio),
                        protocol::AUDIO_STREAM_MIC => (1, Permissions::MIC, Capability::Mic),
                        _ => continue,
                    };
                    if !feature_enabled(feature) || !audio_has_playout_static() { continue; }
                    if audio_dg.session_epoch != epoch {
                        audio_rejected += 1;
                        continue;
                    }
                    if grant.require(unix_ms(), epoch, capability).is_err() {
                        audio_rejected += 1;
                        audio_revoked = true;
                        revoke_media_features();
                        continue;
                    }
                    if audio_dg.payload.is_empty()
                        || audio_dg.payload.len() > protocol::MAX_AUDIO_PAYLOAD
                    {
                        audio_rejected += 1;
                        continue;
                    }
                    if let Some(receiver) = audio_receiver_slot().as_mut() {
                        let packet = audio::AudioPacket {
                            seq: audio_dg.header.seq,
                            timestamp_us: audio_dg.header.timestamp_us,
                            opus: audio_dg.payload,
                        };
                        match receiver.push_packet(stream, packet, unix_ms()) {
                            Ok(_) => {
                                audio_packets += 1;
                            }
                            Err(_) => audio_rejected += 1,
                        }
                    }
                    continue;
                }
                let vid = match decode_video_datagram(&bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        datagrams_ignored += 1;
                        if datagrams_ignored <= 3 {
                            eprintln!("[viewer] ignored malformed video datagram: {e}");
                        }
                        continue;
                    }
                };
                if vid.session_epoch != epoch {
                    datagrams_ignored += 1;
                    continue;
                }
                // Push every video datagram into the reassembler, even before
                // the decoder is configured. The multi-frame reassembler can
                // hold multiple partial frames, so a keyframe that loses
                // fragments can stay buffered while the next keyframe arrives.
                let before_drop = reassembler.dropped_incomplete();
                let completed = match reassembler.push(vid.header, &vid.payload) {
                    Ok(Some(frame)) => Some(frame),
                    Ok(None) => None,
                    Err(e) => {
                        datagrams_ignored += 1;
                        if datagrams_ignored <= 5 {
                            eprintln!("[viewer] video fragment dropped: {e}");
                        }
                        None
                    }
                };
                if reassembler.dropped_incomplete() > before_drop {
                    // An incomplete frame was evicted due to capacity: ask for
                    // a keyframe so we have a fresh complete access unit.
                    if last_keyframe_req.elapsed() > Duration::from_millis(300) {
                        last_keyframe_req = Instant::now();
                        eprintln!(
                            "[viewer] frame evicted (dropped_incomplete={}), requesting keyframe",
                            reassembler.dropped_incomplete()
                        );
                        let _ = send_keyframe_request(&conn, epoch, 1).await;
                    }
                }
                if let Some(frame) = completed {
                    if let Some(dec) = decoder.as_mut() {
                        match dec.decode_with_keyframe(
                            &frame.data,
                            frame.header.timestamp_us,
                            frame.header.is_keyframe,
                        ) {
                            Ok(frames) => {
                                for f in frames {
                                    push_decoded_frame(f);
                                }
                                last_frame_completed = Instant::now();
                            }
                            Err(e) => {
                                decode_failures += 1;
                                if decode_failures <= 5 || decode_failures.is_multiple_of(30) {
                                    eprintln!(
                                        "[viewer] decode error #{decode_failures} (frame {} key={} bytes={}): {e}",
                                        frame.header.frame_id,
                                        frame.header.is_keyframe,
                                        frame.data.len()
                                    );
                                }
                                if last_keyframe_req.elapsed() > Duration::from_millis(300) {
                                    last_keyframe_req = Instant::now();
                                    let _ = send_keyframe_request(&conn, epoch, 2).await;
                                }
                            }
                        }
                    }
                    // If the decoder isn't configured yet, the completed frame
                    // is already cached in the reassembler's completed queue
                    // and will be decoded when VideoConfig arrives.
                }
            }
            bi = conn.accept_bi() => {
                let (mut send, mut recv) = match bi {
                    Ok(v) => v,
                    Err(e) => return Err(format!("control stream channel closed: {e}")),
                };
                let (frame_epoch, msg) = read_frame_from_stream(&mut recv)
                    .await
                    .map_err(|e| format!("control frame read failed: {e}"))?;
                match msg {
                    Message::VideoConfig { codec, width, height, fps } => {
                        if frame_epoch != epoch {
                            continue;
                        }
                        let codec_enum = Codec::from_wire(codec)
                            .ok_or_else(|| format!("unsupported VideoConfig codec id {codec}"))?;
                        let mut dec = MfVideoDecoder::new(codec_enum)
                            .map_err(|e| format!("decoder init failed: {e}"))?;
                        dec.configure(width as u32, height as u32)
                            .map_err(|e| format!("decoder configure failed: {e}"))?;
                        eprintln!(
                            "[viewer] VideoConfig codec={} {}x{} @{}fps decoder='{}'",
                            codec_enum.as_str(),
                            width,
                            height,
                            fps,
                            dec.mft_name()
                        );
                        decoder = Some(dec);
                        if std::env::var_os("DESKOMEGA_MEDIA_DEBUG").is_some() {
                            eprintln!(
                                "[viewer-debug] configured decoder; draining completed frames from reassembler"
                            );
                        }
                        // Decode any frames that completed while the decoder
                        // was not yet configured (fragments arrived before
                        // VideoConfig). Partial frames stay buffered and can
                        // still complete as more fragments arrive.
                        while let Some(frame) = reassembler.pop_completed() {
                            let dec = decoder.as_mut().expect("decoder configured");
                            match dec.decode_with_keyframe(
                                &frame.data,
                                frame.header.timestamp_us,
                                frame.header.is_keyframe,
                            ) {
                                Ok(frames) => {
                                    for decoded in frames {
                                        push_decoded_frame(decoded);
                                    }
                                    last_frame_completed = Instant::now();
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[viewer] cached frame decode error (frame {} key={} bytes={}): {e}",
                                        frame.header.frame_id,
                                        frame.header.is_keyframe,
                                        frame.data.len()
                                    );
                                }
                            }
                        }
                        // Request a keyframe immediately so we have a fresh
                        // complete access unit even if the first frame's
                        // datagrams were lost in transit.
                        if last_keyframe_req.elapsed() > Duration::from_millis(100) {
                            last_keyframe_req = Instant::now();
                            let _ = send_keyframe_request(&conn, epoch, 0).await;
                        }
                        // Do not wait for lossy datagrams to discover that the
                        // reassembler started behind frame 1. Once the decoder
                        // exists, explicitly request the first keyframe.
                        if last_keyframe_req.elapsed() > Duration::from_millis(100) {
                            last_keyframe_req = Instant::now();
                            let _ = send_keyframe_request(&conn, epoch, 3).await;
                        }
                        {
                            let mut st = render_state();
                            st.video = Some(VideoInfo {
                                codec: codec_enum.as_str().to_string(),
                                width: width as u32,
                                height: height as u32,
                                fps,
                            });
                        }
                    }
                    Message::PermissionUpdate { permissions, expires_at_ms } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::Goodbye { reason: 5 },
                            )
                            .await;
                            return Err(
                                "agent sent PermissionUpdate with stale session epoch".into()
                            );
                        }
                        // Defense in depth: the host can narrow permissions live
                        // but never widen them past the immutable issued grant.
                        let effective = Permissions::from_bits(
                            permissions.bits() & grant.permissions().bits(),
                        );
                        let new_bits = if cfg.control {
                            effective.bits()
                                & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT)
                        } else {
                            0
                        };
                        let old_bits = input_allowed();
                        if old_bits & INPUT_CAP_KEYBOARD != 0 && new_bits & INPUT_CAP_KEYBOARD == 0 {
                            // The agent releases held keys itself when revoking.
                            clear_held_keys_local();
                        }
                        input_set_allowed(new_bits);
                        // Host-authoritative live permission mask: enable or
                        // disable the session feature checkboxes without
                        // reconnecting.
                        unsafe {
                            PostMessageW(
                                hwnd as *mut c_void,
                                WM_APP_FEATURE_CAPS,
                                effective.bits() as Wparam,
                                0,
                            );
                        }
                        eprintln!(
                            "[viewer] permission update: permissions=0x{:02X} (effective 0x{:02X}) expires_at_ms={expires_at_ms} local_input=0x{:02X} (was 0x{:02X})",
                            permissions.bits(),
                            effective.bits(),
                            new_bits,
                            old_bits
                        );
                        if new_bits == 0 {
                            eprintln!("[viewer] input capture stopped by permission update");
                        }
                    }
                    Message::TcpTunnelOpen {
                        tunnel_id,
                        host,
                        port,
                    } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::TcpTunnelClose { tunnel_id },
                            )
                            .await;
                            continue;
                        }
                        match tunnel_hub
                            .open(epoch, &grant, tunnel_id, &host, port)
                            .await
                        {
                            Ok(()) => {
                                eprintln!(
                                    "[viewer] tunnel {tunnel_id} opened to {host}:{port}"
                                );
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Heartbeat { seq: 0 },
                                )
                                .await;
                            }
                            Err(tunnel::TunnelError::Security(e)) => {
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!(
                                    "tunnel {tunnel_id} denied by grant: {e}"
                                ));
                            }
                            Err(e) => {
                                eprintln!(
                                    "[viewer] tunnel {tunnel_id} open failed: {e}"
                                );
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::TcpTunnelClose { tunnel_id },
                                )
                                .await;
                            }
                        }
                    }
                    Message::TcpTunnelData {
                        tunnel_id,
                        ref data,
                    } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::TcpTunnelClose { tunnel_id },
                            )
                            .await;
                            continue;
                        }
                        match tunnel_hub
                            .handle_data(epoch, &grant, tunnel_id, data)
                            .await
                        {
                            Ok(()) => {
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Heartbeat { seq: 0 },
                                )
                                .await;
                            }
                            Err(tunnel::TunnelError::Security(e)) => {
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!(
                                    "tunnel {tunnel_id} data denied by grant: {e}"
                                ));
                            }
                            Err(e) => {
                                eprintln!(
                                    "[viewer] tunnel {tunnel_id} data rejected: {e}"
                                );
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::TcpTunnelClose { tunnel_id },
                                )
                                .await;
                            }
                        }
                    }
                    Message::TcpTunnelClose { tunnel_id } => {
                        if frame_epoch != epoch {
                            continue;
                        }
                        match tunnel_hub.handle_close(epoch, &grant, tunnel_id) {
                            Ok(()) => {
                                eprintln!("[viewer] tunnel {tunnel_id} closed");
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Heartbeat { seq: 0 },
                                )
                                .await;
                            }
                            Err(tunnel::TunnelError::Security(e)) => {
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!(
                                    "tunnel {tunnel_id} close denied by grant: {e}"
                                ));
                            }
                            Err(e) => {
                                eprintln!(
                                    "[viewer] tunnel {tunnel_id} close ignored: {e}"
                                );
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Heartbeat { seq: 0 },
                                )
                                .await;
                            }
                        }
                    }
                    Message::PrintJob {
                        job_id,
                        ref name,
                        checksum,
                        ref data,
                    } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::PrintJobResult {
                                    job_id,
                                    ok: false,
                                    detail: "stale session epoch".into(),
                                },
                            )
                            .await;
                            continue;
                        }
                        if let Err(e) =
                            grant.require(unix_ms(), epoch, Capability::FileTransfer)
                        {
                            let reason = goodbye_reason_viewer_security(&e);
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::Goodbye { reason },
                            )
                            .await;
                            return Err(format!(
                                "print job {job_id} denied by grant: {e}"
                            ));
                        }
                        if !feature_enabled(Permissions::FILE_TRANSFER) {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::PrintJobResult {
                                    job_id,
                                    ok: false,
                                    detail: "file transfer is disabled in the viewer session"
                                        .into(),
                                },
                            )
                            .await;
                            continue;
                        }
                        let epoch_s = epoch.to_string();
                        let job_s = job_id.to_string();
                        let bytes_s = data.len().to_string();
                        let checksum_s = format!("{checksum:016x}");
                        let reply = match cfg.printer_dir.as_deref() {
                            None => {
                                audit.record(
                                    "printer.job_rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("job_id", job_s.as_str()),
                                        ("name", name.as_str()),
                                        ("reason", "redirection not configured"),
                                    ],
                                );
                                Message::PrintJobResult {
                                    job_id,
                                    ok: false,
                                    detail: "virtual printer redirection not configured"
                                        .into(),
                                }
                            }
                            Some(dir) => match virtual_printer::spool_job(
                                dir, job_id, name, data, checksum,
                            ) {
                                Ok(spooled) => {
                                    let file_name = spooled
                                        .path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_else(|| "spooled".into());
                                    eprintln!(
                                        "[viewer] printer job {job_id} '{name}' spooled ({} bytes) as '{file_name}'",
                                        data.len()
                                    );
                                    audit.record(
                                        "printer.job_received",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("job_id", job_s.as_str()),
                                            ("name", name.as_str()),
                                            ("bytes", bytes_s.as_str()),
                                            ("checksum", checksum_s.as_str()),
                                        ],
                                    );
                                    Message::PrintJobResult {
                                        job_id,
                                        ok: true,
                                        detail: truncated_detail(format!(
                                            "spooled as {file_name}"
                                        )),
                                    }
                                }
                                Err(e) => {
                                    let reason = truncated_detail(e.to_string());
                                    eprintln!(
                                        "[viewer] printer job {job_id} '{name}' rejected: {reason}"
                                    );
                                    audit.record(
                                        "printer.job_rejected",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("job_id", job_s.as_str()),
                                            ("name", name.as_str()),
                                            ("reason", reason.as_str()),
                                        ],
                                    );
                                    Message::PrintJobResult {
                                        job_id,
                                        ok: false,
                                        detail: reason,
                                    }
                                }
                            },
                        };
                        let _ = networking::write_frame_to_stream(
                            &mut send,
                            epoch,
                            &reply,
                        )
                        .await;
                    }
                    Message::ClipboardText { ref text } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::Goodbye { reason: 5 },
                            )
                            .await;
                            return Err("agent sent ClipboardText with stale session epoch".into());
                        }
                        if !feature_enabled(Permissions::CLIPBOARD) {
                            eprintln!("[viewer] incoming clipboard text ignored while clipboard sync is disabled");
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::Heartbeat { seq: 1 },
                            )
                            .await;
                            continue;
                        }
                        let epoch_s = epoch.to_string();
                        let len_s = text.len().to_string();
                        match grant.require(unix_ms(), epoch, Capability::ClipboardInput) {
                            Err(e) => {
                                audit.record(
                                    "clipboard.rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("text_len", len_s.as_str()),
                                        ("granted", "false"),
                                        ("reason", e.to_string().as_str()),
                                    ],
                                );
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!("clipboard denied by grant: {e}"));
                            }
                            Ok(()) => {
                                let applied;
                                let mut failure: Option<String> = None;
                                if let Err(e) = clipboard::validate_text(text) {
                                    failure = Some(e.to_string());
                                    applied = false;
                                } else if let Err(e) = write_local_clipboard(text) {
                                    failure = Some(e);
                                    applied = false;
                                } else {
                                    if feature_enabled(Permissions::CLIPBOARD) {
                                        if let Ok(mut m) = clipboard_monitor.lock() {
                                            let _ = m.observe(clipboard::clipboard_sequence_number());
                                        }
                                        if let Ok(mut guard) = clipboard_echo.lock() {
                                            guard.record(text);
                                        }
                                    }
                                    applied = true;
                                }
                                match failure {
                                    Some(reason) => {
                                        // Authorized but local clipboard apply
                                        // failed: audit and report a non-zero
                                        // ack, keep the session alive.
                                        audit.record(
                                            "clipboard.rejected",
                                            &[
                                                ("session_epoch", epoch_s.as_str()),
                                                ("text_len", len_s.as_str()),
                                                ("granted", "true"),
                                                ("applied", "false"),
                                                ("reason", reason.as_str()),
                                            ],
                                        );
                                        eprintln!(
                                            "[viewer] clipboard local apply failed (session continues): {reason}"
                                        );
                                        let _ = networking::write_frame_to_stream(
                                            &mut send,
                                            epoch,
                                            &Message::Heartbeat { seq: 1 },
                                        )
                                        .await;
                                    }
                                    None => {
                                        audit.record(
                                            "clipboard.received",
                                            &[
                                                ("session_epoch", epoch_s.as_str()),
                                                ("text_len", len_s.as_str()),
                                                ("granted", "true"),
                                                ("applied", if applied { "true" } else { "false" }),
                                            ],
                                        );
                                        eprintln!(
                                            "[viewer] clipboard received from agent (text_len={} bytes; applied={})",
                                            text.len(),
                                            applied
                                        );
                                        let _ = networking::write_frame_to_stream(
                                            &mut send,
                                            epoch,
                                            &Message::Heartbeat { seq: 0 },
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                    }
                    Message::FileOffer {
                        transfer_id,
                        ref name,
                        total_len,
                        chunk_size,
                        chunk_count,
                        checksum,
                    } => {
                        let epoch_s = epoch.to_string();
                        let tid_s = transfer_id.to_string();
                        let total_s = total_len.to_string();
                        if !feature_enabled(Permissions::FILE_TRANSFER) {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::FileResult {
                                    transfer_id,
                                    ok: false,
                                    detail: "file transfer is disabled in the viewer session".into(),
                                },
                            )
                            .await;
                            continue;
                        }
                        let reply = match grant.require(unix_ms(), frame_epoch, Capability::FileTransfer) {
                            Err(e) => {
                                audit.record(
                                    "file.offer_rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("transfer_id", tid_s.as_str()),
                                        ("granted", "false"),
                                        ("reason", e.to_string().as_str()),
                                    ],
                                );
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!("file offer denied by grant: {e}"));
                            }
                            Ok(()) => {
                                if file_receiver.is_some() {
                                    let reason = "another transfer is already active";
                                    audit.record(
                                        "file.offer_rejected",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("granted", "true"),
                                            ("reason", reason),
                                        ],
                                    );
                                    Message::FileResult {
                                        transfer_id,
                                        ok: false,
                                        detail: reason.into(),
                                    }
                                } else {
                                    let manifest = FileManifest {
                                        name: name.clone(),
                                        total_len,
                                        chunk_size,
                                        chunk_count,
                                        checksum,
                                    };
                                    match TransferReceiver::begin(
                                        &viewer_receive_dir,
                                        manifest,
                                        &file_quota,
                                        transfer_id,
                                    ) {
                                        Ok(rx) => {
                                            file_receiver = Some(rx);
                                            file_transfer_id = Some(transfer_id);
                                            audit.record(
                                                "file.offer_accepted",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("transfer_id", tid_s.as_str()),
                                                    ("name", name.as_str()),
                                                    ("total_len", total_s.as_str()),
                                                    ("granted", "true"),
                                                ],
                                            );
                                            Message::FileResult {
                                                transfer_id,
                                                ok: true,
                                                detail: "offer accepted".into(),
                                            }
                                        }
                                        Err(e) => {
                                            let reason = e.to_string();
                                            audit.record(
                                                "file.offer_rejected",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("transfer_id", tid_s.as_str()),
                                                    ("name", name.as_str()),
                                                    ("granted", "true"),
                                                    ("reason", reason.as_str()),
                                                ],
                                            );
                                            Message::FileResult {
                                                transfer_id,
                                                ok: false,
                                                detail: reason,
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        let _ = networking::write_frame_to_stream(&mut send, epoch, &reply).await;
                    }
                    Message::FileChunk {
                        transfer_id,
                        index,
                        ref data,
                    } => {
                        let epoch_s = epoch.to_string();
                        let tid_s = transfer_id.to_string();
                        let index_s = index.to_string();
                        if !feature_enabled(Permissions::FILE_TRANSFER) {
                            if let Some(receiver) = file_receiver.take() {
                                receiver.abort();
                            }
                            file_transfer_id = None;
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::FileResult {
                                    transfer_id,
                                    ok: false,
                                    detail: "file transfer disabled during the session".into(),
                                },
                            )
                            .await;
                            continue;
                        }
                        let reply = match grant.require(unix_ms(), frame_epoch, Capability::FileTransfer) {
                            Err(e) => {
                                audit.record(
                                    "file.chunk_rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("transfer_id", tid_s.as_str()),
                                        ("index", index_s.as_str()),
                                        ("granted", "false"),
                                        ("reason", e.to_string().as_str()),
                                    ],
                                );
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!("file chunk denied by grant: {e}"));
                            }
                            Ok(()) => {
                                let rejected = if file_transfer_id != Some(transfer_id) {
                                    Some("no matching active transfer".to_string())
                                } else {
                                    match file_receiver.as_mut() {
                                        Some(rx) => rx.push_chunk(index, data).err().map(|e| e.to_string()),
                                        None => Some("no matching active transfer".to_string()),
                                    }
                                };
                                match rejected {
                                    None => Message::FileResult {
                                        transfer_id,
                                        ok: true,
                                        detail: String::new(),
                                    },
                                    Some(reason) => {
                                        if file_transfer_id == Some(transfer_id) {
                                            if let Some(rx) = file_receiver.take() {
                                                rx.abort();
                                            }
                                            file_transfer_id = None;
                                        }
                                        audit.record(
                                            "file.chunk_rejected",
                                            &[
                                                ("session_epoch", epoch_s.as_str()),
                                                ("transfer_id", tid_s.as_str()),
                                                ("index", index_s.as_str()),
                                                ("granted", "true"),
                                                ("reason", reason.as_str()),
                                            ],
                                        );
                                        Message::FileResult {
                                            transfer_id,
                                            ok: false,
                                            detail: reason,
                                        }
                                    }
                                }
                            }
                        };
                        let _ = networking::write_frame_to_stream(&mut send, epoch, &reply).await;
                    }
                    Message::FileComplete { transfer_id } => {
                        let epoch_s = epoch.to_string();
                        let tid_s = transfer_id.to_string();
                        if !feature_enabled(Permissions::FILE_TRANSFER) {
                            if let Some(receiver) = file_receiver.take() {
                                receiver.abort();
                            }
                            file_transfer_id = None;
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::FileResult {
                                    transfer_id,
                                    ok: false,
                                    detail: "file transfer disabled during the session".into(),
                                },
                            )
                            .await;
                            continue;
                        }
                        let reply = match grant.require(unix_ms(), frame_epoch, Capability::FileTransfer) {
                            Err(e) => {
                                audit.record(
                                    "file.complete_rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("transfer_id", tid_s.as_str()),
                                        ("granted", "false"),
                                        ("reason", e.to_string().as_str()),
                                    ],
                                );
                                let reason = goodbye_reason_viewer_security(&e);
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                return Err(format!("file complete denied by grant: {e}"));
                            }
                            Ok(()) => {
                                if file_transfer_id != Some(transfer_id) || file_receiver.is_none() {
                                    let reason = "no matching active transfer";
                                    audit.record(
                                        "file.complete_rejected",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("granted", "true"),
                                            ("reason", reason),
                                        ],
                                    );
                                    Message::FileResult {
                                        transfer_id,
                                        ok: false,
                                        detail: reason.into(),
                                    }
                                } else {
                                    let rx = file_receiver.take().expect("receiver checked");
                                    file_transfer_id = None;
                                    match rx.finish(&mut file_quota) {
                                        Ok(done) => {
                                            let total_s = done.total_len.to_string();
                                            let checksum_s = format!("{:016x}", done.checksum);
                                            audit.record(
                                                "file.completed",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("transfer_id", tid_s.as_str()),
                                                    ("name", done.name.as_str()),
                                                    ("total_len", total_s.as_str()),
                                                    ("checksum", checksum_s.as_str()),
                                                    ("granted", "true"),
                                                ],
                                            );
                                            eprintln!(
                                                "[viewer] received file '{}' ({} bytes, checksum={:016x}) -> {}",
                                                done.name,
                                                done.total_len,
                                                done.checksum,
                                                done.path.display()
                                            );
                                            Message::FileResult {
                                                transfer_id,
                                                ok: true,
                                                detail: format!("stored as {}", done.name),
                                            }
                                        }
                                        Err(e) => {
                                            let reason = e.to_string();
                                            audit.record(
                                                "file.complete_failed",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("transfer_id", tid_s.as_str()),
                                                    ("granted", "true"),
                                                    ("reason", reason.as_str()),
                                                ],
                                            );
                                            Message::FileResult {
                                                transfer_id,
                                                ok: false,
                                                detail: reason,
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        let _ = networking::write_frame_to_stream(&mut send, epoch, &reply).await;
                    }
                    Message::ChatText { ref text } => {
                        if frame_epoch != epoch {
                            let _ = networking::write_frame_to_stream(
                                &mut send,
                                epoch,
                                &Message::Goodbye { reason: 5 },
                            )
                            .await;
                            return Err("agent sent ChatText with stale session epoch".into());
                        }
                        match chat::dispatch_chat_text(
                            &grant,
                            unix_ms(),
                            epoch,
                            0,
                            text,
                            &audit,
                        ) {
                            Ok(()) => {
                                eprintln!(
                                    "[viewer] chat from agent: {}",
                                    chat::display_preview(text)
                                );
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Heartbeat { seq: 0 },
                                )
                                .await;
                            }
                            Err(e) => {
                                let reason = match &e {
                                    input::error::InputError::Security(se) => {
                                        goodbye_reason_viewer_security(se)
                                    }
                                    _ => 3,
                                };
                                let _ = networking::write_frame_to_stream(
                                    &mut send,
                                    epoch,
                                    &Message::Goodbye { reason },
                                )
                                .await;
                                eprintln!("[viewer] inbound chat rejected: {e}");
                                return Err(format!("inbound chat rejected: {e}"));
                            }
                        }
                    }
                    Message::PrintJobResult { .. } => {}
                    Message::Goodbye { reason } => {
                        return Err(format!("agent closed session (Goodbye reason={reason})"));
                    }
                    Message::Heartbeat { .. } => {}
                    other => {
                        eprintln!("[viewer] ignoring reliable message type {}", other.type_code());
                    }
                }
            }
        }
    }
}

fn run_connect(cfg: ClientConfig) -> i32 {
    let _ = telemetry::init_tracing("info");
    window::register_normal_window_class(CLASS_NAME, overlay_wndproc)
        .expect("register window class");
    // Open a normal, resizable, minimizable window sized to a comfortable
    // fraction of the desktop instead of a fixed borderless overlay popup.
    let (want_w, want_h) = unsafe {
        let sw = GetSystemMetrics(0);
        let sh = GetSystemMetrics(1);
        let w = ((sw as f64) * 0.78).round() as i32;
        let h = ((sh as f64) * 0.78).round() as i32;
        (
            w.clamp(960, 1600).min(sw.max(960)),
            h.clamp(540, 1000).min(sh.max(540)),
        )
    };
    let hwnd = match window::create_app_window(
        CLASS_NAME,
        "DeskOmega · Remote desktop",
        want_w,
        want_h,
        true,
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[viewer] failed to create viewer window: {e}");
            window::unregister_window_class(CLASS_NAME);
            return 1;
        }
    };
    // Enable frosted glass / acrylic look via DWM: extend frame into client
    // area and use immersive dark mode.
    unsafe {
        let margins = WinRect {
            left: -1,
            top: -1,
            right: -1,
            bottom: -1,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd as *mut c_void, &margins as *const WinRect);
        let dark: i32 = 0;
        let _ = DwmSetWindowAttribute(
            hwnd as *mut c_void,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const i32 as *const c_void,
            core::mem::size_of::<i32>() as u32,
        );
    }
    FEATURE_ALLOWED.store(0, Ordering::SeqCst);
    FEATURE_ACTIVE.store(0, Ordering::SeqCst);
    // Audio and Mic start OFF by default (no leak on connect). Clipboard is
    // enabled only if --clipboard-sync was passed. File Transfer is always
    // desired (gated by the host grant via FEATURE_ALLOWED).
    FEATURE_DESIRED.store(
        if cfg.clipboard_sync {
            Permissions::CLIPBOARD | Permissions::FILE_TRANSFER
        } else {
            Permissions::FILE_TRANSFER
        },
        Ordering::SeqCst,
    );
    unsafe {
        DragAcceptFiles(hwnd as *mut c_void, 1);
        // Fill the available work area so a native 1920x1080 desktop is shown
        // at near-native resolution instead of being squeezed into a small
        // startup window.
        ShowWindow(hwnd as *mut c_void, SW_MAXIMIZE);
        SetForegroundWindow(hwnd as *mut c_void);
        SetFocus(hwnd as *mut c_void);
    }
    // Replace inline checkboxes with a draggable floating dock that expands
    // into pill-shaped toggle buttons for Clipboard, File Transfer, Audio, Mic.
    // Created after maximizing so it anchors to the final on-screen corner.
    create_float_dock(hwnd);
    let (file_send_tx, file_send_rx) = tokio::sync::mpsc::unbounded_channel();
    *file_send_slot() = Some(file_send_tx);
    let (media_state_tx, media_state_rx) = tokio::sync::mpsc::unbounded_channel::<Message>();
    *media_state_slot() = Some(media_state_tx);
    println!(
        "[viewer] DeskOmega viewer running (hwnd=0x{hwnd:X}, resizable window; close to disconnect)"
    );

    FRAME_NOTIFY_PENDING.store(false, Ordering::Release);
    {
        let mut st = render_state();
        *st = RenderState {
            active: true,
            hwnd,
            target_frames: cfg.target_frames,
            bmp_path: cfg.bmp.clone(),
            ..RenderState::default()
        };
    }
    eprintln!(
        "[viewer] connected-viewer mode: target_frames={:?} timeout_ms={} bmp={:?}",
        cfg.target_frames, cfg.timeout_ms, cfg.bmp
    );
    // The timeout only guards automated `--frames N` runs. An interactive
    // session has no completion target and must stay connected until the peer
    // disconnects or the user closes the overlay.
    if cfg.target_frames.is_some() {
        unsafe {
            SetTimer(
                hwnd as *mut c_void,
                TIMER_TIMEOUT_ID,
                cfg.timeout_ms.min(u32::MAX as u64) as u32,
                None,
            );
        }
    }

    let worker_cfg = cfg.clone();
    let worker = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                fail_render(format!("tokio runtime init failed: {e}"));
                return;
            }
        };
        if let Err(e) = rt.block_on(run_client(&worker_cfg, hwnd, file_send_rx, media_state_rx)) {
            eprintln!("[viewer] view session ended with error: {e}");
            fail_render(e);
        } else {
            fail_render("agent connection ended before target frames were painted".into());
        }
    });

    // Optional scripted input self-test: posts real window messages into this
    // overlay so the full wndproc -> input channel -> QUIC -> agent gate/
    // dispatcher/sink path is exercised. Held-key window is 2 s so an operator
    // (or test) can `revoke` via the agent control pipe while a key is held.
    if cfg.input_demo {
        let demo_hwnd = hwnd;
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let ready = {
                    let st = render_state();
                    st.video.is_some() && st.decoded_frames >= 1
                };
                if ready && input_allowed() != 0 {
                    break;
                }
                if Instant::now() > deadline {
                    eprintln!(
                        "[viewer] input-demo: timed out waiting for video + input permission (allowed=0x{:02X})",
                        input_allowed()
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let (cw, ch) = {
                let mut rc = WinRect::zeroed();
                unsafe {
                    GetClientRect(demo_hwnd as *mut c_void, &mut rc);
                }
                (rc.width().max(1), rc.height().max(1))
            };
            let (cx, cy) = (cw / 2, ch / 2);
            let xy = |x: i32, y: i32| -> Lparam { (((y & 0xFFFF) << 16) | (x & 0xFFFF)) as Lparam };
            let post = |msg: u32, wp: Wparam, lp: Lparam| unsafe {
                PostMessageW(demo_hwnd as *mut c_void, msg, wp, lp);
            };
            eprintln!(
                "[viewer] input-demo: posting scripted mouse/keyboard window messages (client {}x{})",
                cw, ch
            );
            post(WM_MOUSEMOVE, 0, xy(cx - 40, cy));
            std::thread::sleep(Duration::from_millis(120));
            post(WM_MOUSEMOVE, 0, xy(cx, cy));
            std::thread::sleep(Duration::from_millis(120));
            post(WM_LBUTTONDOWN, 0, xy(cx, cy));
            std::thread::sleep(Duration::from_millis(100));
            post(WM_LBUTTONUP, 0, xy(cx, cy));
            std::thread::sleep(Duration::from_millis(120));
            post(WM_MOUSEWHEEL, (120u32 << 16) as Wparam, xy(cx, cy));
            std::thread::sleep(Duration::from_millis(150));
            let scan = 0x1Eu32; // 'A' scan code
            let key_down_lp = (1i64 | ((scan as i64) << 16)) as Lparam;
            let key_up_lp = ((key_down_lp as i64) | (1i64 << 30) | (1i64 << 31)) as Lparam;
            post(WM_KEYDOWN, scan as Wparam, key_down_lp);
            eprintln!("[viewer] input-demo: key scan=0x{scan:02X} down (held 2000 ms)");
            std::thread::sleep(Duration::from_millis(2000));
            post(WM_KEYUP, scan as Wparam, key_up_lp);
            eprintln!("[viewer] input-demo: key scan=0x{scan:02X} up; script complete");
        });
    }

    let quit_code = window::run_message_loop();
    unsafe {
        KillTimer(hwnd as *mut c_void, TIMER_TIMEOUT_ID);
    }
    let (code, failed, error, decoded, painted, replaced, completed, server_id, video_summary) = {
        let st = render_state();
        (
            st.exit_code,
            st.failed,
            st.error.clone(),
            st.decoded_frames,
            st.painted_frames,
            st.replaced_frames,
            st.completed,
            st.server_device_id.clone(),
            st.video
                .as_ref()
                .map(|v| format!("{} {}x{} @{}fps", v.codec, v.width, v.height, v.fps)),
        )
    };
    eprintln!(
        "[viewer] view summary: server_device_id={:?} video={:?} decoded_frames={} painted_frames={} replaced_stale_frames={} completed={} failed={} error={:?}",
        server_id, video_summary, decoded, painted, replaced, completed, failed, error
    );
    {
        let mut st = render_state();
        st.active = false;
        st.frame = None;
    }
    // Give the network worker a moment to send QUIC CONNECTION_CLOSE so the
    // agent can promptly record `session.ended` (bounded by its own polling).
    let _ = worker.join();
    FRAME_NOTIFY_PENDING.store(false, Ordering::Release);
    FEATURE_ALLOWED.store(0, Ordering::SeqCst);
    FEATURE_ACTIVE.store(0, Ordering::SeqCst);
    FEATURE_DESIRED.store(0, Ordering::SeqCst);
    *file_send_slot() = None;
    unsafe {
        DragAcceptFiles(hwnd as *mut c_void, 0);
    }
    window::destroy_window(hwnd);
    window::unregister_window_class(CLASS_NAME);
    if failed {
        code.max(1)
    } else if code != 0 {
        code
    } else {
        quit_code
    }
}

fn run_smoke() -> i32 {
    let class = "DeskOmegaViewerSmokeWindow";
    if let Err(e) = window::register_window_class(class, overlay_wndproc) {
        eprintln!("[viewer] smoke: register_window_class failed: {e}");
        return 1;
    }
    let hwnd = match window::create_window(class, "DeskOmega Smoke Overlay", 360, 120, true) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[viewer] smoke: create_window failed (no interactive desktop?): {e}");
            window::unregister_window_class(class);
            return 1;
        }
    };

    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut check = |name: &str, ok: bool, detail: String| {
        if ok {
            passed += 1;
            println!("[viewer] smoke PASS {name}: {detail}");
        } else {
            failed += 1;
            println!("[viewer] smoke FAIL {name}: {detail}");
        }
    };

    let config = OverlayConfig::default();
    let style_result = apply_overlay_styles(hwnd, &config);
    let ex = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    let required = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED;
    check(
        "apply_overlay_styles",
        style_result.is_ok(),
        format!("result={style_result:?}"),
    );
    check(
        "exstyle_topmost_toolwindow_layered",
        (ex & required) == required,
        format!("exstyle=0x{ex:X} required=0x{required:X}"),
    );
    check(
        "not_click_through_by_default",
        (ex & WS_EX_TRANSPARENT) == 0,
        format!(
            "WS_EX_TRANSPARENT bit set = {}",
            (ex & WS_EX_TRANSPARENT) != 0
        ),
    );

    let alpha = current_opacity(hwnd);
    check(
        "initial_opacity_160",
        alpha == Ok(PRESET_LOW),
        format!("alpha={alpha:?}"),
    );

    let up = step_opacity(hwnd, OPACITY_STEP);
    let after_up = current_opacity(hwnd);
    check(
        "opacity_up_step_15",
        up == Ok(PRESET_LOW + 15) && after_up == Ok(PRESET_LOW + 15),
        format!("step returned {up:?}, current {after_up:?}"),
    );

    let down = step_opacity(hwnd, -OPACITY_STEP);
    check(
        "opacity_down_step_15",
        down == Ok(PRESET_LOW) && current_opacity(hwnd) == Ok(PRESET_LOW),
        format!("step returned {down:?}"),
    );

    let ct_on = set_click_through(hwnd, true);
    let ex_ct = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    check(
        "click_through_enable_sets_WS_EX_TRANSPARENT",
        ct_on.is_ok() && is_click_through(hwnd) == Ok(true) && (ex_ct & WS_EX_TRANSPARENT) != 0,
        format!("result={ct_on:?} exstyle=0x{ex_ct:X}"),
    );
    let ct_off = set_click_through(hwnd, false);
    check(
        "click_through_disable_clears_WS_EX_TRANSPARENT",
        ct_off.is_ok() && is_click_through(hwnd) == Ok(false),
        format!("result={ct_off:?}"),
    );

    let build = current_os_build();
    let os_supported = check_wda_supported();
    let expected_affinity = if os_supported {
        WDA_EXCLUDEFROMCAPTURE
    } else {
        WDA_MONITOR
    };
    let affinity = current_capture_affinity(hwnd);
    check(
        "capture_exclusion_affinity",
        affinity == Ok(expected_affinity),
        format!(
            "build={build:?} os_supported={os_supported} affinity={:?} expected=0x{expected_affinity:X}",
            affinity.as_ref().map(|a| format!("0x{a:X}")).unwrap_or_else(|e| format!("err({e})"))
        ),
    );

    let visible_before = overlay_win32::is_visible(hwnd);
    let hidden = toggle_visibility(hwnd);
    let visible_after_hide = overlay_win32::is_visible(hwnd);
    let shown = toggle_visibility(hwnd);
    let visible_after_show = overlay_win32::is_visible(hwnd);
    check(
        "visibility_toggle_hide_show",
        visible_before
            && hidden == Ok(false)
            && !visible_after_hide
            && shown == Ok(true)
            && visible_after_show,
        format!(
            "before={visible_before} hidden={hidden:?} after_hide={visible_after_hide} shown={shown:?} after_show={visible_after_show}"
        ),
    );

    // Hotkeys are a global resource: registering them is best-effort in smoke.
    let hotkeys = default_hotkeys();
    match register_hotkeys(hwnd, &hotkeys) {
        Ok(()) => {
            println!(
                "[viewer] smoke INFO hotkeys: registered all 5 default hotkeys, then unregistered"
            );
            unregister_hotkeys(hwnd, &hotkeys);
        }
        Err(e) => {
            println!("[viewer] smoke INFO hotkeys: could not register ({e}); likely already in use by another app");
        }
    }

    window::destroy_window(hwnd);
    window::unregister_window_class(class);
    println!("[viewer] smoke summary: {passed} passed, {failed} failed");
    if failed == 0 {
        0
    } else {
        1
    }
}

fn print_help() {
    println!("DeskOmega viewer");
    println!("USAGE:");
    println!("  viewer            Host the stealth overlay window and serve global hotkeys");
    println!("  viewer --smoke    Run automated overlay self-test and exit");
    println!(
        "  viewer --connect <ip:port> (--connection-id <6-char> | --cert <der-file> | --fingerprint <sha256hex>)"
    );
    println!("         [--server-key <ed25519-pubkey-hex>] [--frames <N>] [--bmp <path>]");
    println!("         [--timeout-ms <ms>] [--control] [--input-demo]");
    println!("         [--identity <file>] [--password-stdin]");
    println!("         [--send-clipboard <text>] [--send-clipboard-local] [--send-file <path>]...");
    println!("         [--chat <text>]... [--chat-stdin] [--audio-mic] [--no-audio]");
    println!("         [--tunnel-listen <ip:port> --tunnel-target <host:port>] [--tunnel-remote]");
    println!("         [--printer-dir <dir>] [--clipboard-sync] [--receive-dir <dir>]");
    println!("                    Connect to an agent, authenticate, decode and render live video");
    println!("                    --control lets the overlay send keyboard/mouse input when the");
    println!("                    agent-issued grant allows it (overlay window must have focus);");
    println!(
        "                    --input-demo posts a scripted input sequence for automated tests"
    );
    println!("                    --password-stdin reads one unattended password line from stdin");
    println!("                    (zeroized; used only if the agent sends PasswordChallenge);");
    println!("                    --identity overrides the DPAPI-protected identity file");
    println!(
        "                    --chat-stdin reads chat lines from stdin after connect and sends"
    );
    println!("                    them to the agent; incoming agent chat is displayed and acked;");
    println!("                    --send-clipboard/--send-file/--chat send Phase 9 requests");
    println!("                    over reliable channels (agent grant required);");
    println!("                    --send-clipboard-local reads the local clipboard first;");
    println!("                    audio playback is automatic when the grant allows Audio");
    println!("                    (--no-audio disables it); --audio-mic streams microphone Opus");
    println!(
        "                    --tunnel-listen/--tunnel-target open an isolated reverse TCP tunnel"
    );
    println!("                    (requires explicit TcpTunnel grant; agent must be started with --allow-tunnel);");
    println!("                    --tunnel-remote permits non-loopback tunnel destination hosts;");
    println!("                    --printer-dir spools verified PrintJob redirections (FileTransfer grant)");
    println!("                    --clipboard-sync mirrors clipboard changes both ways (Clipboard grant)");
    println!("                    --receive-dir accepts agent --send-file transfers (FileTransfer grant)");
    println!("  viewer --show-identity [--identity <file>]");
    println!("                    Print this viewer's persistent device_id + Ed25519 public key");
    println!("                    (pair it on the agent with: agent --pair <public_key>)");
    println!("  viewer --help     Show this help");
    println!("  viewer --version  Show version");
    println!();
    println!("Connected mode verifies the agent's TLS certificate against a 6-character");
    println!("Connection ID, its raw DER file, or its 64-hex SHA-256 fingerprint (printed by");
    println!("`agent`) and optionally pins the agent's Ed25519 key.");
    println!("The viewer's Ed25519 identity is persisted DPAPI-protected at");
    println!("%LOCALAPPDATA%\\DeskOmega\\viewer-identity.bin so pairing survives restarts.");
    println!("Hotkeys (when running interactively):");
    println!("  Ctrl+Alt+Up/Down  opacity +-15 (clamped 0..=255)");
    println!("  Ctrl+Alt+O        toggle opacity preset 160 <-> 255");
    println!("  Ctrl+Alt+T        toggle mouse click-through (WS_EX_TRANSPARENT)");
    println!("  Ctrl+Alt+H        hide / show overlay (SW_HIDE / SW_SHOWNOACTIVATE)");
}

fn parse_cert_file(path: &str) -> Result<Vec<u8>, String> {
    let der =
        std::fs::read(path).map_err(|e| format!("failed to read certificate '{path}': {e}"))?;
    if der.is_empty() {
        return Err(format!("certificate file '{path}' is empty"));
    }
    if der.starts_with(b"-----BEGIN") {
        return Err(format!(
            "'{path}' is PEM; pass the raw DER file written by `agent --cert-out`"
        ));
    }
    Ok(der)
}

fn run_show_identity(args: &[String]) -> i32 {
    let mut identity_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--show-identity" => {}
            "--identity" => {
                i += 1;
                match args.get(i) {
                    Some(v) => identity_path = Some(PathBuf::from(v)),
                    None => {
                        eprintln!("viewer: --identity requires a file path");
                        return 2;
                    }
                }
            }
            other => {
                eprintln!("viewer: unknown argument '{other}' for --show-identity");
                return 2;
            }
        }
        i += 1;
    }
    let path = match identity_path {
        Some(p) => p,
        None => match store::default_data_path("viewer-identity.bin") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("viewer: {e}");
                return 1;
            }
        },
    };
    match store::load_or_create_identity(&path) {
        Ok((identity, created)) => {
            println!("device_id: {}", identity.device_id());
            println!(
                "public_key: {}",
                security::hex_encode(&identity.public_key())
            );
            println!(
                "identity_file: {} ({})",
                path.display(),
                if created { "created" } else { "loaded" }
            );
            0
        }
        Err(e) => {
            eprintln!(
                "viewer: cannot load identity {} (failing closed): {e}",
                path.display()
            );
            1
        }
    }
}

fn read_password_stdin() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let n = lock
        .read_line(&mut line)
        .map_err(|e| format!("failed to read password from stdin: {e}"))?;
    if n == 0 {
        return Err("--password-stdin: no password provided on stdin".into());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("--password-stdin: password must not be empty".into());
    }
    Ok(line)
}

/// Returns either a connected-mode config or None for legacy modes.
fn parse_connect_args(args: &[String]) -> Result<Option<ClientConfig>, String> {
    if !args.iter().any(|a| a == "--connect") {
        return Ok(None);
    }
    let mut connect: Option<SocketAddr> = None;
    let mut cert_der: Option<Vec<u8>> = None;
    let mut fingerprint: Option<[u8; 32]> = None;
    let mut connection_code: Option<String> = None;
    let mut server_key: Option<[u8; 32]> = None;
    let mut target_frames: Option<u64> = None;
    let mut bmp: Option<PathBuf> = None;
    let mut timeout_ms: u64 = 30_000;
    let mut control = false;
    let mut input_demo = false;
    let mut identity_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut clipboard: Option<String> = None;
    let mut clipboard_local = false;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut chat: Vec<String> = Vec::new();
    let mut chat_stdin = false;
    let mut audio_mic = false;
    let mut no_audio = false;
    let mut tunnel_listen: Option<SocketAddr> = None;
    let mut tunnel_target: Option<(String, u16)> = None;
    let mut tunnel_remote = false;
    let mut printer_dir: Option<PathBuf> = None;
    let mut clipboard_sync = false;
    let mut receive_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--connect" => {
                i += 1;
                let value = args.get(i).ok_or("--connect requires an address")?;
                connect = Some(
                    value
                        .parse()
                        .map_err(|e| format!("invalid --connect address '{value}': {e}"))?,
                );
            }
            "--cert" => {
                i += 1;
                let value = args.get(i).ok_or("--cert requires a file path")?;
                cert_der = Some(parse_cert_file(value)?);
            }
            "--fingerprint" => {
                i += 1;
                let value = args.get(i).ok_or("--fingerprint requires 64 hex chars")?;
                fingerprint = Some(
                    parse_hex_key::<32>(value)
                        .ok_or("--fingerprint must be 64 hex characters (SHA-256)")?,
                );
            }
            "--connection-id" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--connection-id requires a 6-character code")?;
                connection_code = Some(
                    protocol::normalize_connection_code(value)
                        .ok_or("--connection-id must be 6 characters from the Connection ID alphabet (no 0, 1, I, O)")?,
                );
            }
            "--server-key" => {
                i += 1;
                let value = args.get(i).ok_or("--server-key requires 64 hex chars")?;
                server_key = Some(
                    parse_hex_key::<32>(value)
                        .ok_or("--server-key must be 64 hex characters (Ed25519 public key)")?,
                );
            }
            "--frames" => {
                i += 1;
                let value = args.get(i).ok_or("--frames requires a count")?;
                let n: u64 = value
                    .parse()
                    .map_err(|e| format!("invalid --frames '{value}': {e}"))?;
                if n == 0 {
                    return Err("--frames must be >= 1".into());
                }
                target_frames = Some(n);
            }
            "--bmp" => {
                i += 1;
                let value = args.get(i).ok_or("--bmp requires a file path")?;
                bmp = Some(PathBuf::from(value));
            }
            "--timeout-ms" => {
                i += 1;
                let value = args.get(i).ok_or("--timeout-ms requires milliseconds")?;
                timeout_ms = value
                    .parse()
                    .map_err(|e| format!("invalid --timeout-ms '{value}': {e}"))?;
                if timeout_ms < 100 {
                    return Err("--timeout-ms must be >= 100".into());
                }
            }
            "--control" => control = true,
            "--input-demo" => input_demo = true,
            "--identity" => {
                i += 1;
                let value = args.get(i).ok_or("--identity requires a file path")?;
                identity_path = Some(PathBuf::from(value));
            }
            "--password-stdin" => password_stdin = true,
            "--send-clipboard" => {
                i += 1;
                let value = args.get(i).ok_or("--send-clipboard requires text")?;
                clipboard = Some(value.clone());
            }
            "--send-clipboard-local" => clipboard_local = true,
            "--send-file" => {
                i += 1;
                let value = args.get(i).ok_or("--send-file requires a file path")?;
                files.push(PathBuf::from(value));
            }
            "--chat" => {
                i += 1;
                let value = args.get(i).ok_or("--chat requires message text")?;
                chat.push(value.clone());
            }
            "--chat-stdin" => chat_stdin = true,
            "--audio-mic" => audio_mic = true,
            "--no-audio" => no_audio = true,
            "--tunnel-listen" => {
                i += 1;
                let value = args.get(i).ok_or("--tunnel-listen requires <ip:port>")?;
                tunnel_listen = Some(
                    value
                        .parse()
                        .map_err(|e| format!("invalid --tunnel-listen '{value}': {e}"))?,
                );
            }
            "--tunnel-target" => {
                i += 1;
                let value = args.get(i).ok_or("--tunnel-target requires <host:port>")?;
                tunnel_target = Some(
                    tunnel::parse_host_port(value)
                        .map_err(|e| format!("invalid --tunnel-target '{value}': {e}"))?,
                );
            }
            "--tunnel-remote" => tunnel_remote = true,
            "--printer-dir" => {
                i += 1;
                let value = args.get(i).ok_or("--printer-dir requires a directory")?;
                printer_dir = Some(PathBuf::from(value));
            }
            "--clipboard-sync" => clipboard_sync = true,
            "--receive-dir" => {
                i += 1;
                let value = args.get(i).ok_or("--receive-dir requires a directory")?;
                receive_dir = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument '{other}' for --connect mode")),
        }
        i += 1;
    }
    let connect = connect.ok_or("--connect requires an address")?;
    let pin = match (cert_der, fingerprint, connection_code) {
        (Some(der), None, None) => CertPin::Der(der),
        (None, Some(fp), None) => CertPin::Sha256(fp),
        (None, None, Some(code)) => CertPin::ConnectionCode(code),
        (None, None, None) => {
            return Err(
                "connected mode requires --connection-id <6-char>, --cert <der-file>, or --fingerprint <sha256hex>".into(),
            )
        }
        _ => {
            return Err(
                "pass only one of --connection-id, --cert, or --fingerprint".into(),
            )
        }
    };
    if bmp.is_some() && target_frames.is_none() {
        return Err("--bmp requires --frames <N> so the viewer knows when to save".into());
    }
    if input_demo && !control {
        return Err("--input-demo requires --control".into());
    }
    if tunnel_listen.is_some() != tunnel_target.is_some() {
        return Err(
            "--tunnel-listen <ip:port> and --tunnel-target <host:port> must be supplied together"
                .into(),
        );
    }
    Ok(Some(ClientConfig {
        connect,
        pin,
        server_key,
        target_frames,
        bmp,
        timeout_ms,
        control,
        input_demo,
        identity_path,
        password_stdin,
        password: None,
        clipboard,
        clipboard_local,
        files,
        chat,
        chat_stdin,
        audio_mic,
        no_audio,
        tunnel_listen,
        tunnel_target,
        tunnel_remote,
        printer_dir,
        clipboard_sync,
        receive_dir,
    }))
}

fn main() {
    // Render at physical pixels so Windows display scaling does not blur the
    // remote desktop or shrink the initial window below native HD size.
    unsafe {
        SetProcessDPIAware();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("--smoke") => run_smoke(),
        Some("--help") | Some("-h") => {
            print_help();
            0
        }
        Some("--version") | Some("-V") => {
            println!("viewer {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("--show-identity") => run_show_identity(&args),
        Some("--connect") => match parse_connect_args(&args) {
            Ok(Some(mut cfg)) => {
                if cfg.password_stdin {
                    match read_password_stdin() {
                        Ok(pw) => {
                            cfg.password = Some(pw);
                            run_connect(cfg)
                        }
                        Err(e) => {
                            eprintln!("viewer: {e}");
                            2
                        }
                    }
                } else {
                    run_connect(cfg)
                }
            }
            Ok(None) => 0,
            Err(e) => {
                eprintln!("viewer: {e}\n");
                print_help();
                2
            }
        },
        Some(other) => {
            eprintln!("viewer: unknown argument '{other}'\n");
            print_help();
            2
        }
        None => run_overlay(),
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn input_queue_coalesces_only_trailing_mouse_moves_and_keeps_order() {
        let queue = InputQueue::new();
        queue.push(Message::MouseMove { seq: 1, x: 1, y: 1 });
        queue.push(Message::MouseMove { seq: 2, x: 2, y: 2 });
        {
            let q = queue.queue.lock().unwrap();
            assert_eq!(q.len(), 1);
            assert!(matches!(
                q.front(),
                Some(Message::MouseMove { seq: 2, x: 2, y: 2 })
            ));
        }
        queue.push(Message::MouseButton {
            seq: 3,
            button: 0,
            down: true,
        });
        queue.push(Message::MouseMove { seq: 4, x: 4, y: 4 });
        queue.push(Message::MouseMove { seq: 5, x: 5, y: 5 });
        queue.push(Message::KeyEvent {
            seq: 6,
            scan_code: 30,
            key_down: true,
        });
        queue.push(Message::KeyEvent {
            seq: 7,
            scan_code: 30,
            key_down: false,
        });
        let q = queue.queue.lock().unwrap();
        let seqs: Vec<u64> = q
            .iter()
            .map(|m| match m {
                Message::MouseMove { seq, .. }
                | Message::MouseButton { seq, .. }
                | Message::KeyEvent { seq, .. } => *seq,
                other => panic!("unexpected message {other:?}"),
            })
            .collect();
        // The trailing move 4 was replaced by move 5, while move 2 (queued
        // before the button) and every button/key event remain in order.
        assert_eq!(seqs, vec![2, 3, 5, 6, 7]);
    }

    #[test]
    fn pending_mouse_move_drain_keeps_following_input_in_order() {
        let queue = InputQueue::new();
        queue.push(Message::MouseMove { seq: 1, x: 1, y: 1 });
        queue.push(Message::MouseMove { seq: 2, x: 2, y: 2 });
        assert!(matches!(
            queue.take_pending_mouse_move(),
            Some(Message::MouseMove { seq: 2, x: 2, y: 2 })
        ));
        queue.push(Message::MouseMove { seq: 3, x: 3, y: 3 });
        queue.push(Message::MouseButton {
            seq: 4,
            button: 0,
            down: true,
        });
        queue.push(Message::MouseMove { seq: 5, x: 5, y: 5 });
        assert!(matches!(
            queue.take_pending_mouse_move(),
            Some(Message::MouseMove { seq: 3, x: 3, y: 3 })
        ));
        let pending = queue.queue.lock().unwrap();
        assert!(matches!(
            pending.front(),
            Some(Message::MouseButton { seq: 4, .. })
        ));
        assert!(matches!(
            pending.get(1),
            Some(Message::MouseMove { seq: 5, .. })
        ));
    }

    #[test]
    fn cli_parses_chat_stdin_clipboard_sync_and_receive_dir() {
        let base = ["--connect", "127.0.0.1:4595", "--cert", "missing.der"];
        // Without --connect the legacy modes return Ok(None).
        assert!(parse_connect_args(&args(&["--help"])).unwrap().is_none());
        // Missing cert file is rejected.
        assert!(parse_connect_args(&args(&base)).is_err());

        let cfg = parse_connect_args(&args(&[
            "--connect",
            "127.0.0.1:4595",
            "--fingerprint",
            &"ab".repeat(32),
            "--chat",
            "hello",
            "--chat-stdin",
            "--clipboard-sync",
            "--receive-dir",
            "recv",
            "--printer-dir",
            "spool",
            "--send-file",
            "Cargo.toml",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.chat, vec!["hello".to_string()]);
        assert!(cfg.chat_stdin);
        assert!(cfg.clipboard_sync);
        assert_eq!(cfg.receive_dir, Some(PathBuf::from("recv")));
        assert_eq!(cfg.printer_dir, Some(PathBuf::from("spool")));
        assert_eq!(cfg.files, vec![PathBuf::from("Cargo.toml")]);

        // Defaults are off.
        let cfg = parse_connect_args(&args(&[
            "--connect",
            "127.0.0.1:4595",
            "--fingerprint",
            &"ab".repeat(32),
        ]))
        .unwrap()
        .unwrap();
        assert!(!cfg.chat_stdin);
        assert!(!cfg.clipboard_sync);
        assert_eq!(cfg.receive_dir, None);
        assert!(cfg.chat.is_empty());

        // 6-character Connection IDs accept lowercase and normalize to uppercase.
        let cfg = parse_connect_args(&args(&[
            "--connect",
            "127.0.0.1:4595",
            "--connection-id",
            " ab2cd3 ",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.pin, CertPin::ConnectionCode("AB2CD3".into()));
        assert!(parse_connect_args(&args(&[
            "--connect",
            "127.0.0.1:4595",
            "--connection-id",
            "SHORT",
        ]))
        .is_err());
        assert!(parse_connect_args(&args(&[
            "--connect",
            "127.0.0.1:4595",
            "--connection-id",
            "AB2CD3",
            "--fingerprint",
            &"ab".repeat(32),
        ]))
        .is_err());

        // Flags requiring values reject a missing value.
        for flag in [
            "--chat-stdin",
            "--send-clipboard",
            "--send-file",
            "--printer-dir",
            "--receive-dir",
        ] {
            let mut a = args(&[
                "--connect",
                "127.0.0.1:4595",
                "--fingerprint",
                &"ab".repeat(32),
            ]);
            if flag == "--chat-stdin" {
                // --chat-stdin is a switch (no value) and must parse.
                a.push(flag.into());
                assert!(parse_connect_args(&a).is_ok(), "--chat-stdin should parse");
            } else {
                a.push(flag.into());
                assert!(
                    parse_connect_args(&a).is_err(),
                    "{flag} without value must fail"
                );
            }
        }
    }

    #[test]
    fn feature_controls_follow_host_mask_and_resume_desired_state() {
        FEATURE_ALLOWED.store(0, Ordering::SeqCst);
        FEATURE_ACTIVE.store(0, Ordering::SeqCst);
        FEATURE_DESIRED.store(
            Permissions::CLIPBOARD | Permissions::FILE_TRANSFER,
            Ordering::SeqCst,
        );
        update_feature_controls(0, Permissions::CLIPBOARD | Permissions::FILE_TRANSFER);
        assert!(feature_enabled(Permissions::CLIPBOARD));
        assert!(feature_enabled(Permissions::FILE_TRANSFER));

        // Host narrows live: clipboard only -> files become inactive.
        update_feature_controls(0, Permissions::CLIPBOARD);
        assert!(feature_enabled(Permissions::CLIPBOARD));
        assert!(!feature_enabled(Permissions::FILE_TRANSFER));

        // Host restores files: the viewer's desired state is still on, so the
        // feature resumes automatically without reconnecting.
        update_feature_controls(0, Permissions::CLIPBOARD | Permissions::FILE_TRANSFER);
        assert!(feature_enabled(Permissions::FILE_TRANSFER));

        // A viewer-local disable persists across a host mask round trip.
        FEATURE_DESIRED.fetch_and(!Permissions::CLIPBOARD, Ordering::SeqCst);
        update_feature_controls(0, Permissions::CLIPBOARD | Permissions::FILE_TRANSFER);
        assert!(!feature_enabled(Permissions::CLIPBOARD));
        assert!(feature_enabled(Permissions::FILE_TRANSFER));

        // Clearing the host mask ends all active features.
        update_feature_controls(0, 0);
        assert!(!feature_enabled(Permissions::CLIPBOARD));
        assert!(!feature_enabled(Permissions::FILE_TRANSFER));
        assert_eq!(FEATURE_ALLOWED.load(Ordering::SeqCst), 0);
        FEATURE_DESIRED.store(0, Ordering::SeqCst);
    }
}
