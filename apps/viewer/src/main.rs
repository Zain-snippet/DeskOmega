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
const FEATURE_CLIPBOARD_CHECKBOX_ID: u32 = 10;
const FEATURE_FILES_CHECKBOX_ID: u32 = 11;
const FEATURE_AUDIO_CHECKBOX_ID: u32 = 12;
const FEATURE_MIC_CHECKBOX_ID: u32 = 13;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BN_CLICKED: u16 = 0;
const MAX_DROP_FILES: usize = 64;

/// IDs for the floating toggle icon and its pill buttons.
const FLOAT_ICON_ID: u32 = 100;
const FLOAT_PILL_CLIPBOARD_ID: u32 = 101;
const FLOAT_PILL_FILES_ID: u32 = 102;
const FLOAT_PILL_AUDIO_ID: u32 = 103;
const FLOAT_PILL_MIC_ID: u32 = 104;

/// Opacity for the floating toggle icon (75 %).
const FLOAT_ICON_ALPHA: u8 = 191;

static FEATURE_ALLOWED: AtomicU16 = AtomicU16::new(0);
static FEATURE_ACTIVE: AtomicU16 = AtomicU16::new(0);
/// Viewer-local checkbox preference (survives a temporary host permission
/// disable so re-enabling resumes automatically without reconnecting).
static FEATURE_DESIRED: AtomicU16 = AtomicU16::new(0);
static CLIPBOARD_FEATURE_HWND: AtomicIsize = AtomicIsize::new(0);
static FILE_FEATURE_HWND: AtomicIsize = AtomicIsize::new(0);
/// HWND of the draggable floating icon window (0 until created).
static FLOAT_ICON_HWND: AtomicIsize = AtomicIsize::new(0);
/// HWNDs of the four pill-shaped toggle buttons (0 until created).
static FLOAT_PILL_CLIPBOARD_HWND: AtomicIsize = AtomicIsize::new(0);
static FLOAT_PILL_FILES_HWND: AtomicIsize = AtomicIsize::new(0);
static FLOAT_PILL_AUDIO_HWND: AtomicIsize = AtomicIsize::new(0);
static FLOAT_PILL_MIC_HWND: AtomicIsize = AtomicIsize::new(0);
/// Whether the pill buttons are currently expanded (visible).
static FLOAT_PILLS_EXPANDED: AtomicBool = AtomicBool::new(false);
/// Last known cursor position for drag tracking (packed x|y screen coords).
static FLOAT_DRAG_LAST: AtomicU64 = AtomicU64::new(0);
/// Offset of the click point from the icon's top-left corner (packed x|y).
static FLOAT_DRAG_OFFSET: AtomicU64 = AtomicU64::new(0);
/// Lazily-created audio playout (set when Audio toggle is turned ON).
static AUDIO_PLAYOUT: OnceLock<Mutex<Option<audio::AudioPlayout>>> = OnceLock::new();
/// Lazily-created audio player (set when Audio toggle is turned ON).
static AUDIO_PLAYER: OnceLock<Mutex<Option<audio::AudioPlayer>>> = OnceLock::new();
/// Stop flag for the mic worker (set when Mic toggle is turned ON).
static MIC_STOP: OnceLock<AtomicBool> = OnceLock::new();
/// Mic worker guard (set when Mic toggle is turned ON).
static MIC_GUARD: OnceLock<Mutex<Option<MicGuard>>> = OnceLock::new();
/// Stored QUIC connection for lazy mic/audio startup.
static AUDIO_CONN: OnceLock<Mutex<Option<quinn::Connection>>> = OnceLock::new();
/// Stored session epoch for lazy mic/audio startup.
static AUDIO_EPOCH: OnceLock<AtomicU64> = OnceLock::new();
/// Stored session grant for lazy mic/audio startup.
static AUDIO_GRANT: OnceLock<Mutex<Option<SessionGrant>>> = OnceLock::new();
/// Current icon top-left corner (packed x|y screen coordinates).
static FLOAT_ICON_POS: AtomicU64 = AtomicU64::new(0);
/// Whether the icon is currently being dragged.
static FLOAT_ICON_DRAGGING: AtomicBool = AtomicBool::new(false);
/// Icon size in pixels.
const FLOAT_ICON_SIZE: i32 = 40;
static FILE_SEND_TX: OnceLock<Mutex<Option<tokio::sync::mpsc::UnboundedSender<PathBuf>>>> =
    OnceLock::new();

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

fn set_feature_enabled(bit: u16, enabled: bool) {
    if enabled {
        FEATURE_ACTIVE.fetch_or(bit, Ordering::SeqCst);
    } else {
        FEATURE_ACTIVE.fetch_and(!bit, Ordering::SeqCst);
    }
}

fn feature_enabled(bit: u16) -> bool {
    FEATURE_ACTIVE.load(Ordering::SeqCst) & bit != 0
}

fn update_feature_controls(hwnd: Hwnd, permissions: u16) {
    FEATURE_ALLOWED.store(permissions, Ordering::SeqCst);
    let desired = FEATURE_DESIRED.load(Ordering::SeqCst);
    let clipboard_allowed = permissions & Permissions::CLIPBOARD != 0;
    let files_allowed = permissions & Permissions::FILE_TRANSFER != 0;
    let audio_allowed = permissions & Permissions::AUDIO != 0;
    let mic_allowed = permissions & Permissions::MIC != 0;
    let clipboard_active = clipboard_allowed && desired & Permissions::CLIPBOARD != 0;
    let files_active = files_allowed && desired & Permissions::FILE_TRANSFER != 0;
    let audio_active = audio_allowed && desired & Permissions::AUDIO != 0;
    let mic_active = mic_allowed && desired & Permissions::MIC != 0;
    let mut active = 0u16;
    if clipboard_active {
        active |= Permissions::CLIPBOARD;
    }
    if files_active {
        active |= Permissions::FILE_TRANSFER;
    }
    if audio_active {
        active |= Permissions::AUDIO;
    }
    if mic_active {
        active |= Permissions::MIC;
    }
    FEATURE_ACTIVE.store(active, Ordering::SeqCst);
    unsafe {
        let clipboard = CLIPBOARD_FEATURE_HWND.load(Ordering::SeqCst);
        let files = FILE_FEATURE_HWND.load(Ordering::SeqCst);
        if clipboard != 0 {
            EnableWindow(clipboard as *mut c_void, i32::from(clipboard_allowed));
            SendMessageW(
                clipboard as *mut c_void,
                BM_SETCHECK,
                usize::from(clipboard_active),
                0,
            );
        }
        if files != 0 {
            EnableWindow(files as *mut c_void, i32::from(files_allowed));
            SendMessageW(
                files as *mut c_void,
                BM_SETCHECK,
                usize::from(files_active),
                0,
            );
        }
        // Update floating pill buttons (if created).
        let pill_clip = FLOAT_PILL_CLIPBOARD_HWND.load(Ordering::SeqCst);
        let pill_files = FLOAT_PILL_FILES_HWND.load(Ordering::SeqCst);
        let pill_audio = FLOAT_PILL_AUDIO_HWND.load(Ordering::SeqCst);
        let pill_mic = FLOAT_PILL_MIC_HWND.load(Ordering::SeqCst);
        if pill_clip != 0 {
            EnableWindow(pill_clip as *mut c_void, i32::from(clipboard_allowed));
            SendMessageW(
                pill_clip as *mut c_void,
                BM_SETCHECK,
                usize::from(clipboard_active),
                0,
            );
        }
        if pill_files != 0 {
            EnableWindow(pill_files as *mut c_void, i32::from(files_allowed));
            SendMessageW(
                pill_files as *mut c_void,
                BM_SETCHECK,
                usize::from(files_active),
                0,
            );
        }
        if pill_audio != 0 {
            EnableWindow(pill_audio as *mut c_void, i32::from(audio_allowed));
            SendMessageW(
                pill_audio as *mut c_void,
                BM_SETCHECK,
                usize::from(audio_active),
                0,
            );
        }
        if pill_mic != 0 {
            EnableWindow(pill_mic as *mut c_void, i32::from(mic_allowed));
            SendMessageW(
                pill_mic as *mut c_void,
                BM_SETCHECK,
                usize::from(mic_active),
                0,
            );
        }
        let _ = hwnd;
    }
}

fn handle_feature_toggle(hwnd: Hwnd, command_id: u32, control: Hwnd) {
    let (bit, permission, label) = match command_id {
        FEATURE_CLIPBOARD_CHECKBOX_ID | FLOAT_PILL_CLIPBOARD_ID => {
            (Permissions::CLIPBOARD, Permissions::CLIPBOARD, "clipboard")
        }
        FEATURE_FILES_CHECKBOX_ID | FLOAT_PILL_FILES_ID => (
            Permissions::FILE_TRANSFER,
            Permissions::FILE_TRANSFER,
            "file transfer",
        ),
        FEATURE_AUDIO_CHECKBOX_ID | FLOAT_PILL_AUDIO_ID => {
            (Permissions::AUDIO, Permissions::AUDIO, "audio")
        }
        FEATURE_MIC_CHECKBOX_ID | FLOAT_PILL_MIC_ID => (Permissions::MIC, Permissions::MIC, "mic"),
        _ => return,
    };
    let checked = unsafe { SendMessageW(control as *mut c_void, BM_GETCHECK, 0, 0) != 0 };
    if checked && FEATURE_ALLOWED.load(Ordering::SeqCst) & permission == 0 {
        unsafe { SendMessageW(control as *mut c_void, BM_SETCHECK, 0, 0) };
        return;
    }
    if checked {
        FEATURE_DESIRED.fetch_or(bit, Ordering::SeqCst);
    } else {
        FEATURE_DESIRED.fetch_and(!bit, Ordering::SeqCst);
    }
    set_feature_enabled(bit, checked);
    eprintln!(
        "[viewer] session feature {label} {}",
        if checked { "enabled" } else { "disabled" }
    );

    // Lazily start/stop audio playback when the Audio toggle changes.
    if bit == Permissions::AUDIO {
        if checked {
            start_audio_playback();
        } else {
            stop_audio_playback();
        }
    }

    // Lazily start/stop mic capture when the Mic toggle changes.
    if bit == Permissions::MIC {
        if checked {
            start_mic_capture();
        } else {
            stop_mic_capture();
        }
    }

    unsafe {
        InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0);
    }
}

/// Lazily create audio playout + player when the Audio toggle is turned ON.
fn start_audio_playback() {
    let audio_granted = AUDIO_GRANT
        .get()
        .and_then(|g| g.lock().ok())
        .map(|g| {
            g.as_ref()
                .map(|g| {
                    g.require(
                        unix_ms(),
                        AUDIO_EPOCH
                            .get()
                            .map(|e| e.load(Ordering::SeqCst))
                            .unwrap_or(0),
                        Capability::Audio,
                    )
                    .is_ok()
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !audio_granted {
        eprintln!("[viewer] audio playback: host grant does not permit Audio");
        return;
    }
    if AUDIO_PLAYOUT.get().is_some() && AUDIO_PLAYER.get().is_some() {
        return; // already running
    }
    let playout = match audio::AudioPlayout::new(8) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[viewer] audio playout unavailable: {e}");
            return;
        }
    };
    let player = match audio::AudioPlayer::start() {
        Ok(p) => {
            eprintln!(
                "[viewer] audio playback started: device_rate={}Hz channels={}",
                p.device_rate(),
                p.device_channels()
            );
            p
        }
        Err(e) => {
            eprintln!("[viewer] audio playback unavailable: {e}");
            return;
        }
    };
    let _ = AUDIO_PLAYOUT.set(Mutex::new(Some(playout)));
    let _ = AUDIO_PLAYER.set(Mutex::new(Some(player)));
    set_feature_enabled(Permissions::AUDIO, true);
    eprintln!("[viewer] audio playback enabled");
}

/// Stop audio playback and release resources when the Audio toggle is turned OFF.
fn stop_audio_playback() {
    if let Some(playout_lock) = AUDIO_PLAYOUT.get() {
        if let Ok(mut playout) = playout_lock.lock() {
            *playout = None;
        }
    }
    if let Some(player_lock) = AUDIO_PLAYER.get() {
        if let Ok(mut player) = player_lock.lock() {
            if let Some(p) = player.take() {
                p.stop();
            }
        }
    }
    set_feature_enabled(Permissions::AUDIO, false);
    eprintln!("[viewer] audio playback disabled");
}

/// Returns true if an audio playout has been lazily created (Audio toggle ON).
fn audio_has_playout_static() -> bool {
    AUDIO_PLAYOUT
        .get()
        .and_then(|p| p.lock().ok())
        .map(|p| p.is_some())
        .unwrap_or(false)
}

/// Lazily spawn mic capture worker when the Mic toggle is turned ON.
fn start_mic_capture() {
    let audio_granted = AUDIO_GRANT
        .get()
        .and_then(|g| g.lock().ok())
        .map(|g| {
            g.as_ref()
                .map(|g| {
                    g.require(
                        unix_ms(),
                        AUDIO_EPOCH
                            .get()
                            .map(|e| e.load(Ordering::SeqCst))
                            .unwrap_or(0),
                        Capability::Audio,
                    )
                    .is_ok()
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !audio_granted {
        eprintln!("[viewer] mic capture: host grant does not permit Audio");
        return;
    }
    if MIC_GUARD.get().is_some() {
        return; // already running
    }
    let conn = match AUDIO_CONN
        .get()
        .and_then(|c| c.lock().ok().and_then(|c| c.as_ref().cloned()))
    {
        Some(c) => c,
        None => {
            eprintln!("[viewer] mic capture: no connection available");
            return;
        }
    };
    let epoch = AUDIO_EPOCH
        .get()
        .map(|e| e.load(Ordering::SeqCst))
        .unwrap_or(0);
    let grant = match AUDIO_GRANT
        .get()
        .and_then(|g| g.lock().ok().and_then(|g| g.as_ref().cloned()))
    {
        Some(g) => g,
        None => {
            eprintln!("[viewer] mic capture: no grant available");
            return;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mic_stop = stop.clone();
    let mic_grant = grant.clone();
    match std::thread::Builder::new()
        .name("viewer-audio-mic".into())
        .spawn(move || run_viewer_mic_worker(conn, epoch, mic_grant, mic_stop))
    {
        Ok(handle) => {
            let guard = MicGuard {
                stop,
                handle: Some(handle),
            };
            let _ = MIC_GUARD.set(Mutex::new(Some(guard)));
            set_feature_enabled(Permissions::MIC, true);
            eprintln!("[viewer] mic capture enabled");
        }
        Err(e) => {
            eprintln!("[viewer] mic worker failed to start: {e}");
        }
    }
}

/// Stop mic capture when the Mic toggle is turned OFF.
fn stop_mic_capture() {
    if let Some(guard_lock) = MIC_GUARD.get() {
        if let Ok(mut guard) = guard_lock.lock() {
            if let Some(g) = guard.take() {
                drop(g); // MicGuard::Drop sets stop flag and joins thread
            }
        }
    }
    set_feature_enabled(Permissions::MIC, false);
    eprintln!("[viewer] mic capture disabled");
}

fn create_feature_checkbox(hwnd: Hwnd, x: i32, label: &str, id: u32) -> Hwnd {
    let text = label.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let handle = unsafe {
        CreateWindowExW(
            0,
            "BUTTON\0".encode_utf16().collect::<Vec<_>>().as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            x,
            8,
            150,
            24,
            hwnd as *mut c_void,
            id as *mut c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    };
    handle as Hwnd
}

/// Position the draggable floating toggle icon near the top-right of the
/// viewer window and record its location for hit-testing and drag.
fn create_float_icon(hwnd: Hwnd) {
    let icon_w = FLOAT_ICON_SIZE;
    let _icon_h = FLOAT_ICON_SIZE;
    let mut rc = WinRect::zeroed();
    unsafe { GetWindowRect(hwnd as *mut c_void, &mut rc) };
    let x = rc.right.saturating_sub(icon_w + 20);
    let y = rc.top + 20;
    let packed = ((x as u64) << 32) | (y as u64 & 0xFFFF_FFFF);
    FLOAT_ICON_POS.store(packed, Ordering::SeqCst);
    FLOAT_ICON_HWND.store(hwnd as isize, Ordering::SeqCst);
}

/// Paint the floating toggle icon (a circled "D") at its current position.
fn paint_float_icon(hdc: Hdc, icon_x: i32, icon_y: i32, _expanded: bool) {
    let size = FLOAT_ICON_SIZE;
    let rect = WinRect {
        left: icon_x,
        top: icon_y,
        right: icon_x + size,
        bottom: icon_y + size,
    };
    // Filled circle background — modern frosted dark blue.
    let brush = unsafe { CreateSolidBrush(0x2A_2A_3A) }; // dark slate blue
    if !brush.is_null() {
        let _ = unsafe { SelectObject(hdc as *mut c_void, brush as *mut c_void) };
        let _ = unsafe {
            Ellipse(
                hdc as *mut c_void,
                icon_x,
                icon_y,
                icon_x + size,
                icon_y + size,
            )
        };
        let _ = unsafe { DeleteObject(brush as *mut c_void) };
    }
    // Inner accent ring for depth.
    let ring_brush = unsafe { CreateSolidBrush(0x00_78_D4) }; // Windows blue accent
    if !ring_brush.is_null() {
        let _ = unsafe { SelectObject(hdc as *mut c_void, ring_brush as *mut c_void) };
        let inset = size / 6;
        let _ = unsafe {
            Ellipse(
                hdc as *mut c_void,
                icon_x + inset,
                icon_y + inset,
                icon_x + size - inset,
                icon_y + size - inset,
            )
        };
        let _ = unsafe { DeleteObject(ring_brush as *mut c_void) };
    }
    // White "D" glyph.
    let text = "D";
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let _ = unsafe { SetBkMode(hdc as *mut c_void, TRANSPARENT) };
    let _ = unsafe { SetTextColor(hdc as *mut c_void, 0xFF_FF_FF) };
    let _ = unsafe {
        DrawTextW(
            hdc as *mut c_void,
            wide.as_ptr(),
            1,
            &rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        )
    };
}

/// Test whether screen coordinates (sx, sy) fall inside the floating icon.
fn float_icon_hit(icon_x: i32, icon_y: i32, sx: i32, sy: i32) -> bool {
    sx >= icon_x && sx < icon_x + FLOAT_ICON_SIZE && sy >= icon_y && sy < icon_y + FLOAT_ICON_SIZE
}

/// Create one pill-shaped toggle button next to the floating icon.
fn create_float_pill(hwnd: Hwnd, x: i32, y: i32, label: &str, id: u32, checked: bool) -> Hwnd {
    let pill_w = 120i32;
    let pill_h = 28i32;
    let text = label.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    // WS_EX_TRANSPARENT lets the DWM glass background show through; BS_FLAT
    // gives a modern flat look instead of the dated Win32 button chrome.
    let handle = unsafe {
        CreateWindowExW(
            WS_EX_TRANSPARENT as u32,
            "BUTTON\0".encode_utf16().collect::<Vec<_>>().as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX | BS_FLAT,
            x,
            y,
            pill_w,
            pill_h,
            hwnd as *mut c_void,
            id as *mut c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    };
    if !handle.is_null() {
        // Rounded pill shape via window region.
        let rgn = unsafe { CreateRoundRectRgn(0, 0, pill_w, pill_h, pill_h, pill_h) };
        if !rgn.is_null() {
            let _ = unsafe { SetWindowRgn(handle as *mut c_void, rgn as *mut c_void, 1) };
            let _ = unsafe { DeleteObject(rgn as *mut c_void) };
        }
        if checked {
            unsafe {
                SendMessageW(handle as *mut c_void, BM_SETCHECK, 1, 0);
            }
        }
    }
    handle as Hwnd
}

/// Expand or collapse the four pill-shaped toggle buttons around the icon.
fn toggle_float_pills(_hwnd: Hwnd, expand: bool) {
    let was = FLOAT_PILLS_EXPANDED.swap(expand, Ordering::SeqCst);
    if was == expand {
        return;
    }
    let icon_hwnd = FLOAT_ICON_HWND.load(Ordering::SeqCst);
    if icon_hwnd == 0 {
        return;
    }
    let mut rc = WinRect::zeroed();
    unsafe { GetWindowRect(icon_hwnd as *mut c_void, &mut rc) };
    let icon_x = rc.left;
    let icon_y = rc.top;
    let _icon_w = (rc.right - rc.left).max(1);
    let pill_w = 120i32;
    let pill_h = 28i32;
    let gap = 8i32;

    let positions = [
        (
            FLOAT_PILL_CLIPBOARD_HWND.load(Ordering::SeqCst),
            FLOAT_PILL_CLIPBOARD_ID,
        ),
        (
            FLOAT_PILL_FILES_HWND.load(Ordering::SeqCst),
            FLOAT_PILL_FILES_ID,
        ),
        (
            FLOAT_PILL_AUDIO_HWND.load(Ordering::SeqCst),
            FLOAT_PILL_AUDIO_ID,
        ),
        (
            FLOAT_PILL_MIC_HWND.load(Ordering::SeqCst),
            FLOAT_PILL_MIC_ID,
        ),
    ];
    for (i, (pill_hwnd, _id)) in positions.iter().enumerate() {
        if *pill_hwnd == 0 {
            continue;
        }
        let (px, py) = if expand {
            // Place pills to the left of the icon, stacked vertically.
            let px = icon_x - pill_w - gap;
            let py = icon_y + (i as i32) * (pill_h + gap);
            (px, py)
        } else {
            (0, 0)
        };
        unsafe {
            if expand {
                SetWindowPos(
                    *pill_hwnd as *mut c_void,
                    core::ptr::null_mut(),
                    px,
                    py,
                    pill_w,
                    pill_h,
                    SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            } else {
                ShowWindow(*pill_hwnd as *mut c_void, SW_HIDE);
            }
        }
    }
}

/// Create all four pill buttons (initially collapsed/hidden) beside the icon.
fn create_float_pills(hwnd: Hwnd, icon_hwnd: Hwnd) {
    let mut rc = WinRect::zeroed();
    unsafe { GetWindowRect(icon_hwnd as *mut c_void, &mut rc) };
    let icon_x = rc.left;
    let icon_y = rc.top;
    let pill_w = 120i32;
    let pill_h = 28i32;
    let gap = 8i32;
    let base_x = icon_x - pill_w - gap;

    // Read current desired state to set initial check marks.
    let desired = FEATURE_DESIRED.load(Ordering::SeqCst);
    let clipboard_checked = desired & Permissions::CLIPBOARD != 0;
    let files_checked = desired & Permissions::FILE_TRANSFER != 0;
    // Audio/Mic start OFF by default (no leak on connect).
    let audio_checked = false;
    let mic_checked = false;

    let h1 = create_float_pill(
        hwnd,
        base_x,
        icon_y,
        "Clipboard",
        FLOAT_PILL_CLIPBOARD_ID,
        clipboard_checked,
    );
    FLOAT_PILL_CLIPBOARD_HWND.store(h1 as isize, Ordering::SeqCst);
    let h2 = create_float_pill(
        hwnd,
        base_x,
        icon_y + pill_h + gap,
        "File Transfer",
        FLOAT_PILL_FILES_ID,
        files_checked,
    );
    FLOAT_PILL_FILES_HWND.store(h2 as isize, Ordering::SeqCst);
    let h3 = create_float_pill(
        hwnd,
        base_x,
        icon_y + 2 * (pill_h + gap),
        "Audio",
        FLOAT_PILL_AUDIO_ID,
        audio_checked,
    );
    FLOAT_PILL_AUDIO_HWND.store(h3 as isize, Ordering::SeqCst);
    let h4 = create_float_pill(
        hwnd,
        base_x,
        icon_y + 3 * (pill_h + gap),
        "Mic",
        FLOAT_PILL_MIC_ID,
        mic_checked,
    );
    FLOAT_PILL_MIC_HWND.store(h4 as isize, Ordering::SeqCst);

    // Hide all pills initially (collapsed).
    toggle_float_pills(hwnd, false);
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
unsafe fn handle_float_icon(
    hwnd: Hwnd,
    msg: u32,
    _wparam: Wparam,
    lparam: Lparam,
) -> Option<Lresult> {
    let icon_x = FLOAT_ICON_POS.load(Ordering::SeqCst) >> 32;
    let icon_y = FLOAT_ICON_POS.load(Ordering::SeqCst) as i32;
    let icon_x = icon_x as i32;
    let dragging = FLOAT_ICON_DRAGGING.load(Ordering::SeqCst);
    let sx = (lparam & 0xFFFF) as u16 as i16 as i32;
    let sy = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;

    match msg {
        WM_NCHITTEST => {
            // Do NOT return HTCAPTION — that makes Windows treat icon clicks as
            // title-bar drags and swallows WM_LBUTTONDOWN. Handle dragging
            // ourselves via WM_LBUTTONDOWN/WM_MOUSEMOVE/WM_LBUTTONUP below.
            if float_icon_hit(icon_x, icon_y, sx, sy) {
                return Some(HTCLIENT as Lresult);
            }
            None
        }
        WM_LBUTTONDOWN => {
            if float_icon_hit(icon_x, icon_y, sx, sy) {
                // Toggle pills expanded/collapsed.
                let expanded = FLOAT_PILLS_EXPANDED.load(Ordering::SeqCst);
                toggle_float_pills(hwnd, !expanded);
                // Start drag tracking.
                FLOAT_ICON_DRAGGING.store(true, Ordering::SeqCst);
                let ox = sx - icon_x;
                let oy = sy - icon_y;
                let packed = ((ox as u64) << 32) | (oy as u64 & 0xFFFF_FFFF);
                FLOAT_DRAG_OFFSET.store(packed, Ordering::SeqCst);
                let _ = unsafe { SetCapture(hwnd as *mut c_void) };
                return Some(0);
            }
            None
        }
        WM_MOUSEMOVE => {
            if dragging {
                let ox = (FLOAT_DRAG_OFFSET.load(Ordering::SeqCst) >> 32) as i32;
                let oy = FLOAT_DRAG_OFFSET.load(Ordering::SeqCst) as i32;
                let nx = sx - ox;
                let ny = sy - oy;
                let packed = ((nx as u64) << 32) | (ny as u64 & 0xFFFF_FFFF);
                FLOAT_ICON_POS.store(packed, Ordering::SeqCst);
                let pill_w = 120i32;
                let pill_h = 28i32;
                let gap = 8i32;
                let base_x = nx - pill_w - gap;
                let base_y = ny;
                if FLOAT_PILLS_EXPANDED.load(Ordering::SeqCst) {
                    unsafe {
                        SetWindowPos(
                            FLOAT_PILL_CLIPBOARD_HWND.load(Ordering::SeqCst) as *mut c_void,
                            core::ptr::null_mut(),
                            base_x,
                            base_y,
                            pill_w,
                            pill_h,
                            SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        SetWindowPos(
                            FLOAT_PILL_FILES_HWND.load(Ordering::SeqCst) as *mut c_void,
                            core::ptr::null_mut(),
                            base_x,
                            base_y + pill_h + gap,
                            pill_w,
                            pill_h,
                            SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        SetWindowPos(
                            FLOAT_PILL_AUDIO_HWND.load(Ordering::SeqCst) as *mut c_void,
                            core::ptr::null_mut(),
                            base_x,
                            base_y + 2 * (pill_h + gap),
                            pill_w,
                            pill_h,
                            SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        SetWindowPos(
                            FLOAT_PILL_MIC_HWND.load(Ordering::SeqCst) as *mut c_void,
                            core::ptr::null_mut(),
                            base_x,
                            base_y + 3 * (pill_h + gap),
                            pill_w,
                            pill_h,
                            SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                }
                // Repaint so the icon moves.
                let _ = unsafe { InvalidateRect(hwnd as *mut c_void, core::ptr::null(), 0) };
                return Some(0);
            }
            None
        }
        WM_LBUTTONUP => {
            if dragging {
                FLOAT_ICON_DRAGGING.store(false, Ordering::SeqCst);
                let _ = unsafe { ReleaseCapture() };
                return Some(0);
            }
            None
        }
        _ => None,
    }
}

unsafe extern "system" fn overlay_wndproc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    // Intercept floating-icon drag/click before input messages are sent to the agent.
    if let Some(result) = handle_float_icon(hwnd, msg, wparam, lparam) {
        return result;
    }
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
        WM_CTLCOLORBTN => {
            // Modern pill colors: blue when ON, dark gray when OFF, white text.
            let btn_hwnd = lparam as *mut c_void;
            let is_pill = [
                FLOAT_PILL_CLIPBOARD_HWND.load(Ordering::SeqCst),
                FLOAT_PILL_FILES_HWND.load(Ordering::SeqCst),
                FLOAT_PILL_AUDIO_HWND.load(Ordering::SeqCst),
                FLOAT_PILL_MIC_HWND.load(Ordering::SeqCst),
            ]
            .iter()
            .any(|&h| h != 0 && h as *mut c_void == btn_hwnd);
            if is_pill {
                let checked = unsafe { SendMessageW(btn_hwnd, BM_GETCHECK, 0, 0) != 0 };
                let hdc = wparam as *mut c_void;
                let _ = unsafe { SetBkColor(hdc as *mut c_void, 0) };
                let _ = unsafe { SetTextColor(hdc as *mut c_void, 0xFF_FF_FF) };
                if checked {
                    let brush = unsafe { CreateSolidBrush(0x00_78_D4) }; // Windows blue
                    return brush as Lresult;
                }
                let brush = unsafe { CreateSolidBrush(0x33_33_33) }; // dark gray
                return brush as Lresult;
            }
            DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam)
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
    // Paint the floating toggle icon on top of the frame.
    let icon_x = (FLOAT_ICON_POS.load(Ordering::SeqCst) >> 32) as i32;
    let icon_y = FLOAT_ICON_POS.load(Ordering::SeqCst) as i32;
    let expanded = FLOAT_PILLS_EXPANDED.load(Ordering::SeqCst);
    paint_float_icon(hdc, icon_x, icon_y, expanded);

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
    /// `--audio-mic`: capture the viewer microphone and stream Opus to the
    /// agent when the grant carries `Audio`.
    audio_mic: bool,
    /// `--no-audio`: do not decode/play incoming audio datagrams.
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
) {
    let mut capture = match audio::WasapiCapture::new_microphone() {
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
    eprintln!("[viewer] audio mic capture started (Opus 48kHz mono 20ms)");
    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        // Mic toggle (OFF by default): when disabled, stop sending mic data.
        if FEATURE_ACTIVE.load(Ordering::SeqCst) & Permissions::MIC == 0 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        if grant.require(unix_ms(), epoch, Capability::Audio).is_err() {
            eprintln!("[viewer] audio mic stopped: grant no longer permits Audio");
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
            match networking::send_audio_packet(&conn, epoch, seq, ts, &opus) {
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
    // are flipped ON (both start OFF by default).
    let _ = AUDIO_CONN.set(Mutex::new(Some(conn.clone())));
    let _ = AUDIO_EPOCH.set(AtomicU64::new(epoch));
    let _ = AUDIO_GRANT.set(Mutex::new(Some(grant.clone())));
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
            let one_way_move = matches!(&msg, Message::MouseMove { .. });
            let result = if one_way_move {
                networking::send_message(&input_conn, epoch, &msg)
                    .await
                    .map(|()| None)
            } else {
                request(&input_conn, epoch, &msg)
                    .await
                    .map(|(_, reply)| Some(reply))
            };
            match result {
                Ok(None) | Ok(Some(Message::Heartbeat { .. })) => {}
                Ok(Some(Message::Goodbye { reason })) => {
                    eprintln!(
                        "[viewer] input rejected by agent (Goodbye reason={reason}); disabling local input"
                    );
                    input_set_allowed(0);
                    clear_held_keys_local();
                    break;
                }
                Ok(Some(other)) => {
                    eprintln!(
                        "[viewer] unexpected reply to input type {}: {}",
                        msg.type_code(),
                        other.type_code()
                    );
                }
                Err(e) => {
                    eprintln!("[viewer] input send failed: {e}");
                    break;
                }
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
    let audio_granted = grant.require(unix_ms(), epoch, Capability::Audio).is_ok();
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
            // Give the QUIC endpoint driver time to transmit the
            // CONNECTION_CLOSE frame before the runtime is dropped.
            tokio::time::sleep(Duration::from_millis(100)).await;
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(20)), if audio_has_playout_static() => {
                if grant.require(unix_ms(), epoch, Capability::Audio).is_err() {
                    audio_revoked = true;
                    if let Some(playout_lock) = AUDIO_PLAYOUT.get() {
                        if let Ok(mut playout) = playout_lock.lock() {
                            *playout = None;
                        }
                    }
                    if let Some(player_lock) = AUDIO_PLAYER.get() {
                        if let Ok(mut player) = player_lock.lock() {
                            if let Some(p) = player.take() {
                                eprintln!(
                                    "[viewer] audio playback stopped: grant no longer permits Audio"
                                );
                                p.stop();
                            }
                        }
                    }
                    stop_mic_capture();
                    continue;
                }
                if let Some(playout_lock) = AUDIO_PLAYOUT.get() {
                    if let Ok(mut playout) = playout_lock.lock() {
                        if let Some(playout) = playout.as_mut() {
                            if let Ok(frames) = playout.tick(unix_ms()) {
                                audio_frames += frames.len() as u64;
                                if let Some(player_lock) = AUDIO_PLAYER.get() {
                                    if let Ok(mut player) = player_lock.lock() {
                                        if let Some(player) = player.as_mut() {
                                            for frame in frames {
                                                let _ = player.try_push(frame);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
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
                // Audio toggle (OFF by default): when disabled, drop incoming
                // audio datagrams so the viewer plays silence (zero audio).
                let audio_active = FEATURE_ACTIVE.load(Ordering::SeqCst) & Permissions::AUDIO != 0;
                let audio_has_playout = AUDIO_PLAYOUT
                    .get()
                    .and_then(|p| p.lock().ok())
                    .map(|p| p.is_some())
                    .unwrap_or(false);
                if audio_has_playout && audio_active {
                    if let Ok(audio_dg) = networking::recv_audio_datagram(&bytes) {
                        if audio_dg.session_epoch != epoch {
                            audio_rejected += 1;
                            continue;
                        }
                        if grant.require(unix_ms(), epoch, Capability::Audio).is_err() {
                            audio_rejected += 1;
                            audio_revoked = true;
                            if let Some(playout_lock) = AUDIO_PLAYOUT.get() {
                                if let Ok(mut playout) = playout_lock.lock() {
                                    *playout = None;
                                }
                            }
                            if let Some(player_lock) = AUDIO_PLAYER.get() {
                                if let Ok(mut player) = player_lock.lock() {
                                    if let Some(p) = player.take() {
                                        p.stop();
                                    }
                                }
                            }
                            stop_mic_capture();
                            continue;
                        }
                        if audio_dg.payload.is_empty()
                            || audio_dg.payload.len() > protocol::MAX_AUDIO_PAYLOAD
                        {
                            audio_rejected += 1;
                            continue;
                        }
                        if let Some(playout_lock) = AUDIO_PLAYOUT.get() {
                            if let Ok(mut playout) = playout_lock.lock() {
                                if let Some(playout) = playout.as_mut() {
                                    let packet = audio::AudioPacket {
                                        seq: audio_dg.header.seq,
                                        timestamp_us: audio_dg.header.timestamp_us,
                                        opus: audio_dg.payload,
                                    };
                                    match playout.push_packet(packet, unix_ms()) {
                                        Ok(frames) => {
                                            audio_packets += 1;
                                            audio_frames += frames.len() as u64;
                                            if let Some(player_lock) = AUDIO_PLAYER.get() {
                                                if let Ok(mut player) = player_lock.lock() {
                                                    if let Some(player) = player.as_mut() {
                                                        for frame in frames {
                                                            let _ = player.try_push(frame);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Err(_) => audio_rejected += 1,
                                    }
                                }
                            }
                        }
                        continue;
                    }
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
    let hwnd = match window::create_app_window(CLASS_NAME, "DeskOmega Viewer", want_w, want_h, true)
    {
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
        let dark: i32 = 1;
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
    // Replace inline checkboxes with a draggable floating icon that expands
    // into pill-shaped toggle buttons for Clipboard, File Transfer, Audio, Mic.
    create_float_icon(hwnd);
    let icon_hwnd = FLOAT_ICON_HWND.load(Ordering::SeqCst) as Hwnd;
    create_float_pills(hwnd, icon_hwnd);
    unsafe {
        DragAcceptFiles(hwnd as *mut c_void, 1);
        // Fill the available work area so a native 1920x1080 desktop is shown
        // at near-native resolution instead of being squeezed into a small
        // startup window.
        ShowWindow(hwnd as *mut c_void, SW_MAXIMIZE);
        SetForegroundWindow(hwnd as *mut c_void);
        SetFocus(hwnd as *mut c_void);
    }
    let (file_send_tx, file_send_rx) = tokio::sync::mpsc::unbounded_channel();
    *file_send_slot() = Some(file_send_tx);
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
        if let Err(e) = rt.block_on(run_client(&worker_cfg, hwnd, file_send_rx)) {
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
    CLIPBOARD_FEATURE_HWND.store(0, Ordering::SeqCst);
    FILE_FEATURE_HWND.store(0, Ordering::SeqCst);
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
