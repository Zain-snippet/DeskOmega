//! DeskOmega unified shell (`DeskOmega.exe`).
//!
//! One user-facing Windows application that plays both UltraViewer roles:
//!
//! * **Host / "Allow Remote Access"** — runs `agent.exe` in the background,
//!   shows this machine's 6-character connection ID (derived from the TLS
//!   certificate), endpoint and session passcode, exposes an `--allow-input`
//!   toggle and a Disconnect / Revoke button that invalidates the passcode.
//! * **Viewer / "Control Remote PC"** — connects to a remote agent by
//!   spawning/managing `viewer.exe` with the target address, connection ID
//!   (or full certificate pin) and passcode (the passcode is written to the
//!   child's stdin, never placed on the command line or logged).
//!
//! `viewer.exe`, `agent.exe` and `system_service.exe` remain separate managed
//! child processes; DeskOmega.exe only orchestrates them. All child processes
//! are placed in a Job Object with `KILL_ON_JOB_CLOSE` so exiting
//! DeskOmega.exe can never leave orphans.
//!
//! The remote screen is shown by `viewer.exe` in its own overlay window (the
//! overlay is the control surface: it captures keyboard/mouse for the remote
//! session and implements the opacity / click-through / hide hotkeys). That
//! window is intentionally separate from this shell rather than embedded.
//!
//! The GUI is raw Win32 (light-themed, minimalist, two side-by-side panels)
//! with no external GUI crate, matching the rest of the codebase's raw-FFI
//! style. Everything is gated behind `target_os = "windows"`; on other
//! platforms `main` is a stub so the workspace still builds on Linux.

#![cfg_attr(windows, windows_subsystem = "windows")]
#![allow(non_snake_case, clippy::too_many_arguments)]

#[cfg(windows)]
mod win32;

// ---------------------------------------------------------------------------
// Cross-platform stub
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "windows"))]
fn main() {
    println!("DeskOmega is a Windows-only application.");
}

// ---------------------------------------------------------------------------
// Windows-only implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
const APP_TITLE: &str = "DeskOmega";
#[cfg(windows)]
const TIMER_ID_STATUS: u32 = 1;
#[cfg(windows)]
const TIMER_ID_LOADING_ANIMATION: u32 = 2;
#[cfg(windows)]
const STATUS_POLL_MS: u32 = 1500;
#[cfg(windows)]
const WM_APP_STATUS: u32 = WM_APP + 1;
#[cfg(windows)]
const WM_APP_HOST_DONE: u32 = WM_APP + 2;

#[cfg(windows)]
mod id {
    pub const HOST_START: u32 = 100;
    pub const HOST_STOP: u32 = 101;
    pub const HOST_ALLOW_INPUT: u32 = 102;
    pub const HOST_COPY_PASSCODE: u32 = 103;
    pub const HOST_REGEN: u32 = 104;
    pub const HOST_COPY_ID: u32 = 105;
    pub const HOST_COPY_ADDR: u32 = 106;
    pub const HOST_REVOKE: u32 = 107;
    pub const HOST_ALLOW_CLIPBOARD: u32 = 108;
    pub const HOST_ALLOW_FILE_TRANSFER: u32 = 109;
    pub const VIEWER_CONNECT: u32 = 200;
    pub const VIEWER_DISCONNECT: u32 = 201;
    pub const VIEWER_FORGET_PEER: u32 = 202;
    pub const VIEWER_PEER_COMBO: u32 = 203;
    pub const VIEWER_REMEMBER_PEER: u32 = 204;
    pub const HEADING_HOST: u32 = 900;
    pub const HEADING_REMOTE: u32 = 901;
}

#[cfg(windows)]
use std::mem;
#[cfg(windows)]
use std::net::{Ipv4Addr, UdpSocket};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(windows)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use ipc::service::op;
#[cfg(windows)]
use ipc::wire::{recv_response, send_request, WireStatus};
#[cfg(windows)]
use ipc::{service_pipe_name, session_pipe_name, PipeConnection};
#[cfg(windows)]
use protocol::Permissions;
#[cfg(windows)]
use security::{Capability, SessionGrant};

#[cfg(windows)]
use win32::{
    to_wide, AssignProcessToJobObject, BeginPaint, CloseClipboard, CloseHandle, CreateFontW,
    CreateJobObjectW, CreateSolidBrush, CreateWindowExW, DefWindowProcW, DispatchMessageW,
    EmptyClipboard, EnableWindow, EndPaint, EnumChildWindows, EnumWindows, FillRect, FrameRect,
    GetClassNameW, GetClientRect, GetExitCodeProcess, GetLastError, GetMessageW, GetModuleHandleW,
    GetStockObject, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextW, GetWindowThreadProcessId,
    GlobalAlloc, GlobalLock, GlobalUnlock, KillTimer, LoadCursorW, MessageBoxW, OpenClipboard,
    OpenProcess, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetBkColor,
    SetBkMode, SetClipboardData, SetInformationJobObject, SetTextColor, SetTimer,
    SetWindowLongPtrW, SetWindowPos, TranslateMessage, BS_CHECKBOX, BS_LEFTTEXT, BS_PUSHBUTTON,
    CBS_DROPDOWNLIST, CF_UNICODETEXT, CW_USEDEFAULT, ES_LEFT, ES_MULTILINE, ES_PASSWORD,
    ES_READONLY, GMEM_MOVEABLE, GWLP_ID, GWLP_USERDATA, IDC_ARROW,
    JOB_OBJECT_BASIC_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, MB_ICONERROR,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, SS_LEFT, STILL_ACTIVE, SWP_NOACTIVATE,
    SWP_NOZORDER, TRANSPARENT, WHITE_BRUSH, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_ERASEBKGND, WM_PAINT,
    WM_SETFONT, WM_SETTEXT, WM_TIMER, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
    WS_VISIBLE, WS_VSCROLL,
};

/// Window class registered by `viewer.exe` for its overlay window.
#[cfg(windows)]
const VIEWER_OVERLAY_CLASS: &str = "DeskOmegaViewerOverlayWindow";

#[cfg(windows)]
const AGENT_LISTEN: &str = "0.0.0.0:4433";
#[cfg(windows)]
const AGENT_PORT: u16 = 4433;
#[cfg(windows)]
const AGENT_CONTROL_SUFFIX: &str = "control";
#[cfg(windows)]
const SERVICE_PIPE_SUFFIX: &str = "service";
#[cfg(windows)]
const BM_GETCHECK: u32 = 0x00F0;
#[cfg(windows)]
const BM_SETCHECK: u32 = 0x00F1;
#[cfg(windows)]
const CB_ADDSTRING: u32 = 0x0143;
#[cfg(windows)]
const CB_GETCURSEL: u32 = 0x0147;
#[cfg(windows)]
const CB_RESETCONTENT: u32 = 0x014B;
#[cfg(windows)]
const CB_SETCURSEL: u32 = 0x014E;
#[cfg(windows)]
const CBN_SELCHANGE: u16 = 1;

// ---------------------------------------------------------------------------
// Credential generation / small helpers (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn random_bytes(buf: &mut [u8]) {
    unsafe {
        let ok = win32::SystemFunction036(buf.as_mut_ptr() as *mut win32::c_void, buf.len() as u32);
        if ok == 0 {
            // Fallback: time/PID-derived PRNG. Never aborts the UI over RNG.
            let mut seed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64
                ^ (std::process::id() as u64);
            for b in buf.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 33) as u8;
            }
        }
    }
}

/// One-time session passcode shown in the host panel (copy + regenerate).
/// Written only to the Argon2id-protected unattended profile (via the agent's
/// stdin `--set-password` mode); never written to logs or passed as an
/// argument. Never hardcoded.
#[cfg(windows)]
fn session_passcode() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const LEN: usize = protocol::CONNECTION_CODE_LEN;
    let mut b = [0u8; LEN];
    random_bytes(&mut b);
    b.iter()
        .map(|x| CHARS[*x as usize % CHARS.len()] as char)
        .collect()
}

/// Truncate to at most `max` characters (never splits a UTF-8 code point) and
/// append an ellipsis when shortened.
#[cfg(windows)]
fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Last non-empty line of a text blob.
#[cfg(windows)]
fn last_line_of(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Per-user data locations for the DeskOmega-managed host session
// ---------------------------------------------------------------------------
// A dedicated Argon2id profile (separate from any user-managed
// `unattended.bin`) and the pinned TLS certificate exported by our managed
// agent. Both live under `%LOCALAPPDATA%\DeskOmega\`.

#[cfg(windows)]
fn data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "LOCALAPPDATA is not set".to_string())?;
    let dir = PathBuf::from(base).join("DeskOmega");
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok(dir)
}

#[cfg(windows)]
fn unattended_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("deskomega-session.bin"))
}

#[cfg(windows)]
fn cert_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("deskomega-host.der"))
}

#[cfg(windows)]
const MAX_REMEMBERED_PEERS: usize = 32;

#[cfg(windows)]
fn remembered_peers_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("remembered-peers.dpapi"))
}

#[cfg(windows)]
fn encode_remembered_peers(peers: &[RememberedPeer]) -> Result<Vec<u8>, String> {
    if peers.len() > MAX_REMEMBERED_PEERS {
        return Err(format!(
            "at most {MAX_REMEMBERED_PEERS} PCs can be remembered"
        ));
    }
    let mut bytes = b"DOMPEER\x01".to_vec();
    bytes.extend_from_slice(&(peers.len() as u16).to_le_bytes());
    for peer in peers {
        for field in [
            peer.name.as_str(),
            peer.address.as_str(),
            peer.connection_id.as_str(),
            peer.passcode.as_str(),
        ] {
            if field.len() > u16::MAX as usize {
                return Err("saved PC field is too long".into());
            }
            bytes.extend_from_slice(&(field.len() as u16).to_le_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
    }
    Ok(bytes)
}

#[cfg(windows)]
fn decode_remembered_peers(bytes: &[u8]) -> Result<Vec<RememberedPeer>, String> {
    const MAGIC: &[u8] = b"DOMPEER\x01";
    if !bytes.starts_with(MAGIC) || bytes.len() < MAGIC.len() + 2 {
        return Err("saved PCs file has an unsupported format".into());
    }
    let mut offset = MAGIC.len();
    let count = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    offset += 2;
    if count > MAX_REMEMBERED_PEERS {
        return Err("saved PCs file exceeds the configured contact limit".into());
    }
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        let mut fields = Vec::with_capacity(4);
        for _ in 0..4 {
            if offset + 2 > bytes.len() {
                return Err("saved PCs file is truncated".into());
            }
            let len = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
            offset += 2;
            let end = offset
                .checked_add(len)
                .filter(|end| *end <= bytes.len())
                .ok_or_else(|| "saved PCs file has an invalid field length".to_string())?;
            fields.push(
                std::str::from_utf8(&bytes[offset..end])
                    .map_err(|_| "saved PCs file contains invalid text".to_string())?
                    .to_string(),
            );
            offset = end;
        }
        let connection_id = protocol::normalize_connection_code(&fields[2])
            .ok_or_else(|| "saved PC contains an invalid Connection ID".to_string())?;
        if fields[0].is_empty() || fields[1].is_empty() || fields[3].is_empty() {
            return Err("saved PC entry is incomplete".into());
        }
        peers.push(RememberedPeer {
            name: fields.remove(0),
            address: fields.remove(0),
            connection_id,
            passcode: fields.remove(1),
        });
    }
    if offset != bytes.len() {
        return Err("saved PCs file contains trailing data".into());
    }
    Ok(peers)
}

#[cfg(windows)]
fn load_remembered_peers() -> Result<Vec<RememberedPeer>, String> {
    let path = remembered_peers_path()?;
    match security::store::read_protected(&path) {
        Ok(bytes) => decode_remembered_peers(&bytes),
        Err(security::store::StoreError::NotFound(_)) => Ok(Vec::new()),
        Err(e) => Err(format!(
            "could not open encrypted remembered-PC list {}: {e}",
            path.display()
        )),
    }
}

#[cfg(windows)]
fn persist_remembered_peers(peers: &[RememberedPeer]) -> Result<(), String> {
    let path = remembered_peers_path()?;
    let bytes = encode_remembered_peers(peers)?;
    security::store::write_protected(&path, &bytes)
        .map_err(|e| format!("could not save encrypted remembered-PC list: {e}"))
}

#[cfg(windows)]
fn agent_log_path() -> Option<PathBuf> {
    data_dir().ok().map(|d| d.join("deskomega-agent.log"))
}

/// Show the LAN address selected by Windows' primary IPv4 route. The UDP
/// connect only asks the OS for route selection; it sends no packet.
#[cfg(windows)]
fn host_address_text() -> String {
    let address = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| {
            socket.connect((Ipv4Addr::new(8, 8, 8, 8), 80))?;
            socket.local_addr()
        })
        .ok()
        .and_then(|address| match address.ip() {
            std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        })
        .or_else(ip_table_ipv4);
    match address {
        Some(ip) => format!("{ip}:{AGENT_PORT}"),
        None => "No network connection".to_string(),
    }
}

/// Fallback for LANs without a default Internet route: enumerate the local
/// IPv4 interfaces and skip loopback, link-local, multicast, and unspecified
/// addresses.
#[cfg(windows)]
fn ip_table_ipv4() -> Option<Ipv4Addr> {
    unsafe {
        let mut size = 0u32;
        if win32::GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) != 122 || size < 4 {
            return None;
        }
        let mut bytes = vec![0u8; size as usize];
        if win32::GetIpAddrTable(bytes.as_mut_ptr() as *mut win32::c_void, &mut size, 0) != 0 {
            return None;
        }
        let count = u32::from_ne_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
        if bytes.len() < 4 + count.saturating_mul(24) {
            return None;
        }
        for row in 0..count {
            let offset = 4 + row * 24;
            let ip = Ipv4Addr::new(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            );
            if !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != Ipv4Addr::BROADCAST
            {
                return Some(ip);
            }
        }
    }
    None
}

/// Run a short-lived command with `input` on stdin and capture its output.
/// Used whenever a passcode must reach a child process without ever appearing
/// in the command line or in logs.
#[cfg(windows)]
fn run_with_stdin(mut cmd: Command, input: &[u8]) -> Result<std::process::Output, String> {
    use std::io::Write;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
        let _ = stdin.flush();
    }
    child
        .wait_with_output()
        .map_err(|e| format!("wait failed: {e}"))
}

/// Store the host session passcode in the agent's Argon2id/DPAPI profile by
/// running `agent.exe --set-password --unattended <profile>` and writing the
/// passcode to its stdin.
/// Command used to write the managed host's Argon2id unattended profile. The
/// profile records the permission ceiling; it must include all live-toggleable
/// capabilities (input, clipboard, file transfer) so the running agent's
/// policy intersection never strips a feature the GUI can enable live.
#[cfg(windows)]
fn host_password_setup_command(agent_exe: &str, profile: &Path) -> Command {
    let mut cmd = Command::new(agent_exe);
    cmd.arg("--set-password")
        .arg("--unattended")
        .arg(profile)
        .arg("--allow-input")
        .arg("--allow-audio")
        .arg("--allow-clipboard")
        .arg("--allow-file-transfer");
    cmd
}

#[cfg(windows)]
fn configure_host_password(agent_exe: &str, profile: &Path, passcode: &str) -> Result<(), String> {
    let cmd = host_password_setup_command(agent_exe, profile);
    let output = run_with_stdin(cmd, format!("{passcode}\n").as_bytes())
        .map_err(|e| format!("host passcode setup failed: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail =
        last_line_of(&stderr).unwrap_or_else(|| format!("exit code {:?}", output.status.code()));
    Err(format!(
        "host passcode setup failed: {}",
        truncate_chars(&detail, 140)
    ))
}

/// Remove the host session profile (and record the clearance in the agent's
/// audit log when the agent binary is available). Falls back to deleting the
/// file directly.
#[cfg(windows)]
fn clear_host_password() {
    let Ok(profile) = unattended_path() else {
        return;
    };
    if !profile.exists() {
        return;
    }
    if let Ok(exe) = locate_sibling("agent.exe") {
        let mut cmd = Command::new(exe);
        cmd.arg("--clear-password")
            .arg("--unattended")
            .arg(&profile);
        if let Ok(output) = run_with_stdin(cmd, b"") {
            if output.status.success() {
                return;
            }
        }
    }
    let _ = std::fs::remove_file(&profile);
}

// ---------------------------------------------------------------------------
// Process lifecycle management (Windows only)
// ---------------------------------------------------------------------------
// Every child is assigned to a Job Object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, so the OS terminates children when this
// process exits (normally or by crash) — no orphans. Children can also be
// stopped individually while DeskOmega keeps running.

#[cfg(windows)]
struct ProcessManager {
    job: win32::HANDLE,
    children: Mutex<Vec<Option<std::process::Child>>>,
}

#[cfg(windows)]
impl ProcessManager {
    fn new() -> Result<Self, String> {
        let job = unsafe {
            let job = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if job == 0 {
                return Err(format!("CreateJobObjectW failed ({})", GetLastError()));
            }
            let mut limits = win32::JOBOBJECT_BASIC_LIMIT_INFORMATION {
                limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                ..mem::zeroed()
            };
            let ok = SetInformationJobObject(
                job,
                JOB_OBJECT_BASIC_LIMIT_INFORMATION,
                &mut limits as *mut _ as *mut win32::c_void,
                mem::size_of::<win32::JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return Err(format!(
                    "SetInformationJobObject failed ({})",
                    GetLastError()
                ));
            }
            job
        };
        Ok(Self {
            job,
            children: Mutex::new(Vec::new()),
        })
    }

    /// Register a freshly spawned child with the Job Object and remember it
    /// for explicit stopping.
    fn finish_spawn(&self, child: std::process::Child) -> Result<u32, String> {
        let pid = child.id();
        if let Ok(handle) = open_process(pid) {
            let _ = unsafe { AssignProcessToJobObject(self.job, handle) };
            let _ = unsafe { CloseHandle(handle) };
        }
        self.children.lock().unwrap().push(Some(child));
        Ok(pid)
    }

    /// Spawn with all standard streams detached.
    fn spawn(&self, mut cmd: Command) -> Result<u32, String> {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW for background helpers
        let child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        self.finish_spawn(child)
    }

    /// Spawn with stderr redirected to a log file (used for the managed agent
    /// so an unexpected exit can be explained in the UI).
    fn spawn_logged(&self, mut cmd: Command, log_path: Option<&Path>) -> Result<u32, String> {
        cmd.stdin(Stdio::null()).stdout(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW for background helpers
        match log_path.and_then(|p| std::fs::File::create(p).ok()) {
            Some(file) => {
                cmd.stderr(Stdio::from(file));
            }
            None => {
                cmd.stderr(Stdio::null());
            }
        }
        let child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        self.finish_spawn(child)
    }

    /// Spawn `viewer.exe` with a passcode written to stdin and its stderr
    /// streamed into `probe` so the shell can report real connection state and
    /// failure reasons.
    fn spawn_viewer(
        &self,
        mut cmd: Command,
        stdin_data: &[u8],
        probe: Arc<Mutex<ViewerProbe>>,
    ) -> Result<u32, String> {
        use std::io::{BufRead, Write};
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // viewer UI is its own window; never show a console
        let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_data);
            let _ = stdin.flush();
            // Dropping `stdin` closes the pipe (EOF).
        }
        if let Some(stderr) = child.stderr.take() {
            std::thread::spawn(move || {
                let reader = std::io::BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut p = probe
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if trimmed.contains("SessionGrant issued by agent") {
                        p.connected = true;
                    }
                    if let Some(rest) =
                        trimmed.strip_prefix("[viewer] view session ended with error: ")
                    {
                        p.last_error = Some(truncate_chars(rest, 180));
                    } else if let Some(rest) = trimmed.strip_prefix("viewer: ") {
                        if p.last_error.is_none() {
                            p.last_error = Some(truncate_chars(rest, 180));
                        }
                    }
                    p.last_line = truncate_chars(trimmed, 180);
                }
            });
        }
        self.finish_spawn(child)
    }

    fn stop_all(&self) {
        let mut children = self.children.lock().unwrap();
        for slot in children.iter_mut() {
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn stop_by_pid(&self, pid: u32) {
        let mut children = self.children.lock().unwrap();
        if let Some(pos) = children
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|c| c.id() == pid))
        {
            if let Some(mut child) = children.get_mut(pos).and_then(|s| s.take()) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// Ask the child to close its top-level window of `class` (WM_CLOSE) and
    /// wait briefly for a clean exit, falling back to `kill()`.
    ///
    /// Used for `viewer.exe`: killing it outright would skip its QUIC
    /// CONNECTION_CLOSE, leaving the remote agent to report an active session
    /// until its 30 s idle timeout. A graceful window close lets the viewer
    /// send CONNECTION_CLOSE immediately.
    fn stop_by_pid_gracefully(&self, pid: u32, class: &str) {
        let mut children = self.children.lock().unwrap();
        let Some(pos) = children
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|c| c.id() == pid))
        else {
            return;
        };
        close_windows_for_pid(pid, class);
        let deadline = std::time::Instant::now() + Duration::from_millis(1500);
        loop {
            let exited = match children[pos].as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                None => true,
            };
            if exited {
                children[pos] = None;
                return;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if let Some(mut child) = children[pos].take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Reap a child that already exited on its own.
    fn forget_pid(&self, pid: u32) {
        let mut children = self.children.lock().unwrap();
        if let Some(pos) = children
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|c| c.id() == pid))
        {
            if let Some(mut child) = children.get_mut(pos).and_then(|s| s.take()) {
                let _ = child.wait();
            }
        }
    }

    fn process_alive_by_pid(&self, pid: u32) -> bool {
        match open_process(pid) {
            Ok(handle) => {
                let mut code = 0u32;
                let alive =
                    unsafe { GetExitCodeProcess(handle, &mut code) != 0 && code == STILL_ACTIVE };
                let _ = unsafe { CloseHandle(handle) };
                alive
            }
            Err(_) => false,
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessManager {
    fn drop(&mut self) {
        self.stop_all();
        unsafe {
            CloseHandle(self.job);
        }
    }
}

#[cfg(windows)]
struct CloseWindowsCtx {
    pid: u32,
    class: Vec<u16>,
}

#[cfg(windows)]
unsafe extern "system" fn close_window_cb(hwnd: win32::HWND, lparam: isize) -> i32 {
    let ctx = &*(lparam as *const CloseWindowsCtx);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == ctx.pid {
        let mut buf = [0u16; 128];
        let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 && buf[..len as usize] == ctx.class[..] {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
    1
}

/// Post WM_CLOSE to every top-level window of `pid` whose class matches.
#[cfg(windows)]
fn close_windows_for_pid(pid: u32, class: &str) {
    let ctx = CloseWindowsCtx {
        pid,
        class: class.encode_utf16().collect(),
    };
    unsafe {
        EnumWindows(close_window_cb, &ctx as *const CloseWindowsCtx as isize);
    }
}

#[cfg(windows)]
fn open_process(pid: u32) -> Result<win32::HANDLE, String> {
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            pid,
        );
        if handle == 0 {
            return Err(format!("OpenProcess({pid}) failed ({})", GetLastError()));
        }
        Ok(handle)
    }
}

/// Locate a sibling executable: beside our own exe, then the workspace target
/// dir (debug then release), then `DESKOMEGA_TARGET_DIR`.
#[cfg(windows)]
fn locate_sibling(name: &str) -> Result<String, String> {
    // 1. Beside our own executable.
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        let p = dir.join(name);
        if p.is_file() {
            return Ok(p.to_string_lossy().into_owned());
        }
    }
    // 2. Workspace target dir (debug then release).
    for profile in ["debug", "release"] {
        let p = std::path::Path::new("target").join(profile).join(name);
        if p.is_file() {
            return Ok(p.to_string_lossy().into_owned());
        }
        if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
            let p = std::path::Path::new(&manifest_dir)
                .join("../../target")
                .join(profile)
                .join(name);
            if p.is_file() {
                return Ok(p.to_string_lossy().into_owned());
            }
        }
    }
    // 3. DESKOMEGA_TARGET_DIR override.
    if let Ok(target) = std::env::var("DESKOMEGA_TARGET_DIR") {
        for profile in ["debug", "release"] {
            let p = std::path::Path::new(&target).join(profile).join(name);
            if p.is_file() {
                return Ok(p.to_string_lossy().into_owned());
            }
        }
    }
    Err(format!("sibling binary not found: {name}"))
}

// ---------------------------------------------------------------------------
// IPC health checks over the existing ACL'd named pipes (Windows only)
// ---------------------------------------------------------------------------

/// Query `system_service.exe` over the ACL'd service pipe (PING).
/// Returns true if a service answers Ok; false ("Not Installed") otherwise.
/// Never silently fails: absence of a service is reported as Not Installed.
#[cfg(windows)]
fn service_is_active() -> bool {
    let Ok(name) = service_pipe_name(SERVICE_PIPE_SUFFIX) else {
        return false;
    };
    let Ok(mut conn) = PipeConnection::connect(&name, 800) else {
        return false;
    };
    let Ok(()) = send_request(&mut conn, op::PING, 1, b"") else {
        return false;
    };
    let Ok(resp) = recv_response(&mut conn) else {
        return false;
    };
    resp.status == WireStatus::Ok
}

/// Send one plain-text command over the agent's ACL'd control pipe
/// (`ping` -> `pong`, `status` -> `agent: ok ...`, `revoke`, `release`).
#[cfg(windows)]
fn agent_control_cmd(cmd: &str) -> Result<String, String> {
    let name = session_pipe_name(AGENT_CONTROL_SUFFIX).map_err(|e| e.to_string())?;
    let mut conn = PipeConnection::connect(&name, 800)
        .map_err(|e| format!("agent control pipe unavailable: {e}"))?;
    conn.write_message(cmd.as_bytes())
        .map_err(|e| format!("agent control write failed: {e}"))?;
    let response = conn
        .read_message()
        .map_err(|e| format!("agent control read failed: {e}"))?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

#[cfg(windows)]
struct AgentControlStatus {
    active_sessions: usize,
}

/// Parse the agent control pipe's `status` reply:
/// `agent: ok revoked_generation=0 release_generation=0 active_sessions=0`.
#[cfg(windows)]
fn agent_control_status() -> Result<AgentControlStatus, String> {
    parse_agent_status(&agent_control_cmd("status")?)
}

#[cfg(windows)]
fn parse_agent_status(response: &str) -> Result<AgentControlStatus, String> {
    let trimmed = response.trim();
    if !trimmed.starts_with("agent: ok") {
        return Err(format!("unexpected agent status: {trimmed}"));
    }
    let active_sessions = trimmed
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("active_sessions="))
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| format!("agent status missing active_sessions: {trimmed}"))?;
    Ok(AgentControlStatus { active_sessions })
}

/// True only when the managed agent answers `ping` with `pong`.
#[cfg(windows)]
fn agent_control_ok() -> bool {
    matches!(
        agent_control_cmd("ping").as_deref().map(str::trim),
        Ok("pong")
    )
}

// ---------------------------------------------------------------------------
// Session grant (security crate) — never bypassed
// ---------------------------------------------------------------------------

/// Initial live permission mask for a managed agent start. The agent always
/// gets all three user-facing capabilities in its immutable grant ceiling so
/// the host can toggle them live over the ACL'd control pipe; the unchecked
/// boxes simply start disabled in this mask.
#[cfg(windows)]
fn host_live_mask(allow_input: bool, allow_clipboard: bool, allow_file_transfer: bool) -> u16 {
    let mut mask = Permissions::KNOWN_BITS;
    if !allow_input {
        mask &= !(Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT);
    }
    if !allow_clipboard {
        mask &= !Permissions::CLIPBOARD;
    }
    if !allow_file_transfer {
        mask &= !Permissions::FILE_TRANSFER;
    }
    mask
}

/// Build a short-lived local SessionGrant for this host. Permissions are
/// intersected with the allow-input toggle: nothing is granted unless opted
/// into. Used to prove to ourselves (and the agent) that input is only ever
/// offered when explicitly enabled.
#[cfg(windows)]
fn local_grant(allow_input: bool) -> Option<SessionGrant> {
    let mut session_id = [0u8; 16];
    random_bytes(&mut session_id);
    if session_id == [0u8; 16] {
        session_id[0] = 0x01;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut perms = Permissions(Permissions::SCREEN_VIEW);
    if allow_input {
        perms = Permissions::from_bits(
            perms.bits() | Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT,
        );
    }
    SessionGrant::issue(session_id, 1, perms, now, now + 30 * 60 * 1000).ok()
}

// ---------------------------------------------------------------------------
// Shared UI state (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostStatus {
    Starting,
    Ready,
    Connected,
    Stopped,
}

#[cfg(windows)]
impl HostStatus {
    fn as_str(self) -> &'static str {
        match self {
            HostStatus::Starting => "Starting",
            HostStatus::Ready => "Ready",
            HostStatus::Connected => "Connected",
            HostStatus::Stopped => "Stopped",
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewerStatus {
    Idle,
    Connecting,
    Connected,
    Disconnected,
}

#[cfg(windows)]
impl ViewerStatus {
    fn as_str(self) -> &'static str {
        match self {
            ViewerStatus::Idle => "Idle",
            ViewerStatus::Connecting => "Connecting",
            ViewerStatus::Connected => "Connected",
            ViewerStatus::Disconnected => "Disconnected",
        }
    }
}

/// What the viewer's stderr stream has told us about the current session.
#[cfg(windows)]
#[derive(Clone, Default)]
struct ViewerProbe {
    connected: bool,
    last_error: Option<String>,
    last_line: String,
}

/// One concurrently running (or recently ended) `viewer.exe` session. Multiple
/// entries let one DeskOmega window watch several remote PCs at once.
#[cfg(windows)]
#[derive(Clone)]
struct ViewerSession {
    id: u64,
    pid: Option<u32>,
    status: ViewerStatus,
    target: String,
    error: Option<String>,
    probe: Arc<Mutex<ViewerProbe>>,
}

#[cfg(windows)]
#[derive(Clone)]
struct ViewerProbeSnapshot {
    id: u64,
    pid: Option<u32>,
    alive: bool,
    probe: ViewerProbe,
}

#[cfg(windows)]
#[derive(Clone)]
struct RememberedPeer {
    name: String,
    address: String,
    connection_id: String,
    passcode: String,
}

#[cfg(windows)]
struct AppState {
    proc: ProcessManager,
    /// True once this shell has written the session passcode profile / started
    /// the host agent, i.e. the session files on disk belong to this instance
    /// and must be cleared on exit. Stays false when another agent already
    /// owned the session so a second DeskOmega instance never deletes the
    /// running instance's files.
    host_owned: bool,
    connection_id: Mutex<String>,
    passcode: Mutex<String>,
    endpoint: Mutex<String>,
    host_agent_pid: Mutex<Option<u32>>,
    host_status: Mutex<HostStatus>,
    host_error: Mutex<Option<String>>,
    host_op_seq: Arc<AtomicU64>,
    service_status: Mutex<String>,
    allow_input: Mutex<bool>,
    allow_clipboard: Mutex<bool>,
    allow_file_transfer: Mutex<bool>,
    viewer_sessions: Mutex<Vec<ViewerSession>>,
    next_viewer_id: u64,
    selected_viewer_id: Mutex<Option<u64>>,
    viewer_form_error: Mutex<Option<String>>,
    poll_in_flight: Arc<AtomicBool>,
    poll_pending: Arc<AtomicBool>,
    // Control window handles (owned by the main window).
    main_hwnd: win32::HWND,
    host_id_edit: win32::HWND,
    host_ep_edit: win32::HWND,
    host_pass_edit: win32::HWND,
    host_status_edit: win32::HWND,
    host_svc_edit: win32::HWND,
    host_detail_edit: win32::HWND,
    host_allow_input_checkbox: win32::HWND,
    host_allow_clipboard_checkbox: win32::HWND,
    host_allow_file_checkbox: win32::HWND,
    viewer_addr_edit: win32::HWND,
    viewer_pin_edit: win32::HWND,
    viewer_creds_edit: win32::HWND,
    viewer_peer_name_edit: win32::HWND,
    viewer_peer_combo: win32::HWND,
    viewer_remember_checkbox: win32::HWND,
    remembered_peers: Vec<RememberedPeer>,
    animation_tick: u8,
    viewer_state_edit: win32::HWND,
    viewer_detail_edit: win32::HWND,
    viewer_disconnect_button: win32::HWND,
}

#[cfg(windows)]
static MAIN_BACKGROUND_BRUSH: OnceLock<win32::HBRUSH> = OnceLock::new();
#[cfg(windows)]
static CARD_BRUSH: OnceLock<win32::HBRUSH> = OnceLock::new();
#[cfg(windows)]
static CARD_BORDER_BRUSH: OnceLock<win32::HBRUSH> = OnceLock::new();
#[cfg(windows)]
static UI_FONT: OnceLock<win32::HFONT> = OnceLock::new();
#[cfg(windows)]
static HEADING_FONT: OnceLock<win32::HFONT> = OnceLock::new();

#[cfg(windows)]
fn main_background_brush() -> win32::HBRUSH {
    *MAIN_BACKGROUND_BRUSH.get_or_init(|| unsafe { CreateSolidBrush(0x00EE_EAE4) })
}

#[cfg(windows)]
fn card_brush() -> win32::HBRUSH {
    *CARD_BRUSH.get_or_init(|| unsafe { CreateSolidBrush(0x00FF_FFFF) })
}

#[cfg(windows)]
fn card_border_brush() -> win32::HBRUSH {
    *CARD_BORDER_BRUSH.get_or_init(|| unsafe { CreateSolidBrush(0x00D5_CFC6) })
}

#[cfg(windows)]
fn make_ui_font(height: i32, weight: i32) -> win32::HFONT {
    let face = to_wide("Segoe UI");
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            face.as_ptr(),
        )
    }
}

#[cfg(windows)]
fn ui_font() -> win32::HFONT {
    *UI_FONT.get_or_init(|| make_ui_font(-15, 400))
}

#[cfg(windows)]
fn heading_font() -> win32::HFONT {
    *HEADING_FONT.get_or_init(|| make_ui_font(-16, 700))
}

#[cfg(windows)]
struct FontCtx {
    ui: win32::HFONT,
    heading: win32::HFONT,
}

#[cfg(windows)]
unsafe extern "system" fn apply_font_cb(child: win32::HWND, lparam: isize) -> i32 {
    let ctx = &*(lparam as *const FontCtx);
    let ctrl_id = GetWindowLongPtrW(child, GWLP_ID);
    let font = if ctrl_id == id::HEADING_HOST as isize || ctrl_id == id::HEADING_REMOTE as isize {
        ctx.heading
    } else {
        ctx.ui
    };
    if font != 0 {
        SendMessageW(child, WM_SETFONT, font as usize, 1);
    }
    1
}

#[cfg(windows)]
fn apply_ui_fonts(hwnd: win32::HWND) {
    let ctx = FontCtx {
        ui: ui_font(),
        heading: heading_font(),
    };
    unsafe {
        EnumChildWindows(hwnd, apply_font_cb, &ctx as *const FontCtx as isize);
    }
}

#[cfg(windows)]
fn paint_main_cards(hwnd: win32::HWND) {
    unsafe {
        let mut ps = win32::PAINTSTRUCT::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc != 0 {
            let mut rc = [0i32; 4];
            GetClientRect(hwnd, &mut rc);
            let w = rc[2] - rc[0];
            let h = rc[3] - rc[1];
            if w > 0 && h > 0 {
                FillRect(
                    hdc,
                    rc.as_ptr() as *const win32::c_void,
                    main_background_brush(),
                );
                let header = [12, 12, w - 12, 72];
                FillRect(hdc, header.as_ptr() as *const win32::c_void, card_brush());
                let old_font = win32::SelectObject(hdc, heading_font());
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, 0x0027_2B2F);
                let brand = to_wide("DeskOmega");
                win32::TextOutW(hdc, 30, 20, brand.as_ptr(), (brand.len() - 1) as i32);
                win32::SelectObject(hdc, ui_font());
                SetTextColor(hdc, 0x0066_6E_75);
                let tagline = to_wide("Remote access, made simple");
                win32::TextOutW(hdc, 31, 44, tagline.as_ptr(), (tagline.len() - 1) as i32);
                win32::SelectObject(hdc, old_font);
                let pad = 12;
                let top = 82;
                let gap = 10;
                let mid = w / 2;
                let left = [pad, top, mid - gap / 2, h - pad];
                let right = [mid + gap / 2, top, w - pad, h - pad];
                for card in [left, right] {
                    FillRect(hdc, card.as_ptr() as *const win32::c_void, card_brush());
                    FrameRect(
                        hdc,
                        card.as_ptr() as *const win32::c_void,
                        card_border_brush(),
                    );
                }
            }
        }
        EndPaint(hwnd, &ps);
    }
}

#[cfg(windows)]
unsafe extern "system" fn offset_child_controls(child: win32::HWND, _lparam: isize) -> i32 {
    const SWP_NOSIZE_LOCAL: u32 = 0x0001;
    win32::SetWindowPos(
        child,
        0,
        0,
        70,
        0,
        0,
        SWP_NOSIZE_LOCAL | SWP_NOZORDER | SWP_NOACTIVATE,
    );
    1
}

#[cfg(windows)]
impl AppState {
    fn new(main_hwnd: win32::HWND) -> Result<Self, String> {
        let remembered_peers = load_remembered_peers()?;
        Ok(Self {
            proc: ProcessManager::new()?,
            host_owned: false,
            connection_id: Mutex::new("Not sharing yet".to_string()),
            passcode: Mutex::new(session_passcode()),
            endpoint: Mutex::new(host_address_text()),
            host_agent_pid: Mutex::new(None),
            host_status: Mutex::new(HostStatus::Stopped),
            host_error: Mutex::new(None),
            host_op_seq: Arc::new(AtomicU64::new(0)),
            service_status: Mutex::new("Checking…".to_string()),
            allow_input: Mutex::new(false),
            allow_clipboard: Mutex::new(false),
            // File transfer is enabled by default so drag-and-drop works as
            // soon as a viewer connects; the host can still turn it off live.
            allow_file_transfer: Mutex::new(true),
            viewer_sessions: Mutex::new(Vec::new()),
            next_viewer_id: 1,
            selected_viewer_id: Mutex::new(None),
            viewer_form_error: Mutex::new(None),
            poll_in_flight: Arc::new(AtomicBool::new(false)),
            poll_pending: Arc::new(AtomicBool::new(false)),
            main_hwnd,
            host_id_edit: 0,
            host_ep_edit: 0,
            host_pass_edit: 0,
            host_status_edit: 0,
            host_svc_edit: 0,
            host_detail_edit: 0,
            host_allow_input_checkbox: 0,
            host_allow_clipboard_checkbox: 0,
            host_allow_file_checkbox: 0,
            viewer_addr_edit: 0,
            viewer_pin_edit: 0,
            viewer_creds_edit: 0,
            viewer_peer_name_edit: 0,
            viewer_peer_combo: 0,
            viewer_remember_checkbox: 0,
            remembered_peers,
            animation_tick: 0,
            viewer_state_edit: 0,
            viewer_detail_edit: 0,
            viewer_disconnect_button: 0,
        })
    }
}

#[cfg(windows)]
fn refresh_remembered_peer_combo(st: &AppState) {
    if st.viewer_peer_combo == 0 {
        return;
    }
    unsafe {
        SendMessageW(st.viewer_peer_combo, CB_RESETCONTENT, 0, 0);
        for peer in &st.remembered_peers {
            let label = to_wide(&format!("{} — {}", peer.name, peer.address));
            SendMessageW(
                st.viewer_peer_combo,
                CB_ADDSTRING,
                0,
                label.as_ptr() as isize,
            );
        }
        if !st.remembered_peers.is_empty() {
            SendMessageW(st.viewer_peer_combo, CB_SETCURSEL, 0, 0);
        }
    }
}

// ---------------------------------------------------------------------------
// GUI helpers (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn set_edit_text(hwnd: win32::HWND, text: &str) {
    unsafe {
        SendMessageW(hwnd, WM_SETTEXT, 0, to_wide(text).as_ptr() as isize);
    }
}

/// Update an edit control only when the text actually changed, so the
/// periodic refresh does not disturb selection or repaint needlessly.
#[cfg(windows)]
fn set_edit_text_if_changed(hwnd: win32::HWND, text: &str) {
    if get_edit_text(hwnd) != text {
        set_edit_text(hwnd, text);
    }
}

#[cfg(windows)]
fn get_edit_text(hwnd: win32::HWND) -> String {
    unsafe {
        let mut buf = [0u16; 2048];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..n.max(0) as usize])
    }
}

#[cfg(windows)]
fn select_remembered_peer(hwnd: win32::HWND) {
    with_state_mut(hwnd, |st| {
        let index = unsafe { SendMessageW(st.viewer_peer_combo, CB_GETCURSEL, 0, 0) };
        if index < 0 {
            return;
        }
        let Some(peer) = st.remembered_peers.get(index as usize).cloned() else {
            return;
        };
        set_edit_text(st.viewer_peer_name_edit, &peer.name);
        set_edit_text(st.viewer_addr_edit, &peer.address);
        set_edit_text(st.viewer_pin_edit, &peer.connection_id);
        set_edit_text(st.viewer_creds_edit, &peer.passcode);
        unsafe {
            SendMessageW(st.viewer_remember_checkbox, BM_SETCHECK, 1, 0);
        }
    });
}

#[cfg(windows)]
fn remember_current_peer(hwnd: win32::HWND) -> Result<(), String> {
    with_state_mut(hwnd, |st| {
        let name = get_edit_text(st.viewer_peer_name_edit).trim().to_string();
        let address = get_edit_text(st.viewer_addr_edit).trim().to_string();
        let id_text = get_edit_text(st.viewer_pin_edit);
        let passcode = get_edit_text(st.viewer_creds_edit);
        let connection_id = protocol::normalize_connection_code(id_text.trim())
            .ok_or_else(|| "Enter a valid 6-character Connection ID before saving.".to_string())?;
        if address.is_empty() {
            return Err("Enter the other PC's address before saving it.".into());
        }
        if passcode.trim().is_empty() {
            return Err("Enter the current passcode before saving this PC.".into());
        }
        let name = if name.is_empty() {
            address.clone()
        } else {
            name
        };
        let peer = RememberedPeer {
            name,
            address,
            connection_id,
            passcode,
        };
        let previous = st.remembered_peers.clone();
        if let Some(index) = st.remembered_peers.iter().position(|saved| {
            saved.address == peer.address && saved.connection_id == peer.connection_id
        }) {
            st.remembered_peers.remove(index);
        }
        if st.remembered_peers.len() >= MAX_REMEMBERED_PEERS {
            st.remembered_peers = previous;
            return Err(format!(
                "The saved-PC list is full (maximum {MAX_REMEMBERED_PEERS}). Forget a PC first."
            ));
        }
        st.remembered_peers.insert(0, peer);
        if let Err(error) = persist_remembered_peers(&st.remembered_peers) {
            st.remembered_peers = previous;
            return Err(error);
        }
        refresh_remembered_peer_combo(st);
        unsafe {
            SendMessageW(st.viewer_remember_checkbox, BM_SETCHECK, 1, 0);
        }
        Ok(())
    })
    .unwrap_or_else(|| Err("DeskOmega window state is unavailable.".into()))
}

#[cfg(windows)]
fn forget_selected_peer(hwnd: win32::HWND) {
    let result = with_state_mut(hwnd, |st| {
        let index = unsafe { SendMessageW(st.viewer_peer_combo, CB_GETCURSEL, 0, 0) };
        if index < 0 || index as usize >= st.remembered_peers.len() {
            return Err("Select a saved PC to forget.".to_string());
        }
        let previous = st.remembered_peers.clone();
        st.remembered_peers.remove(index as usize);
        if let Err(error) = persist_remembered_peers(&st.remembered_peers) {
            st.remembered_peers = previous;
            return Err(error);
        }
        refresh_remembered_peer_combo(st);
        set_edit_text(st.viewer_peer_name_edit, "");
        set_edit_text(st.viewer_creds_edit, "");
        unsafe {
            SendMessageW(st.viewer_remember_checkbox, BM_SETCHECK, 0, 0);
        }
        Ok(())
    });
    if let Some(Err(error)) = result {
        with_state_mut(hwnd, |st| set_edit_text(st.viewer_detail_edit, &error));
    }
}

#[cfg(windows)]
fn copy_to_clipboard(hwnd: win32::HWND, text: &str) {
    let wide = to_wide(text);
    unsafe {
        if OpenClipboard(hwnd) != 0 {
            EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, (wide.len() * 2) as isize);
            if hmem != 0 {
                let ptr = GlobalLock(hmem) as *mut u16;
                core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                GlobalUnlock(hmem);
                SetClipboardData(CF_UNICODETEXT, hmem);
            }
            CloseClipboard();
        }
    }
}

#[cfg(windows)]
fn create_label(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
) -> win32::HWND {
    unsafe {
        CreateWindowExW(
            0,
            to_wide("STATIC").as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            x,
            y,
            w,
            h,
            hwnd_parent,
            core::ptr::null_mut(),
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn create_button(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    ctrl_id: u32,
) -> win32::HWND {
    unsafe {
        CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            x,
            y,
            w,
            h,
            hwnd_parent,
            ctrl_id as *mut win32::c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn create_checkbox(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    ctrl_id: u32,
) -> win32::HWND {
    unsafe {
        CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_CHECKBOX | BS_LEFTTEXT,
            x,
            y,
            w,
            h,
            hwnd_parent,
            ctrl_id as *mut win32::c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn create_combo_box(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    ctrl_id: u32,
) -> win32::HWND {
    unsafe {
        CreateWindowExW(
            0,
            to_wide("COMBOBOX").as_ptr(),
            to_wide("").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | CBS_DROPDOWNLIST,
            x,
            y,
            w,
            h,
            hwnd_parent,
            ctrl_id as *mut win32::c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn create_edit_with_style(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    extra_style: u32,
    ctrl_id: u32,
) -> win32::HWND {
    unsafe {
        CreateWindowExW(
            0,
            to_wide("EDIT").as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_LEFT | extra_style,
            x,
            y,
            w,
            h,
            hwnd_parent,
            ctrl_id as *mut win32::c_void,
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn create_edit(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    readonly: bool,
    ctrl_id: u32,
) -> win32::HWND {
    let style = if readonly { ES_READONLY } else { 0 };
    create_edit_with_style(hwnd_parent, x, y, w, h, text, style, ctrl_id)
}

#[cfg(windows)]
fn create_password_edit(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    ctrl_id: u32,
) -> win32::HWND {
    create_edit_with_style(hwnd_parent, x, y, w, h, "", ES_PASSWORD, ctrl_id)
}

#[cfg(windows)]
fn create_multiline_edit(
    hwnd_parent: win32::HWND,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
) -> win32::HWND {
    create_edit_with_style(hwnd_parent, x, y, w, h, text, ES_MULTILINE | ES_READONLY, 0)
}

#[cfg(windows)]
fn with_state<F, R>(hwnd: win32::HWND, f: F) -> Option<R>
where
    F: FnOnce(&AppState) -> R,
{
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState };
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { f(&*ptr) })
}

#[cfg(windows)]
fn with_state_mut<F, R>(hwnd: win32::HWND, f: F) -> Option<R>
where
    F: FnOnce(&mut AppState) -> R,
{
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState };
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { f(&mut *ptr) })
}

// ---------------------------------------------------------------------------
// UI construction / status refresh (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn build_ui(hwnd: win32::HWND, st: &mut AppState) {
    st.main_hwnd = hwnd;
    let (screen_w, screen_h) = unsafe { (GetSystemMetrics(0), GetSystemMetrics(1)) };
    let w = 1120.min(screen_w.saturating_sub(32)).max(920);
    let h = 760.min(screen_h.saturating_sub(64)).max(640);
    let (x, y) = ((screen_w - w).max(0) / 2, (screen_h - h).max(0) / 2);
    unsafe {
        SetWindowPos(hwnd, 0, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }

    let panel_w = (w - 40) / 2 - 10;
    let y_top = 20;

    // ----- Left panel: Host / "Allow Remote Access" -----
    create_label(hwnd, 24, 2, panel_w, 24, "SHARE THIS PC");
    let lx = 40;
    let lw = panel_w - 20;
    let mut cy = y_top + 30;

    create_label(
        hwnd,
        lx,
        cy,
        lw,
        18,
        "Connection ID (share this with the other person):",
    );
    cy += 20;
    st.host_id_edit = create_edit(hwnd, lx, cy, lw - 70, 22, "", true, 0);
    set_edit_text(st.host_id_edit, &st.connection_id.lock().unwrap());
    create_button(hwnd, lx + lw - 64, cy, 64, 22, "Copy", id::HOST_COPY_ID);
    cy += 34;

    create_label(
        hwnd,
        lx,
        cy,
        lw,
        18,
        "This PC's address (share with the other person):",
    );
    cy += 20;
    st.host_ep_edit = create_edit(hwnd, lx, cy, lw - 70, 22, "", true, 0);
    set_edit_text(st.host_ep_edit, &st.endpoint.lock().unwrap());
    create_button(hwnd, lx + lw - 64, cy, 64, 22, "Copy", id::HOST_COPY_ADDR);
    cy += 34;

    create_label(hwnd, lx, cy, lw, 18, "One-time passcode:");
    cy += 20;
    st.host_pass_edit = create_edit(hwnd, lx, cy, lw - 164, 22, "", true, 0);
    set_edit_text(st.host_pass_edit, &st.passcode.lock().unwrap());
    create_button(
        hwnd,
        lx + lw - 158,
        cy,
        62,
        22,
        "Copy",
        id::HOST_COPY_PASSCODE,
    );
    create_button(hwnd, lx + lw - 90, cy, 90, 22, "Regenerate", id::HOST_REGEN);
    cy += 34;

    create_label(hwnd, lx, cy, lw, 18, "Sharing status:");
    cy += 20;
    st.host_status_edit = create_edit(hwnd, lx, cy, lw - 144, 22, "", true, 0);
    set_edit_text(st.host_status_edit, HostStatus::Stopped.as_str());
    create_button(hwnd, lx + lw - 138, cy, 68, 22, "Start", id::HOST_START);
    create_button(hwnd, lx + lw - 64, cy, 64, 22, "Stop", id::HOST_STOP);
    cy += 32;

    st.host_allow_input_checkbox = create_checkbox(
        hwnd,
        lx,
        cy,
        lw,
        22,
        "Allow keyboard and mouse control (live toggle)",
        id::HOST_ALLOW_INPUT,
    );
    cy += 25;
    st.host_allow_clipboard_checkbox = create_checkbox(
        hwnd,
        lx,
        cy,
        lw,
        22,
        "Allow clipboard text sync (live toggle)",
        id::HOST_ALLOW_CLIPBOARD,
    );
    cy += 25;
    st.host_allow_file_checkbox = create_checkbox(
        hwnd,
        lx,
        cy,
        lw,
        22,
        "Allow file transfers (live toggle)",
        id::HOST_ALLOW_FILE_TRANSFER,
    );
    unsafe {
        SendMessageW(st.host_allow_file_checkbox, BM_SETCHECK, 1, 0);
    }
    cy += 30;

    create_label(hwnd, lx, cy, lw, 18, "Background service:");
    cy += 20;
    st.host_svc_edit = create_edit(hwnd, lx, cy, lw, 22, "", true, 0);
    set_edit_text(st.host_svc_edit, &st.service_status.lock().unwrap());
    cy += 34;

    create_button(hwnd, lx, cy, lw, 32, "Disconnect / Revoke", id::HOST_REVOKE);
    cy += 42;

    st.host_detail_edit = create_multiline_edit(hwnd, lx, cy, lw, 82, "");

    // ----- Right panel: Viewer / "Control Remote PC" -----
    let x2 = 20 + panel_w + 20;
    create_label(hwnd, x2 + 4, 2, panel_w, 24, "CONNECT TO A PC");
    let rx = x2 + 20;
    let rw = panel_w - 20;
    let mut cy2 = y_top + 30;

    create_label(
        hwnd,
        rx,
        cy2,
        rw,
        18,
        "Remembered PCs (encrypted for this Windows account):",
    );
    cy2 += 20;
    st.viewer_peer_combo = create_combo_box(hwnd, rx, cy2, rw - 86, 150, id::VIEWER_PEER_COMBO);
    create_button(
        hwnd,
        rx + rw - 80,
        cy2,
        80,
        24,
        "Forget",
        id::VIEWER_FORGET_PEER,
    );
    refresh_remembered_peer_combo(st);
    cy2 += 34;

    create_label(hwnd, rx, cy2, rw, 18, "Name for this PC:");
    cy2 += 20;
    st.viewer_peer_name_edit = create_edit(hwnd, rx, cy2, rw, 22, "", false, 0);
    cy2 += 34;

    create_label(
        hwnd,
        rx,
        cy2,
        rw,
        18,
        "Other PC's address (for example 192.168.1.25:4433):",
    );
    cy2 += 20;
    st.viewer_addr_edit = create_edit(hwnd, rx, cy2, rw, 22, "", false, 0);
    cy2 += 34;

    create_label(hwnd, rx, cy2, rw, 18, "Their Connection ID (6 characters):");
    cy2 += 20;
    st.viewer_pin_edit = create_edit(hwnd, rx, cy2, rw, 22, "", false, 0);
    cy2 += 34;

    create_label(hwnd, rx, cy2, rw, 18, "Their one-time passcode:");
    cy2 += 20;
    st.viewer_creds_edit = create_password_edit(hwnd, rx, cy2, rw, 22, 0);
    cy2 += 28;

    st.viewer_remember_checkbox = create_checkbox(
        hwnd,
        rx,
        cy2,
        rw,
        22,
        "Remember this PC and encrypted passcode",
        id::VIEWER_REMEMBER_PEER,
    );
    cy2 += 28;

    create_button(hwnd, rx, cy2, 90, 32, "Connect", id::VIEWER_CONNECT);
    st.viewer_disconnect_button = create_button(
        hwnd,
        rx + 100,
        cy2,
        90,
        32,
        "Disconnect",
        id::VIEWER_DISCONNECT,
    );
    cy2 += 44;

    create_label(hwnd, rx, cy2, rw, 18, "Connection state:");
    cy2 += 20;
    st.viewer_state_edit = create_edit(hwnd, rx, cy2, rw, 22, "Idle", true, 0);
    set_edit_text(st.viewer_state_edit, ViewerStatus::Idle.as_str());
    cy2 += 34;

    st.viewer_detail_edit = create_multiline_edit(hwnd, rx, cy2, rw, 120, "");
    set_edit_text(
        st.viewer_detail_edit,
        "Choose a remembered PC or enter its address, 6-character Connection ID and passcode. Connect opens the remote desktop maximized. To control both PCs at once, Start sharing here and select Connect; do the same in DeskOmega on the other PC.",
    );

    // Pre-fill the most recently used saved PC for a one-click reconnect.
    if !st.remembered_peers.is_empty() {
        select_remembered_peer(hwnd);
    }

    // The branded masthead creates a clear top-level hierarchy while retaining
    // the existing workflows and controls below it.
    unsafe { EnumChildWindows(hwnd, offset_child_controls, 0) };

    // Reflect current status immediately.
    refresh_status(st);
}

#[cfg(windows)]
struct StatusProbe {
    service_active: bool,
    agent_pid: Option<u32>,
    agent_alive: bool,
    agent_status: Option<Result<AgentControlStatus, String>>,
    connection_id: Option<String>,
    agent_exit_reason: Option<String>,
    viewers: Vec<ViewerProbeSnapshot>,
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    match open_process(pid) {
        Ok(handle) => {
            let mut code = 0u32;
            let alive =
                unsafe { GetExitCodeProcess(handle, &mut code) != 0 && code == STILL_ACTIVE };
            unsafe { CloseHandle(handle) };
            alive
        }
        Err(_) => false,
    }
}

#[cfg(windows)]
fn collect_status_probe(agent_pid: Option<u32>, viewers: Vec<ViewerSession>) -> StatusProbe {
    let service_active = service_is_active();
    let agent_alive = agent_pid.is_some_and(process_alive);
    let agent_status = if agent_alive {
        Some(agent_control_status())
    } else {
        None
    };
    let connection_id = if agent_alive {
        cert_connection_id()
    } else {
        None
    };
    let agent_exit_reason = if agent_pid.is_some() && !agent_alive {
        agent_log_path()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| last_line_of(&text))
            .filter(|line| line.starts_with("agent:"))
    } else {
        None
    };
    let viewer_snapshots = viewers
        .into_iter()
        .map(|s| {
            let alive = s.pid.is_some_and(process_alive);
            let probe = s.probe.lock().unwrap_or_else(|p| p.into_inner()).clone();
            ViewerProbeSnapshot {
                id: s.id,
                pid: s.pid,
                alive,
                probe,
            }
        })
        .collect();
    StatusProbe {
        service_active,
        agent_pid,
        agent_alive,
        agent_status,
        connection_id,
        agent_exit_reason,
        viewers: viewer_snapshots,
    }
}

#[cfg(windows)]
fn apply_status_probe(st: &mut AppState, probe: StatusProbe) {
    *st.service_status.lock().unwrap() = if probe.service_active {
        "Active".to_string()
    } else {
        "Not installed".to_string()
    };

    if *st.host_agent_pid.lock().unwrap() == probe.agent_pid {
        if probe.agent_alive {
            match probe.agent_status {
                Some(Ok(control)) => {
                    *st.host_status.lock().unwrap() = if control.active_sessions > 0 {
                        HostStatus::Connected
                    } else {
                        HostStatus::Ready
                    };
                    *st.connection_id.lock().unwrap() = probe
                        .connection_id
                        .unwrap_or_else(|| "Starting…".to_string());
                    *st.host_error.lock().unwrap() = None;
                }
                Some(Err(error)) => {
                    *st.host_status.lock().unwrap() = HostStatus::Starting;
                    if error.starts_with("unexpected agent status")
                        || error.starts_with("agent status missing")
                    {
                        *st.host_error.lock().unwrap() = Some(error);
                    }
                }
                None => {}
            }
        } else if let Some(pid) = probe.agent_pid {
            *st.host_agent_pid.lock().unwrap() = None;
            st.proc.forget_pid(pid);
            let reason = probe
                .agent_exit_reason
                .map(|line| truncate_chars(&line, 140));
            *st.host_error.lock().unwrap() = Some(match reason {
                Some(line) => format!("agent.exe exited: {line}"),
                None => "agent.exe exited unexpectedly".to_string(),
            });
            *st.host_status.lock().unwrap() = HostStatus::Stopped;
            *st.connection_id.lock().unwrap() = "Not sharing yet".to_string();
        }
    }

    // Update each viewer session snapshot. Take the session lock in a
    // scoped statement: Rust keeps temporaries from an `if let` scrutinee
    // alive for the whole block, so locking inline would self-deadlock when
    // the body locks the same mutex again.
    for snap in probe.viewers {
        let mut old_pid = None;
        let pos = {
            let sessions = st.viewer_sessions.lock().unwrap();
            sessions.iter().position(|s| s.id == snap.id)
        };
        if let Some(pos) = pos {
            let mut sessions = st.viewer_sessions.lock().unwrap();
            if let Some(session) = sessions.get_mut(pos) {
                session.pid = snap.pid;
                if snap.alive {
                    session.status = if snap.probe.connected {
                        ViewerStatus::Connected
                    } else {
                        ViewerStatus::Connecting
                    };
                } else {
                    session.status = ViewerStatus::Disconnected;
                    old_pid = session.pid.take();
                }
            }
        }
        if let Some(pid) = old_pid {
            st.proc.forget_pid(pid);
        }
    }
    render_status(st);
}

#[cfg(windows)]
fn request_status_probe(hwnd: win32::HWND) {
    let Some((in_flight, pending, agent_pid, viewers)) = with_state(hwnd, |st| {
        (
            Arc::clone(&st.poll_in_flight),
            Arc::clone(&st.poll_pending),
            *st.host_agent_pid.lock().unwrap(),
            st.viewer_sessions.lock().unwrap().clone(),
        )
    }) else {
        return;
    };
    if in_flight.swap(true, Ordering::SeqCst) {
        // Remember that state changed while the previous probe was running;
        // refresh again as soon as it completes instead of waiting a full
        // timer interval.
        pending.store(true, Ordering::SeqCst);
        return;
    }
    std::thread::spawn(move || {
        let probe = collect_status_probe(agent_pid, viewers);
        let ptr = Box::into_raw(Box::new(probe));
        if unsafe { PostMessageW(hwnd, WM_APP_STATUS, 0, ptr as isize) } == 0 {
            drop(unsafe { Box::from_raw(ptr) });
            in_flight.store(false, Ordering::SeqCst);
        }
    });
}

#[cfg(windows)]
fn refresh_status(st: &mut AppState) {
    render_status(st);
}

#[cfg(windows)]
#[allow(clippy::question_mark)]
fn selected_viewer_session(st: &AppState) -> Option<ViewerSession> {
    let id = match *st.selected_viewer_id.lock().unwrap() {
        Some(id) => id,
        None => return None,
    };
    let sessions = st.viewer_sessions.lock().unwrap();
    sessions.iter().find(|s| s.id == id).cloned()
}

#[cfg(windows)]
fn render_status(st: &mut AppState) {
    *st.endpoint.lock().unwrap() = host_address_text();
    let host_status = *st.host_status.lock().unwrap();
    let connection_id = st.connection_id.lock().unwrap().clone();
    let host_error = st.host_error.lock().unwrap().clone();
    let selected_viewer = selected_viewer_session(st);
    let viewer_status = selected_viewer
        .as_ref()
        .map(|s| s.status)
        .unwrap_or(ViewerStatus::Idle);
    let dots = "·".repeat((st.animation_tick % 4) as usize);
    let host_status_text = if host_error.is_some() {
        "Error".to_string()
    } else if host_status == HostStatus::Starting {
        format!("Starting{dots}")
    } else {
        host_status.as_str().to_string()
    };
    let endpoint = st.endpoint.lock().unwrap().clone();
    let host_detail = match (host_status, host_error) {
        (_, Some(error)) => format!("Agent error: {error}"),
        (HostStatus::Stopped, None) => "Sharing is off. Select Start to let someone connect to this PC.".to_string(),
        (HostStatus::Starting, None) => "Starting the host and preparing a secure connection…".to_string(),
        (HostStatus::Ready, None) => format!(
            "Ready to share at {endpoint}. Give the other person this address, your Connection ID and one-time passcode. Enable live input only if you want to allow their keyboard and mouse."
        ),
        (HostStatus::Connected, None) => format!(
            "Someone is connected at {endpoint}. Select Disconnect / Revoke to end the session and invalidate the passcode."
        ),
    };
    let (probe_connected, probe_error, probe_last_line) = match selected_viewer.as_ref() {
        Some(s) => {
            let probe = s.probe.lock().unwrap_or_else(|p| p.into_inner());
            (
                probe.connected,
                probe.last_error.clone(),
                probe.last_line.clone(),
            )
        }
        None => (false, None, String::new()),
    };
    let error = probe_error.or_else(|| selected_viewer.as_ref().and_then(|s| s.error.clone()));
    let target = selected_viewer
        .as_ref()
        .map(|s| s.target.clone())
        .unwrap_or_default();
    let viewer_detail = match viewer_status {
        ViewerStatus::Idle => "Not connected. Enter the other PC's address, Connection ID and passcode, then select Connect.".to_string(),
        ViewerStatus::Connecting => format!("Connecting to {target} — waiting for the host to authenticate this connection…"),
        ViewerStatus::Connected => format!("Connected to {target}. The remote screen is shown in its separate viewer window."),
        ViewerStatus::Disconnected => match error {
            Some(error) => friendly_viewer_error(&error),
            None if probe_connected => "Disconnected from the other PC.".to_string(),
            None if !probe_last_line.is_empty() => format!("Disconnected. Last status: {probe_last_line}"),
            None => "Disconnected. Check the address, Connection ID and passcode, then try again.".to_string(),
        },
    };
    set_edit_text_if_changed(st.host_id_edit, &connection_id);
    set_edit_text_if_changed(st.host_ep_edit, &endpoint);
    set_edit_text_if_changed(st.host_status_edit, &host_status_text);
    set_edit_text_if_changed(st.host_svc_edit, &st.service_status.lock().unwrap());
    set_edit_text_if_changed(st.host_detail_edit, &host_detail);
    let viewer_state_text = if viewer_status == ViewerStatus::Connecting {
        format!("Connecting{dots}")
    } else {
        viewer_status.as_str().to_string()
    };
    set_edit_text_if_changed(st.viewer_state_edit, &viewer_state_text);
    set_edit_text_if_changed(st.viewer_detail_edit, &viewer_detail);
    unsafe {
        EnableWindow(
            st.viewer_disconnect_button,
            i32::from(viewer_status != ViewerStatus::Idle),
        );
    }
}

#[cfg(windows)]
fn friendly_viewer_error(error: &str) -> String {
    let lower = error.to_ascii_lowercase();
    let hint = if lower.contains("certificate")
        || lower.contains("fingerprint")
        || lower.contains("connection id")
    {
        "Check that you entered the other PC's current 6-character Connection ID."
    } else if lower.contains("password") || lower.contains("authentication") {
        "Check the one-time passcode and try again."
    } else if lower.contains("refused") || lower.contains("timed out") || lower.contains("connect")
    {
        "Check the address, make sure both PCs are on the same network or VPN, and allow DeskOmega through Windows Firewall."
    } else {
        "Check the other PC's address and sharing status, then try again."
    };
    format!("Disconnected: {} {hint}", truncate_chars(error, 140))
}

/// 6-character Connection ID derived from the managed agent's exported TLS
/// certificate, or None if the agent has not written it yet.
#[cfg(windows)]
fn cert_connection_id() -> Option<String> {
    let bytes = std::fs::read(cert_path().ok()?).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let digest = security::update::sha256_bytes(&bytes);
    Some(protocol::connection_code(&digest))
}

// ---------------------------------------------------------------------------
// Process control actions (Windows only)
// ---------------------------------------------------------------------------

/// Serializes every operation that reads/writes/clears the host's Argon2id
/// profile. Preparing a password runs Argon2id, so it never happens on the UI
/// thread; the lock guarantees a cancelled start cannot overwrite a newer
/// profile or leave stale credentials behind.
#[cfg(windows)]
fn host_profile_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(windows)]
struct HostStartReady {
    exe: String,
    profile: PathBuf,
    cert: PathBuf,
    allow_input: bool,
    allow_clipboard: bool,
    allow_file_transfer: bool,
}

#[cfg(windows)]
struct HostStartOutcome {
    seq: u64,
    result: Result<HostStartReady, String>,
}

/// Background half of Start/restart: validates the local grant and paths,
/// checks for a conflicting agent, derives/writes the Argon2id profile and
/// clears the old certificate. It never touches the UI.
#[cfg(windows)]
fn prepare_host_start(
    seq: u64,
    seq_arc: &AtomicU64,
    allow_input: bool,
    allow_clipboard: bool,
    allow_file_transfer: bool,
    passcode: &str,
) -> Result<HostStartReady, String> {
    let grant = local_grant(allow_input)
        .ok_or_else(|| "could not create a local session grant".to_string())?;
    // Defense: never run a host without at least screen_view.
    if !grant.has_permission(Capability::ScreenView) {
        return Err("local session grant lacks screen_view".into());
    }
    let exe = locate_sibling("agent.exe")?;
    let _guard = host_profile_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if seq_arc.load(Ordering::SeqCst) != seq {
        return Err("host start superseded".into());
    }
    if agent_control_ok() {
        return Err("another agent is already running in this Windows session".into());
    }
    let profile = unattended_path()?;
    let cert = cert_path()?;
    configure_host_password(&exe, &profile, passcode)?;
    // If Start was cancelled/restarted while Argon2id was running, leave the
    // cleanup to the operation that superseded us (it holds/will take the same
    // lock) rather than deleting a newer profile.
    if seq_arc.load(Ordering::SeqCst) != seq {
        return Err("host start superseded".into());
    }
    let _ = std::fs::remove_file(&cert);
    Ok(HostStartReady {
        exe,
        profile,
        cert,
        allow_input,
        allow_clipboard,
        allow_file_transfer,
    })
}

/// Start (or restart) the managed host agent without blocking the UI thread.
/// The status flips to Starting immediately; Argon2id password setup and
/// control-pipe checks run on a worker thread and post the result back.
#[cfg(windows)]
fn request_start_agent(hwnd: win32::HWND) {
    let Some((seq, seq_arc, allow_input, allow_clipboard, allow_file_transfer, passcode)) =
        with_state_mut(hwnd, |st| {
            let seq = st.host_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
            let allow_input = *st.allow_input.lock().unwrap();
            let allow_clipboard = *st.allow_clipboard.lock().unwrap();
            let allow_file_transfer = *st.allow_file_transfer.lock().unwrap();
            let passcode = st.passcode.lock().unwrap().clone();
            *st.host_error.lock().unwrap() = None;
            *st.host_status.lock().unwrap() = HostStatus::Starting;
            *st.connection_id.lock().unwrap() = "Starting...".to_string();
            if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
                st.proc.stop_by_pid(pid);
            }
            render_status(st);
            (
                seq,
                Arc::clone(&st.host_op_seq),
                allow_input,
                allow_clipboard,
                allow_file_transfer,
                passcode,
            )
        })
    else {
        return;
    };
    std::thread::spawn(move || {
        let result = prepare_host_start(
            seq,
            &seq_arc,
            allow_input,
            allow_clipboard,
            allow_file_transfer,
            &passcode,
        );
        let ptr = Box::into_raw(Box::new(HostStartOutcome { seq, result }));
        if unsafe { PostMessageW(hwnd, WM_APP_HOST_DONE, 0, ptr as isize) } == 0 {
            drop(unsafe { Box::from_raw(ptr) });
        }
    });
}

/// UI-thread completion for [`request_start_agent`]. Spawns the agent only if
/// this outcome still belongs to the latest Start/Stop/Revoke operation.
#[cfg(windows)]
fn apply_host_start_outcome(hwnd: win32::HWND, outcome: HostStartOutcome) {
    let applied = with_state_mut(hwnd, |st| {
        if st.host_op_seq.load(Ordering::SeqCst) != outcome.seq {
            return false;
        }
        match outcome.result {
            Ok(ready) => {
                // The profile has been (re)written by this instance: we now own
                // the session files and must clear them when DeskOmega exits.
                st.host_owned = true;
                let mut cmd = Command::new(&ready.exe);
                cmd.arg("--listen").arg(AGENT_LISTEN);
                cmd.arg("--unattended").arg(&ready.profile);
                cmd.arg("--cert-out").arg(&ready.cert);
                // Keep all three capabilities in the immutable grant ceiling so
                // the host can enable/disable them live during a session via
                // the ACL'd control pipe; the initial live mask enforces the
                // current checkbox state from the very first session.
                let live_mask = host_live_mask(
                    ready.allow_input,
                    ready.allow_clipboard,
                    ready.allow_file_transfer,
                );
                cmd.arg("--allow-input")
                    .arg("--allow-audio")
                    .arg("--allow-clipboard")
                    .arg("--clipboard-sync")
                    .arg("--allow-file-transfer")
                    .arg("--live-mask")
                    .arg(format!("0x{live_mask:04X}"));
                let log_path = agent_log_path();
                match st.proc.spawn_logged(cmd, log_path.as_deref()) {
                    Ok(pid) => {
                        *st.host_agent_pid.lock().unwrap() = Some(pid);
                        *st.host_status.lock().unwrap() = HostStatus::Starting;
                        *st.connection_id.lock().unwrap() = "Starting...".to_string();
                    }
                    Err(e) => {
                        *st.host_status.lock().unwrap() = HostStatus::Stopped;
                        *st.host_error.lock().unwrap() =
                            Some(format!("failed to start agent.exe: {e}"));
                    }
                }
            }
            Err(e) => {
                *st.host_status.lock().unwrap() = HostStatus::Stopped;
                *st.host_error.lock().unwrap() = Some(e);
            }
        }
        render_status(st);
        true
    })
    .unwrap_or(false);
    if applied {
        request_status_probe(hwnd);
    }
}

#[cfg(windows)]
fn start_agent(hwnd: win32::HWND) {
    request_start_agent(hwnd);
}

/// Apply an input/clipboard/file permission checkbox change. The checkbox is
/// both the pre-authorization state baked into the next agent start (via
/// `--live-mask`) and the live desired state for the currently managed agent.
/// The GUI always starts the agent with all three capabilities in the grant
/// ceiling, so a running agent can be toggled live over the ACL'd control pipe
/// without dropping the active session. Only while the agent is still starting
/// (control pipe not yet ready) is the start restarted with the new mask.
#[cfg(windows)]
fn apply_host_feature_toggle(hwnd: win32::HWND, cmd_id: u32, checked: bool) {
    let feature = match cmd_id {
        id::HOST_ALLOW_INPUT => "input",
        id::HOST_ALLOW_CLIPBOARD => "clipboard",
        id::HOST_ALLOW_FILE_TRANSFER => "files",
        _ => return,
    };
    let Some((changed, starting, owned)) = with_state_mut(hwnd, |st| {
        let changed = match cmd_id {
            id::HOST_ALLOW_INPUT => {
                let mut allow = st.allow_input.lock().unwrap();
                let changed = *allow != checked;
                *allow = checked;
                changed
            }
            id::HOST_ALLOW_CLIPBOARD => {
                let mut allow = st.allow_clipboard.lock().unwrap();
                let changed = *allow != checked;
                *allow = checked;
                changed
            }
            _ => {
                let mut allow = st.allow_file_transfer.lock().unwrap();
                let changed = *allow != checked;
                *allow = checked;
                changed
            }
        };
        let starting = *st.host_status.lock().unwrap() == HostStatus::Starting;
        let owned = st.host_agent_pid.lock().unwrap().is_some();
        (changed, starting, owned)
    }) else {
        return;
    };
    if !changed || (!owned && !starting) {
        return;
    }
    if starting {
        // Control pipe may not be listening yet; restart the start-up with
        // the updated --live-mask (no session has connected yet).
        start_agent(hwnd);
        request_status_probe(hwnd);
        return;
    }
    let cmd = format!("allow {feature} {}", if checked { "on" } else { "off" });
    std::thread::spawn(move || {
        if let Err(e) = agent_control_cmd(&cmd) {
            eprintln!("[deskomega] live permission update failed ({cmd}): {e}");
        }
    });
}

/// Stop the managed agent and invalidate access: stop it immediately on the
/// UI thread, then revoke/delete the Argon2id profile and exported certificate
/// in the background while rotating the session passcode.
#[cfg(windows)]
fn revoke_host(hwnd: win32::HWND) {
    let Some(cleanup) = with_state_mut(hwnd, |st| {
        // Cancel any in-flight start so it cannot spawn after revocation.
        st.host_op_seq.fetch_add(1, Ordering::SeqCst);
        let starting = *st.host_status.lock().unwrap() == HostStatus::Starting;
        let owned = st.host_owned;
        // Never touch session files that belong to another instance's agent.
        if !owned && !starting {
            return false;
        }
        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
            st.proc.stop_by_pid(pid);
        }
        *st.host_status.lock().unwrap() = HostStatus::Stopped;
        *st.host_error.lock().unwrap() = None;
        *st.connection_id.lock().unwrap() = "Not sharing yet".to_string();
        st.host_owned = false;
        let new_pass = session_passcode();
        *st.passcode.lock().unwrap() = new_pass.clone();
        set_edit_text(st.host_pass_edit, &new_pass);
        render_status(st);
        true
    }) else {
        return;
    };
    if cleanup {
        std::thread::spawn(move || {
            let _guard = host_profile_lock()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Best effort: the old agent is already terminated, so this only
            // succeeds if it was still draining; harmless otherwise.
            let _ = agent_control_cmd("revoke");
            // Clear while holding the profile lock. Any newer Start waiting on
            // this lock will write its fresh profile after we release it.
            clear_host_password();
            if let Ok(cert) = cert_path() {
                let _ = std::fs::remove_file(cert);
            }
        });
    }
}

#[cfg(windows)]
fn stop_host(hwnd: win32::HWND) {
    with_state_mut(hwnd, |st| {
        // Invalidate any in-flight start and stop the running agent.
        st.host_op_seq.fetch_add(1, Ordering::SeqCst);
        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
            st.proc.stop_by_pid(pid);
        }
        *st.host_status.lock().unwrap() = HostStatus::Stopped;
        *st.host_error.lock().unwrap() = None;
        *st.connection_id.lock().unwrap() = "Not sharing yet".to_string();
        render_status(st);
    });
}

#[cfg(windows)]
fn spawn_viewer(hwnd: win32::HWND, addr: &str, pin_input: &str, passcode: &str) {
    let addr = addr.trim().to_string();
    let pin_input = pin_input.trim().to_string();

    // Validate address.
    if addr.is_empty() {
        with_state_mut(hwnd, |st| {
            *st.viewer_form_error.lock().unwrap() =
                Some("remote address is required (ip:port)".into());
        });
        return;
    }
    // Validate connection ID (6 characters, full fingerprint, or cert path).
    let pin_ok = protocol::normalize_connection_code(&pin_input).is_some()
        || (pin_input.len() == 64 && pin_input.bytes().all(|b| b.is_ascii_hexdigit()))
        || Path::new(&pin_input).is_file();
    if !pin_ok {
        with_state_mut(hwnd, |st| {
            *st.viewer_form_error.lock().unwrap() = Some(
                "Connection ID must be 6 letters or numbers. Copy the current Connection ID from the other PC.".into(),
            );
        });
        return;
    }
    let exe = match locate_sibling("viewer.exe") {
        Ok(e) => e,
        Err(e) => {
            with_state_mut(hwnd, |st| {
                *st.viewer_form_error.lock().unwrap() = Some(e);
            });
            return;
        }
    };

    let mut cmd = Command::new(exe);
    cmd.arg("--connect").arg(&addr);
    if let Some(code) = protocol::normalize_connection_code(&pin_input) {
        cmd.arg("--connection-id").arg(code);
    } else if pin_input.len() == 64 && pin_input.bytes().all(|b| b.is_ascii_hexdigit()) {
        // Full SHA-256 fingerprint remains accepted for advanced/manual use.
        cmd.arg("--fingerprint").arg(pin_input.to_ascii_lowercase());
    } else if Path::new(&pin_input).is_file() {
        cmd.arg("--cert").arg(&pin_input);
    }
    // Keyboard/mouse are only sent when the agent-issued SessionGrant allows
    // them, so requesting control never bypasses the agent's permission gate.
    cmd.arg("--control");
    // Default the viewer's clipboard-sync preference to on; the host's live
    // permission mask still gates whether it is actually active.
    cmd.arg("--clipboard-sync");

    // The passcode is supplied on stdin only (never on the command line).
    let password = passcode.trim();
    let stdin_data = if password.is_empty() {
        Vec::new()
    } else {
        cmd.arg("--password-stdin");
        format!("{password}\n").into_bytes()
    };

    // Create a new viewer session entry.
    let Some(session_id) = with_state_mut(hwnd, |st| {
        let id = st.next_viewer_id;
        st.next_viewer_id = st.next_viewer_id.wrapping_add(1);
        let session = ViewerSession {
            id,
            pid: None,
            status: ViewerStatus::Connecting,
            target: addr.clone(),
            error: None,
            probe: Arc::new(Mutex::new(ViewerProbe::default())),
        };
        st.viewer_sessions.lock().unwrap().push(session);
        *st.selected_viewer_id.lock().unwrap() = Some(id);
        id
    }) else {
        return;
    };

    let spawned = with_state_mut(hwnd, |st| {
        // Get the probe of the new session.
        let probe = st
            .viewer_sessions
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.id == session_id)
            .unwrap()
            .probe
            .clone();
        st.proc.spawn_viewer(cmd, &stdin_data, probe)
    });
    match spawned {
        Some(Ok(pid)) => {
            with_state_mut(hwnd, |st| {
                if let Some(session) = st
                    .viewer_sessions
                    .lock()
                    .unwrap()
                    .iter_mut()
                    .find(|s| s.id == session_id)
                {
                    session.pid = Some(pid);
                }
            });
        }
        Some(Err(e)) => {
            with_state_mut(hwnd, |st| {
                if let Some(session) = st
                    .viewer_sessions
                    .lock()
                    .unwrap()
                    .iter_mut()
                    .find(|s| s.id == session_id)
                {
                    session.error = Some(e);
                }
            });
        }
        None => {
            with_state_mut(hwnd, |st| {
                *st.viewer_form_error.lock().unwrap() = Some("internal state unavailable".into());
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Window procedure (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
unsafe extern "system" fn wndproc(
    hwnd: win32::HWND,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        WM_CREATE => {
            let state = match AppState::new(hwnd) {
                Ok(s) => Box::into_raw(Box::new(s)),
                Err(e) => {
                    MessageBoxW(
                        0,
                        to_wide(&format!("DeskOmega failed to start: {e}")).as_ptr(),
                        to_wide(APP_TITLE).as_ptr(),
                        MB_ICONERROR,
                    );
                    return -1;
                }
            };
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
            build_ui(hwnd, unsafe { &mut *state });
            apply_ui_fonts(hwnd);
            SetTimer(hwnd, TIMER_ID_STATUS, STATUS_POLL_MS, None);
            SetTimer(hwnd, TIMER_ID_LOADING_ANIMATION, 350, None);
            // Keep sharing off until the user explicitly selects Start.
            with_state_mut(hwnd, refresh_status);
            request_status_probe(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ID_STATUS);
            KillTimer(hwnd, TIMER_ID_LOADING_ANIMATION);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                // Invalidate any background start result before dropping state.
                unsafe { (*ptr).host_op_seq.fetch_add(1, Ordering::SeqCst) };
                // Dropping AppState stops every child (viewer + agent) through
                // ProcessManager, and closing the Job Object guarantees it.
                let state = Box::from_raw(ptr);
                let owned = state.host_owned;
                drop(state);
                if owned {
                    // Do not leave this session's host access usable after exit.
                    // Take the profile lock so a background start that is still
                    // finishing cannot recreate credentials after this cleanup.
                    let _guard = host_profile_lock()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    clear_host_password();
                    if let Ok(cert) = cert_path() {
                        let _ = std::fs::remove_file(cert);
                    }
                }
            }
            PostQuitMessage(0);
            0
        }
        WM_TIMER => {
            match wparam as u32 {
                TIMER_ID_STATUS => request_status_probe(hwnd),
                TIMER_ID_LOADING_ANIMATION => {
                    with_state_mut(hwnd, |st| {
                        st.animation_tick = st.animation_tick.wrapping_add(1);
                        render_status(st);
                    });
                }
                _ => {}
            }
            0
        }
        WM_APP_STATUS => {
            let ptr = lparam as *mut StatusProbe;
            let mut re_probe = false;
            if !ptr.is_null() {
                let probe = *Box::from_raw(ptr);
                with_state_mut(hwnd, |st| {
                    st.poll_in_flight.store(false, Ordering::SeqCst);
                    apply_status_probe(st, probe);
                    re_probe = st.poll_pending.swap(false, Ordering::SeqCst);
                });
            }
            if re_probe {
                request_status_probe(hwnd);
            }
            0
        }
        WM_APP_HOST_DONE => {
            let ptr = lparam as *mut HostStartOutcome;
            if !ptr.is_null() {
                let outcome = *Box::from_raw(ptr);
                apply_host_start_outcome(hwnd, outcome);
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam as u32) & 0xFFFF;
            match cmd_id {
                id::HOST_START => {
                    start_agent(hwnd);
                    request_status_probe(hwnd);
                }
                id::HOST_STOP => {
                    stop_host(hwnd);
                    request_status_probe(hwnd);
                }
                id::HOST_REVOKE => {
                    revoke_host(hwnd);
                    request_status_probe(hwnd);
                }
                id::HOST_ALLOW_INPUT | id::HOST_ALLOW_CLIPBOARD | id::HOST_ALLOW_FILE_TRANSFER => {
                    let checked = SendMessageW(lparam as win32::HWND, BM_GETCHECK, 0, 0) != 0;
                    apply_host_feature_toggle(hwnd, cmd_id, checked);
                }
                id::HOST_COPY_ID => {
                    if let Some(cid) =
                        with_state(hwnd, |st| st.connection_id.lock().unwrap().clone())
                    {
                        if protocol::normalize_connection_code(&cid).is_some() {
                            copy_to_clipboard(hwnd, &cid);
                        }
                    }
                }
                id::HOST_COPY_ADDR => {
                    if let Some(address) =
                        with_state(hwnd, |st| st.endpoint.lock().unwrap().clone())
                    {
                        if address != "No network connection" {
                            copy_to_clipboard(hwnd, &address);
                        }
                    }
                }
                id::HOST_COPY_PASSCODE => {
                    if let Some(passcode) =
                        with_state(hwnd, |st| st.passcode.lock().unwrap().clone())
                    {
                        copy_to_clipboard(hwnd, &passcode);
                    }
                }
                id::HOST_REGEN => {
                    let new_pass = session_passcode();
                    with_state_mut(hwnd, |st| {
                        *st.passcode.lock().unwrap() = new_pass.clone();
                        set_edit_text(st.host_pass_edit, &new_pass);
                    });
                    // A running agent loaded the previous profile at startup;
                    // restart it asynchronously with the new passcode now.
                    let running = with_state(hwnd, |st| {
                        st.host_agent_pid
                            .lock()
                            .unwrap()
                            .is_some_and(|pid| st.proc.process_alive_by_pid(pid))
                            || *st.host_status.lock().unwrap() == HostStatus::Starting
                    })
                    .unwrap_or(false);
                    if running {
                        start_agent(hwnd);
                        request_status_probe(hwnd);
                    }
                }
                id::VIEWER_PEER_COMBO if (wparam >> 16) as u16 == CBN_SELCHANGE => {
                    select_remembered_peer(hwnd);
                }
                id::VIEWER_FORGET_PEER => {
                    forget_selected_peer(hwnd);
                }
                id::VIEWER_CONNECT => {
                    let (addr, pin, creds, remember) = with_state(hwnd, |st| {
                        (
                            get_edit_text(st.viewer_addr_edit),
                            get_edit_text(st.viewer_pin_edit),
                            get_edit_text(st.viewer_creds_edit),
                            unsafe {
                                SendMessageW(st.viewer_remember_checkbox, BM_GETCHECK, 0, 0) != 0
                            },
                        )
                    })
                    .unwrap_or_default();
                    if remember {
                        if let Err(error) = remember_current_peer(hwnd) {
                            with_state_mut(hwnd, |st| set_edit_text(st.viewer_detail_edit, &error));
                        }
                    }
                    // Credentials are only written using current-user DPAPI
                    // when the explicit remember checkbox is selected; they
                    // remain stdin-only when starting viewer.exe.
                    spawn_viewer(hwnd, &addr, &pin, &creds);
                    with_state_mut(hwnd, refresh_status);
                    request_status_probe(hwnd);
                }
                id::VIEWER_DISCONNECT => {
                    with_state_mut(hwnd, |st| {
                        let selected = *st.selected_viewer_id.lock().unwrap();
                        let Some(id) = selected else {
                            return;
                        };
                        let pos = {
                            let sessions = st.viewer_sessions.lock().unwrap();
                            sessions.iter().position(|s| s.id == id)
                        };
                        if let Some(pos) = pos {
                            let pid = {
                                let sessions = st.viewer_sessions.lock().unwrap();
                                sessions.get(pos).and_then(|s| s.pid)
                            };
                            if let Some(pid) = pid {
                                st.proc.stop_by_pid_gracefully(pid, VIEWER_OVERLAY_CLASS);
                            }
                            st.viewer_sessions.lock().unwrap().remove(pos);
                        }
                        *st.selected_viewer_id.lock().unwrap() = None;
                    });
                    with_state_mut(hwnd, refresh_status);
                    request_status_probe(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_main_cards(hwnd);
            0
        }
        WM_CTLCOLORBTN => card_brush(),
        WM_CTLCOLORSTATIC => unsafe {
            SetBkMode(wparam as isize, TRANSPARENT);
            SetTextColor(wparam as isize, 0x00334455);
            main_background_brush()
        },
        WM_CTLCOLOREDIT => unsafe {
            SetBkMode(wparam as isize, 2);
            SetBkColor(wparam as isize, 0x00FFFFFF);
            SetTextColor(wparam as isize, 0x00253648);
            GetStockObject(WHITE_BRUSH) as isize
        },
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ---------------------------------------------------------------------------
// Entry point (Windows only)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--smoke") {
        run_smoke_test();
        return;
    }

    let hinst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let class_name = to_wide("DeskOmegaMainClass");

    let wcex = win32::WNDCLASSEXW {
        cb_size: mem::size_of::<win32::WNDCLASSEXW>() as u32,
        style: 0,
        lpfn_wnd_proc: Some(wndproc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinst,
        h_icon: 0,
        h_cursor: unsafe { LoadCursorW(0, IDC_ARROW) },
        hbr_background: main_background_brush(),
        lpsz_menu_name: core::ptr::null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: 0,
    };
    if unsafe { RegisterClassExW(&wcex) } == 0 {
        unsafe {
            MessageBoxW(
                0,
                to_wide("RegisterClassExW failed").as_ptr(),
                to_wide(APP_TITLE).as_ptr(),
                MB_ICONERROR,
            );
        }
        return;
    }

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            to_wide(APP_TITLE).as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            920,
            600,
            0,
            core::ptr::null_mut(),
            hinst,
            core::ptr::null_mut(),
        )
    };
    if hwnd == 0 {
        unsafe {
            MessageBoxW(
                0,
                to_wide("CreateWindowExW failed").as_ptr(),
                to_wide(APP_TITLE).as_ptr(),
                MB_ICONERROR,
            );
        }
        return;
    }

    let mut msg = mem::MaybeUninit::<win32::MSG>::uninit();
    loop {
        let ret = unsafe { GetMessageW(msg.as_mut_ptr(), core::ptr::null_mut(), 0, 0) };
        if ret == 0 {
            break;
        }
        if ret < 0 {
            continue;
        }
        unsafe {
            TranslateMessage(msg.as_ptr());
            DispatchMessageW(msg.as_ptr());
        }
    }
}

// ---------------------------------------------------------------------------
// Smoke test (`DeskOmega.exe --smoke`, Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn run_smoke_test() {
    use std::thread;

    let mut failures: Vec<String> = Vec::new();

    // 1. Locate siblings.
    for name in ["agent.exe", "viewer.exe", "system_service.exe"] {
        match locate_sibling(name) {
            Ok(path) => println!("[smoke] located {name}: {path}"),
            Err(e) => failures.push(format!("locate {name}: {e}")),
        }
    }

    // 2. Generate a session passcode (never printed).
    let pass = session_passcode();
    if pass.len() != protocol::CONNECTION_CODE_LEN {
        failures.push("session passcode has unexpected length".to_string());
    } else {
        println!("[smoke] generated session passcode ({} chars)", pass.len());
    }

    // 3. Round-trip the Argon2id profile via stdin password setup, using a
    //    temporary profile so no real host state is touched.
    match locate_sibling("agent.exe") {
        Ok(exe) => {
            let temp_profile =
                std::env::temp_dir().join(format!("deskomega-smoke-{}.bin", std::process::id()));
            match configure_host_password(&exe, &temp_profile, &pass) {
                Ok(()) => {
                    if temp_profile.is_file() {
                        println!("[smoke] passcode profile created via stdin");
                    } else {
                        failures.push("passcode profile not written".to_string());
                    }
                    // Clear it again through the agent's --clear-password mode.
                    let mut cmd = Command::new(&exe);
                    cmd.arg("--clear-password")
                        .arg("--unattended")
                        .arg(&temp_profile);
                    match run_with_stdin(cmd, b"") {
                        Ok(out) if out.status.success() => {
                            if temp_profile.exists() {
                                failures.push("passcode profile still present after clear".into());
                            } else {
                                println!("[smoke] passcode profile cleared");
                            }
                        }
                        Ok(out) => failures.push(format!(
                            "clear-password failed with exit code {:?}",
                            out.status.code()
                        )),
                        Err(e) => failures.push(format!("clear-password: {e}")),
                    }
                    let _ = std::fs::remove_file(&temp_profile);
                }
                Err(e) => failures.push(e),
            }
        }
        Err(e) => failures.push(format!("locate agent.exe: {e}")),
    }

    // 4. Parse the agent control-pipe status line.
    match parse_agent_status(
        "agent: ok revoked_generation=0 release_generation=0 active_sessions=2",
    ) {
        Ok(s) if s.active_sessions == 2 => println!("[smoke] control status parse ok"),
        Ok(_) => failures.push("control status parse returned wrong session count".to_string()),
        Err(e) => failures.push(e),
    }

    // 5. Start + stop a managed child (agent.exe) without orphans.
    match ProcessManager::new() {
        Ok(proc) => {
            match locate_sibling("agent.exe") {
                Ok(exe) => {
                    let mut cmd = Command::new(exe);
                    cmd.arg("--listen").arg("127.0.0.1:4431");
                    match proc.spawn(cmd) {
                        Ok(pid) => {
                            // Poll for liveness instead of a single fixed sleep.
                            let mut alive = false;
                            for _ in 0..20 {
                                if proc.process_alive_by_pid(pid) {
                                    alive = true;
                                    break;
                                }
                                thread::sleep(Duration::from_millis(250));
                            }
                            if alive {
                                println!("[smoke] agent started, pid={pid}");
                            } else {
                                failures.push(format!("agent pid {pid} not alive after start"));
                            }
                            proc.stop_by_pid(pid);
                            let mut still_alive = false;
                            for _ in 0..20 {
                                if proc.process_alive_by_pid(pid) {
                                    still_alive = true;
                                    break;
                                }
                                thread::sleep(Duration::from_millis(250));
                            }
                            if still_alive {
                                failures.push(format!(
                                    "agent pid {pid} still running after stop (orphan risk)"
                                ));
                            } else {
                                println!("[smoke] agent stopped cleanly, no orphan");
                            }
                        }
                        Err(e) => failures.push(format!("spawn agent: {e}")),
                    }
                }
                Err(e) => failures.push(format!("locate agent.exe: {e}")),
            }
            drop(proc);
        }
        Err(e) => failures.push(format!("ProcessManager::new: {e}")),
    }

    if failures.is_empty() {
        println!("[smoke] OK — all checks passed");
        std::process::exit(0);
    } else {
        for f in &failures {
            eprintln!("[smoke] FAIL: {f}");
        }
        std::process::exit(1);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn session_passcode_uses_safe_alphabet_and_length() {
        let pass = session_passcode();
        assert_eq!(pass.len(), 6);
        assert!(pass
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        assert!(protocol::normalize_connection_code(&pass).is_some());
        assert_ne!(pass, session_passcode());
    }

    #[test]
    fn remembered_peer_profile_roundtrips_without_plaintext_store() {
        let peers = vec![RememberedPeer {
            name: "Office PC".into(),
            address: "192.168.1.10:4433".into(),
            connection_id: "ABC234".into(),
            passcode: "ZXCVBN".into(),
        }];
        let encoded = encode_remembered_peers(&peers).unwrap();
        assert_eq!(
            decode_remembered_peers(&encoded).unwrap()[0].passcode,
            "ZXCVBN"
        );
        assert!(decode_remembered_peers(&encoded[..encoded.len() - 1]).is_err());
        let protected = security::store::protect(&encoded).unwrap();
        assert!(!protected
            .windows(b"ZXCVBN".len())
            .any(|window| window == b"ZXCVBN"));
    }

    #[test]
    fn agent_status_parser_reads_active_sessions() {
        let status = parse_agent_status(
            "agent: ok revoked_generation=1 release_generation=2 active_sessions=3\n",
        )
        .unwrap();
        assert_eq!(status.active_sessions, 3);
        assert!(parse_agent_status("unknown command: x").is_err());
        assert!(parse_agent_status("agent: ok revoked_generation=0").is_err());
    }

    #[test]
    fn grant_reflects_allow_input_toggle() {
        let no_input = local_grant(false).unwrap();
        assert!(no_input.has_permission(Capability::ScreenView));
        assert!(!no_input.has_permission(Capability::KeyboardInput));

        let with_input = local_grant(true).unwrap();
        assert!(with_input.has_permission(Capability::ScreenView));
        assert!(with_input.has_permission(Capability::KeyboardInput));
        assert!(with_input.has_permission(Capability::MouseInput));
    }

    #[test]
    fn host_password_profile_ceiling_includes_live_features() {
        let cmd = host_password_setup_command("agent.exe", Path::new("profile.bin"));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for expected in [
            "--set-password",
            "--unattended",
            "--allow-input",
            "--allow-audio",
            "--allow-clipboard",
            "--allow-file-transfer",
        ] {
            assert!(
                args.iter().any(|a| a == expected),
                "host unattended profile setup is missing {expected}"
            );
        }
    }

    #[test]
    fn host_live_mask_starts_unchecked_features_disabled() {
        let all_off = host_live_mask(false, false, false);
        assert_eq!(
            all_off & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT),
            0
        );
        assert_eq!(all_off & Permissions::CLIPBOARD, 0);
        assert_eq!(all_off & Permissions::FILE_TRANSFER, 0);
        // The screen view capability is always part of the ceiling, and the
        // viewer-controlled audio/mic planes stay in the live mask (they are
        // OFF on the viewer side until the user toggles them).
        assert_eq!(all_off & Permissions::SCREEN_VIEW, Permissions::SCREEN_VIEW);
        assert_eq!(
            all_off & (Permissions::AUDIO | Permissions::MIC),
            Permissions::AUDIO | Permissions::MIC
        );

        let input_only = host_live_mask(true, false, false);
        assert_eq!(
            input_only & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT),
            Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT
        );
        assert_eq!(input_only & Permissions::CLIPBOARD, 0);
        assert_eq!(input_only & Permissions::FILE_TRANSFER, 0);

        let clipboard_only = host_live_mask(false, true, false);
        assert_eq!(
            clipboard_only & Permissions::CLIPBOARD,
            Permissions::CLIPBOARD
        );
        assert_eq!(
            clipboard_only & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT),
            0
        );
        assert_eq!(clipboard_only & Permissions::FILE_TRANSFER, 0);

        let files_only = host_live_mask(false, false, true);
        assert_eq!(
            files_only & Permissions::FILE_TRANSFER,
            Permissions::FILE_TRANSFER
        );
        assert_eq!(files_only & Permissions::CLIPBOARD, 0);

        let all_on = host_live_mask(true, true, true);
        assert_eq!(all_on, Permissions::KNOWN_BITS);
    }
}
