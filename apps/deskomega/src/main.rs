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
    pub const VIEWER_CONNECT: u32 = 200;
    pub const VIEWER_DISCONNECT: u32 = 201;
}

#[cfg(windows)]
use std::mem;
#[cfg(windows)]
use std::net::{Ipv4Addr, UdpSocket};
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
    to_wide, AssignProcessToJobObject, CloseClipboard, CloseHandle, CreateJobObjectW,
    CreateWindowExW, DefWindowProcW, DispatchMessageW, EmptyClipboard, EnableWindow, EnumWindows,
    GetClassNameW, GetExitCodeProcess, GetLastError, GetMessageW, GetModuleHandleW, GetStockObject,
    GetWindowLongPtrW, GetWindowTextW, GetWindowThreadProcessId, GlobalAlloc, GlobalLock,
    GlobalUnlock, KillTimer, LoadCursorW, MessageBoxW, OpenClipboard, OpenProcess, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetBkMode, SetClipboardData,
    SetInformationJobObject, SetTextColor, SetTimer, SetWindowLongPtrW, SetWindowPos,
    TranslateMessage, BS_CHECKBOX, BS_GROUPBOX, BS_LEFTTEXT, BS_PUSHBUTTON, CF_UNICODETEXT,
    CW_USEDEFAULT, ES_LEFT, ES_MULTILINE, ES_PASSWORD, ES_READONLY, GMEM_MOVEABLE, GWLP_USERDATA,
    IDC_ARROW, JOB_OBJECT_BASIC_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    MB_ICONERROR, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, SS_LEFT, STILL_ACTIVE,
    SWP_NOACTIVATE, SWP_NOZORDER, TRANSPARENT, WHITE_BRUSH, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_SETTEXT, WM_TIMER, WS_BORDER,
    WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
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
#[cfg(windows)]
fn configure_host_password(agent_exe: &str, profile: &Path, passcode: &str) -> Result<(), String> {
    let mut cmd = Command::new(agent_exe);
    cmd.arg("--set-password")
        .arg("--unattended")
        .arg(profile)
        .arg("--allow-input");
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
        let child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        self.finish_spawn(child)
    }

    /// Spawn with stderr redirected to a log file (used for the managed agent
    /// so an unexpected exit can be explained in the UI).
    fn spawn_logged(&self, mut cmd: Command, log_path: Option<&Path>) -> Result<u32, String> {
        cmd.stdin(Stdio::null()).stdout(Stdio::null());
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
    viewer_pid: Mutex<Option<u32>>,
    viewer_status: Mutex<ViewerStatus>,
    viewer_target: Mutex<String>,
    viewer_error: Mutex<Option<String>>,
    viewer_probe: Arc<Mutex<ViewerProbe>>,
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
    viewer_addr_edit: win32::HWND,
    viewer_pin_edit: win32::HWND,
    viewer_creds_edit: win32::HWND,
    viewer_state_edit: win32::HWND,
    viewer_detail_edit: win32::HWND,
    viewer_disconnect_button: win32::HWND,
}

#[cfg(windows)]
impl AppState {
    fn new(main_hwnd: win32::HWND) -> Result<Self, String> {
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
            viewer_pid: Mutex::new(None),
            viewer_status: Mutex::new(ViewerStatus::Idle),
            viewer_target: Mutex::new(String::new()),
            viewer_error: Mutex::new(None),
            viewer_probe: Arc::new(Mutex::new(ViewerProbe::default())),
            poll_in_flight: Arc::new(AtomicBool::new(false)),
            poll_pending: Arc::new(AtomicBool::new(false)),
            main_hwnd,
            host_id_edit: 0,
            host_ep_edit: 0,
            host_pass_edit: 0,
            host_status_edit: 0,
            host_svc_edit: 0,
            host_detail_edit: 0,
            viewer_addr_edit: 0,
            viewer_pin_edit: 0,
            viewer_creds_edit: 0,
            viewer_state_edit: 0,
            viewer_detail_edit: 0,
            viewer_disconnect_button: 0,
        })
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
fn create_group(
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
            to_wide("BUTTON").as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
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
    let (w, h) = (920, 600);
    unsafe {
        SetWindowPos(hwnd, 0, 100, 100, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }

    let panel_w = (w - 40) / 2 - 10;
    let y_top = 20;
    let panel_h = h - y_top - 60;

    // ----- Left panel: Host / "Allow Remote Access" -----
    create_group(
        hwnd,
        20,
        y_top,
        panel_w + 10,
        panel_h,
        "Allow Remote Access (Host)",
    );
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

    create_checkbox(
        hwnd,
        lx,
        cy,
        lw,
        22,
        "Allow the other person to use keyboard and mouse",
        id::HOST_ALLOW_INPUT,
    );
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
    create_group(
        hwnd,
        x2,
        y_top,
        panel_w + 10,
        panel_h,
        "Control Remote PC (Viewer)",
    );
    let rx = x2 + 20;
    let rw = panel_w - 20;
    let mut cy2 = y_top + 30;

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
    cy2 += 34;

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
        "Enter the other PC's address, 6-character Connection ID and one-time passcode, then select Connect. The remote screen opens in its own window. Both PCs must be reachable on the same network or through a VPN.",
    );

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
    viewer_pid: Option<u32>,
    viewer_alive: bool,
    viewer_probe: ViewerProbe,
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
fn collect_status_probe(
    agent_pid: Option<u32>,
    viewer_pid: Option<u32>,
    viewer_probe: Arc<Mutex<ViewerProbe>>,
) -> StatusProbe {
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
    StatusProbe {
        service_active,
        agent_pid,
        agent_alive,
        agent_status,
        connection_id,
        agent_exit_reason,
        viewer_pid,
        viewer_alive: viewer_pid.is_some_and(process_alive),
        viewer_probe: viewer_probe
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone(),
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

    if *st.viewer_pid.lock().unwrap() == probe.viewer_pid {
        *st.viewer_probe.lock().unwrap() = probe.viewer_probe;
        if let Some(pid) = probe.viewer_pid {
            if probe.viewer_alive {
                *st.viewer_status.lock().unwrap() = if st.viewer_probe.lock().unwrap().connected {
                    ViewerStatus::Connected
                } else {
                    ViewerStatus::Connecting
                };
            } else {
                *st.viewer_pid.lock().unwrap() = None;
                st.proc.forget_pid(pid);
                *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected;
            }
        } else if *st.viewer_status.lock().unwrap() == ViewerStatus::Connecting {
            *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected;
        }
    }
    render_status(st);
}

#[cfg(windows)]
fn request_status_probe(hwnd: win32::HWND) {
    let Some((in_flight, pending, agent_pid, viewer_pid, viewer_probe)) = with_state(hwnd, |st| {
        (
            Arc::clone(&st.poll_in_flight),
            Arc::clone(&st.poll_pending),
            *st.host_agent_pid.lock().unwrap(),
            *st.viewer_pid.lock().unwrap(),
            Arc::clone(&st.viewer_probe),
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
        let probe = collect_status_probe(agent_pid, viewer_pid, viewer_probe);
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
fn render_status(st: &mut AppState) {
    *st.endpoint.lock().unwrap() = host_address_text();
    let host_status = *st.host_status.lock().unwrap();
    let connection_id = st.connection_id.lock().unwrap().clone();
    let host_error = st.host_error.lock().unwrap().clone();
    let viewer_status = *st.viewer_status.lock().unwrap();
    let host_status_text = if host_error.is_some() {
        "Error".to_string()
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
    let (probe_connected, probe_error, probe_last_line) = {
        let probe = st.viewer_probe.lock().unwrap();
        (
            probe.connected,
            probe.last_error.clone(),
            probe.last_line.clone(),
        )
    };
    let error = probe_error.or_else(|| st.viewer_error.lock().unwrap().clone());
    let target = st.viewer_target.lock().unwrap().clone();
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
    set_edit_text_if_changed(st.viewer_state_edit, viewer_status.as_str());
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
    })
}

/// Start (or restart) the managed host agent without blocking the UI thread.
/// The status flips to Starting immediately; Argon2id password setup and
/// control-pipe checks run on a worker thread and post the result back.
#[cfg(windows)]
fn request_start_agent(hwnd: win32::HWND) {
    let Some((seq, seq_arc, allow_input, passcode)) = with_state_mut(hwnd, |st| {
        let seq = st.host_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let allow_input = *st.allow_input.lock().unwrap();
        let passcode = st.passcode.lock().unwrap().clone();
        *st.host_error.lock().unwrap() = None;
        *st.host_status.lock().unwrap() = HostStatus::Starting;
        *st.connection_id.lock().unwrap() = "Starting...".to_string();
        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
            st.proc.stop_by_pid(pid);
        }
        render_status(st);
        (seq, Arc::clone(&st.host_op_seq), allow_input, passcode)
    }) else {
        return;
    };
    std::thread::spawn(move || {
        let result = prepare_host_start(seq, &seq_arc, allow_input, &passcode);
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
                if ready.allow_input {
                    cmd.arg("--allow-input");
                }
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

    // Stop any previous viewer and reset the session probe.
    with_state_mut(hwnd, |st| {
        if let Some(pid) = st.viewer_pid.lock().unwrap().take() {
            st.proc.stop_by_pid_gracefully(pid, VIEWER_OVERLAY_CLASS);
        }
        *st.viewer_status.lock().unwrap() = ViewerStatus::Idle;
        *st.viewer_error.lock().unwrap() = None;
        *st.viewer_target.lock().unwrap() = addr.clone();
        st.viewer_probe = Arc::new(Mutex::new(ViewerProbe::default()));
    });

    let fail = |hwnd: win32::HWND, msg: String| {
        with_state_mut(hwnd, |st| {
            *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected;
            *st.viewer_error.lock().unwrap() = Some(msg);
        });
    };

    if addr.is_empty() {
        fail(hwnd, "remote address is required (ip:port)".into());
        return;
    }
    if pin_input.is_empty() {
        fail(
            hwnd,
            "Enter the other PC's 6-character Connection ID.".into(),
        );
        return;
    }
    let exe = match locate_sibling("viewer.exe") {
        Ok(e) => e,
        Err(e) => {
            fail(hwnd, e);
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
    } else {
        fail(
            hwnd,
            "Connection ID must be 6 letters or numbers. Copy the current Connection ID from the other PC.".into(),
        );
        return;
    }
    // Keyboard/mouse are only sent when the agent-issued SessionGrant allows
    // them, so requesting control never bypasses the agent's permission gate.
    cmd.arg("--control");

    // The passcode is supplied on stdin only (never on the command line).
    let password = passcode.trim();
    let stdin_data = if password.is_empty() {
        Vec::new()
    } else {
        cmd.arg("--password-stdin");
        format!("{password}\n").into_bytes()
    };

    let probe = with_state(hwnd, |st| Arc::clone(&st.viewer_probe))
        .unwrap_or_else(|| Arc::new(Mutex::new(ViewerProbe::default())));
    let spawned = with_state_mut(hwnd, |st| {
        st.proc.spawn_viewer(cmd, &stdin_data, Arc::clone(&probe))
    });
    match spawned {
        Some(Ok(pid)) => {
            with_state_mut(hwnd, |st| {
                *st.viewer_pid.lock().unwrap() = Some(pid);
                *st.viewer_status.lock().unwrap() = ViewerStatus::Connecting;
            });
        }
        Some(Err(e)) => fail(hwnd, format!("failed to start viewer.exe: {e}")),
        None => fail(hwnd, "internal state unavailable".into()),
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
            SetTimer(hwnd, TIMER_ID_STATUS, STATUS_POLL_MS, None);
            // Keep sharing off until the user explicitly selects Start.
            with_state_mut(hwnd, refresh_status);
            request_status_probe(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ID_STATUS);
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
            if wparam as u32 == TIMER_ID_STATUS {
                request_status_probe(hwnd);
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
                id::HOST_ALLOW_INPUT => {
                    let checked = SendMessageW(lparam as win32::HWND, BM_GETCHECK, 0, 0) != 0;
                    let restart = with_state_mut(hwnd, |st| {
                        let changed = {
                            let mut allow = st.allow_input.lock().unwrap();
                            let changed = *allow != checked;
                            *allow = checked;
                            changed
                        };
                        // Restart a running/starting agent so the new input
                        // policy takes effect (the grant is issued per session).
                        changed
                            && (st.host_agent_pid.lock().unwrap().is_some()
                                || *st.host_status.lock().unwrap() == HostStatus::Starting)
                    })
                    .unwrap_or(false);
                    if restart {
                        start_agent(hwnd);
                        request_status_probe(hwnd);
                    }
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
                id::VIEWER_CONNECT => {
                    let addr =
                        get_edit_text(with_state(hwnd, |st| st.viewer_addr_edit).unwrap_or(0));
                    let pin = get_edit_text(with_state(hwnd, |st| st.viewer_pin_edit).unwrap_or(0));
                    let creds =
                        get_edit_text(with_state(hwnd, |st| st.viewer_creds_edit).unwrap_or(0));
                    // Credentials are intentionally not logged or persisted.
                    spawn_viewer(hwnd, &addr, &pin, &creds);
                    with_state_mut(hwnd, refresh_status);
                    request_status_probe(hwnd);
                }
                id::VIEWER_DISCONNECT => {
                    with_state_mut(hwnd, |st| {
                        if let Some(pid) = st.viewer_pid.lock().unwrap().take() {
                            st.proc.stop_by_pid_gracefully(pid, VIEWER_OVERLAY_CLASS);
                        }
                        *st.viewer_status.lock().unwrap() = ViewerStatus::Idle;
                        *st.viewer_error.lock().unwrap() = None;
                        *st.viewer_target.lock().unwrap() = String::new();
                        st.viewer_probe = Arc::new(Mutex::new(ViewerProbe::default()));
                    });
                    with_state_mut(hwnd, refresh_status);
                    request_status_probe(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_CTLCOLORSTATIC => unsafe {
            SetBkMode(wparam as isize, TRANSPARENT);
            SetTextColor(wparam as isize, 0x000000);
            GetStockObject(WHITE_BRUSH) as isize
        },
        WM_CTLCOLOREDIT => unsafe {
            SetBkMode(wparam as isize, TRANSPARENT);
            SetTextColor(wparam as isize, 0x000000);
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
        hbr_background: unsafe { GetStockObject(WHITE_BRUSH) },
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
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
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
}
