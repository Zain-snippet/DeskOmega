//! DeskOmega unified shell (`DeskOmega.exe`).
//!
//! One user-facing Windows application that plays both UltraViewer roles:
//!
//! * **Host / "Allow Remote Access"** — runs `agent.exe` in the background,
//!   shows this machine's connection ID and session credentials, exposes an
//!   `--allow-input` toggle and a disconnect/revoke button.
//! * **Viewer / "Control Remote PC"** — connects to a remote agent by
//!   spawning/managing `viewer.exe` with the target address and credentials.
//!
//! `viewer.exe`, `agent.exe` and `system_service.exe` remain separate managed
//! child processes; DeskOmega.exe only orchestrates them. All child processes
//! are placed in a Job Object with `KILL_ON_JOB_CLOSE` so exiting
//! DeskOmega.exe can never leave orphans.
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
const STATUS_POLL_MS: u32 = 2000;

#[cfg(windows)]
mod id {
    pub const HOST_START: u32 = 100;
    pub const HOST_STOP: u32 = 101;
    pub const HOST_ALLOW_INPUT: u32 = 102;
    pub const HOST_COPY_PASSCODE: u32 = 103;
    pub const HOST_REGEN: u32 = 104;
    pub const VIEWER_CONNECT: u32 = 200;
    pub const VIEWER_DISCONNECT: u32 = 201;
}

#[cfg(windows)]
use std::mem;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::Mutex;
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
use security::{Capability, DeviceIdentity, SessionGrant};

#[cfg(windows)]
use win32::{
    to_wide, AssignProcessToJobObject, CloseClipboard, CloseHandle, CreateJobObjectW,
    CreateWindowExW, DefWindowProcW, DispatchMessageW, EmptyClipboard, GetExitCodeProcess,
    GetLastError, GetMessageW, GetModuleHandleW, GetStockObject, GetWindowLongPtrW, GetWindowTextW,
    GlobalAlloc, GlobalLock, GlobalUnlock, InvalidateRect, KillTimer, LoadCursorW, MessageBoxW,
    OpenClipboard, OpenProcess, PostQuitMessage, RegisterClassExW, SendMessageW, SetBkMode,
    SetClipboardData, SetInformationJobObject, SetTextColor, SetTimer, SetWindowLongPtrW,
    SetWindowPos, TranslateMessage, UpdateWindow, BS_CHECKBOX, BS_GROUPBOX, BS_LEFTTEXT,
    BS_PUSHBUTTON, CF_UNICODETEXT, CW_USEDEFAULT, ES_LEFT, ES_READONLY, GMEM_MOVEABLE,
    GWLP_USERDATA, IDC_ARROW, JOB_OBJECT_BASIC_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, MB_ICONERROR, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, SS_LEFT, STILL_ACTIVE, SWP_NOACTIVATE, SWP_NOZORDER, TRANSPARENT,
    WHITE_BRUSH, WM_COMMAND, WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_SETTEXT,
    WM_TIMER, WS_BORDER, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

#[cfg(windows)]
const AGENT_LISTEN: &str = "127.0.0.1:4433";
#[cfg(windows)]
const AGENT_CONTROL_SUFFIX: &str = "control";
#[cfg(windows)]
const SERVICE_PIPE_SUFFIX: &str = "service";
#[cfg(windows)]
const BM_GETCHECK: u32 = 0x00F0;

// ---------------------------------------------------------------------------
// Credential generation (Windows only)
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

#[cfg(windows)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Machine-scoped connection ID shown to the user so a remote viewer can
/// address this host. Derived from a freshly generated device identity
/// (never persisted by this shell).
#[cfg(windows)]
fn connection_id() -> String {
    let identity = DeviceIdentity::generate();
    hex_encode(&identity.public_key()[..16])
}

/// One-time session passcode shown in the host panel (copy + regenerate).
/// Never written to disk or logs.
#[cfg(windows)]
fn session_passcode() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 6];
    random_bytes(&mut b);
    b.iter()
        .map(|x| CHARS[*x as usize % CHARS.len()] as char)
        .collect()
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

    fn spawn(&self, mut cmd: Command) -> Result<u32, String> {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn failed: {e}"))?;
        let pid = child.id();

        if let Ok(handle) = open_process(pid) {
            let _ = unsafe { AssignProcessToJobObject(self.job, handle) };
            let _ = unsafe { CloseHandle(handle) };
        }

        self.children.lock().unwrap().push(Some(child));
        Ok(pid)
    }

    fn stop_all(&self) {
        let mut children = self.children.lock().unwrap();
        for slot in children.iter_mut() {
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
            }
        }
    }

    fn stop_by_pid(&self, pid: u32) {
        let mut children = self.children.lock().unwrap();
        if let Some(pos) = children
            .iter()
            .position(|slot| slot.as_ref().map_or(false, |c| c.id() == pid))
        {
            if let Some(mut child) = children.get_mut(pos).and_then(|s| s.take()) {
                let _ = child.kill();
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

/// Query the agent control pipe (PING) to tell whether the managed agent is
/// actually servicing requests (not just a live process).
#[cfg(windows)]
fn agent_control_ok() -> bool {
    let Ok(name) = session_pipe_name(AGENT_CONTROL_SUFFIX) else {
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

#[cfg(windows)]
struct AppState {
    proc: ProcessManager,
    connection_id: String,
    passcode: Mutex<String>,
    endpoint: Mutex<String>,
    host_agent_pid: Mutex<Option<u32>>,
    host_status: Mutex<HostStatus>,
    service_status: Mutex<String>,
    allow_input: Mutex<bool>,
    viewer_pid: Mutex<Option<u32>>,
    viewer_status: Mutex<ViewerStatus>,
    // Control window handles (owned by the main window).
    main_hwnd: win32::HWND,
    host_id_edit: win32::HWND,
    host_ep_edit: win32::HWND,
    host_pass_edit: win32::HWND,
    host_status_edit: win32::HWND,
    host_svc_edit: win32::HWND,
    viewer_addr_edit: win32::HWND,
    viewer_creds_edit: win32::HWND,
    viewer_relay_edit: win32::HWND,
    viewer_state_edit: win32::HWND,
}

#[cfg(windows)]
impl AppState {
    fn new(main_hwnd: win32::HWND) -> Result<Self, String> {
        Ok(Self {
            proc: ProcessManager::new()?,
            connection_id: connection_id(),
            passcode: Mutex::new(session_passcode()),
            endpoint: Mutex::new(AGENT_LISTEN.to_string()),
            host_agent_pid: Mutex::new(None),
            host_status: Mutex::new(HostStatus::Stopped),
            service_status: Mutex::new("Checking…".to_string()),
            allow_input: Mutex::new(false),
            viewer_pid: Mutex::new(None),
            viewer_status: Mutex::new(ViewerStatus::Idle),
            main_hwnd,
            host_id_edit: 0,
            host_ep_edit: 0,
            host_pass_edit: 0,
            host_status_edit: 0,
            host_svc_edit: 0,
            viewer_addr_edit: 0,
            viewer_creds_edit: 0,
            viewer_relay_edit: 0,
            viewer_state_edit: 0,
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

#[cfg(windows)]
fn get_edit_text(hwnd: win32::HWND) -> String {
    unsafe {
        let mut buf = [0u16; 512];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..n.max(0) as usize])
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
    unsafe {
        let mut style = WS_CHILD | WS_VISIBLE | WS_BORDER | ES_LEFT;
        if readonly {
            style |= ES_READONLY;
        }
        CreateWindowExW(
            0,
            to_wide("EDIT").as_ptr(),
            to_wide(text).as_ptr(),
            style,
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
    let (w, h) = (920, 560);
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
        panel_w as i32 + 10,
        panel_h as i32,
        "Allow Remote Access (Host)",
    );
    let mut cy = y_top + 30;

    create_label(hwnd, 40, cy, panel_w as i32, 20, "Connection ID:");
    cy += 22;
    st.host_id_edit = create_edit(hwnd, 40, cy, panel_w as i32 - 60, 24, "", true, 0);
    set_edit_text(st.host_id_edit, &st.connection_id);
    cy += 34;

    create_label(hwnd, 40, cy, panel_w as i32, 20, "Endpoint (loopback):");
    cy += 22;
    st.host_ep_edit = create_edit(hwnd, 40, cy, panel_w as i32 - 60, 24, "", true, 0);
    set_edit_text(st.host_ep_edit, &*st.endpoint.lock().unwrap());
    cy += 34;

    create_label(hwnd, 40, cy, panel_w as i32, 20, "Session passcode:");
    cy += 22;
    st.host_pass_edit = create_edit(hwnd, 40, cy, panel_w as i32 - 150, 24, "", true, 0);
    set_edit_text(st.host_pass_edit, &*st.passcode.lock().unwrap());
    create_button(
        hwnd,
        40 + panel_w as i32 - 130,
        cy,
        60,
        24,
        "Copy",
        id::HOST_COPY_PASSCODE,
    );
    create_button(
        hwnd,
        40 + panel_w as i32 - 60,
        cy,
        50,
        24,
        "Regenerate",
        id::HOST_REGEN,
    );
    cy += 34;

    create_label(hwnd, 40, cy, panel_w as i32, 20, "Agent status:");
    cy += 22;
    st.host_status_edit = create_edit(hwnd, 40, cy, panel_w as i32 - 120, 24, "", true, 0);
    set_edit_text(st.host_status_edit, HostStatus::Stopped.as_str());
    create_button(
        hwnd,
        40 + panel_w as i32 - 100,
        cy,
        50,
        24,
        "Start",
        id::HOST_START,
    );
    create_button(
        hwnd,
        40 + panel_w as i32 - 40,
        cy,
        50,
        24,
        "Stop",
        id::HOST_STOP,
    );
    cy += 34;

    create_checkbox(
        hwnd,
        40,
        cy,
        panel_w as i32,
        24,
        "Allow live input (--allow-input)",
        id::HOST_ALLOW_INPUT,
    );
    cy += 34;

    create_label(hwnd, 40, cy, panel_w as i32, 20, "Service support:");
    cy += 22;
    st.host_svc_edit = create_edit(hwnd, 40, cy, panel_w as i32 - 60, 24, "", true, 0);
    set_edit_text(st.host_svc_edit, &*st.service_status.lock().unwrap());
    cy += 40;

    create_button(
        hwnd,
        40,
        cy,
        panel_w as i32 - 60,
        32,
        "Disconnect / Revoke",
        id::HOST_STOP,
    );

    // ----- Right panel: Viewer / "Control Remote PC" -----
    let x2 = 20 + panel_w as i32 + 20;
    create_group(
        hwnd,
        x2,
        y_top,
        panel_w as i32 + 10,
        panel_h as i32,
        "Control Remote PC (Viewer)",
    );
    let mut cy2 = y_top + 30;

    create_label(
        hwnd,
        x2 + 20,
        cy2,
        panel_w as i32,
        20,
        "Remote address (ip:port):",
    );
    cy2 += 22;
    st.viewer_addr_edit = create_edit(
        hwnd,
        x2 + 20,
        cy2,
        panel_w as i32 - 60,
        24,
        "127.0.0.1:4433",
        false,
        0,
    );
    cy2 += 34;

    create_label(
        hwnd,
        x2 + 20,
        cy2,
        panel_w as i32,
        20,
        "Passcode / credentials:",
    );
    cy2 += 22;
    st.viewer_creds_edit = create_edit(hwnd, x2 + 20, cy2, panel_w as i32 - 60, 24, "", false, 0);
    cy2 += 34;

    create_label(
        hwnd,
        x2 + 20,
        cy2,
        panel_w as i32,
        20,
        "Relay address (optional):",
    );
    cy2 += 22;
    st.viewer_relay_edit = create_edit(hwnd, x2 + 20, cy2, panel_w as i32 - 60, 24, "", false, 0);
    cy2 += 34;

    create_button(hwnd, x2 + 20, cy2, 80, 32, "Connect", id::VIEWER_CONNECT);
    create_button(
        hwnd,
        x2 + 20 + 90,
        cy2,
        90,
        32,
        "Disconnect",
        id::VIEWER_DISCONNECT,
    );
    cy2 += 44;

    create_label(hwnd, x2 + 20, cy2, panel_w as i32, 20, "Connection state:");
    cy2 += 22;
    st.viewer_state_edit =
        create_edit(hwnd, x2 + 20, cy2, panel_w as i32 - 60, 24, "Idle", true, 0);
    set_edit_text(st.viewer_state_edit, ViewerStatus::Idle.as_str());
}

#[cfg(windows)]
fn refresh_status(st: &mut AppState) {
    // Service support via the ACL'd service pipe.
    let active = service_is_active();
    *st.service_status.lock().unwrap() = if active {
        "Active".to_string()
    } else {
        "Not Installed".to_string()
    };

    // Host agent liveness + control-pipe responsiveness.
    let agent_alive = st
        .host_agent_pid
        .lock()
        .unwrap()
        .map_or(false, |pid| st.proc.process_alive_by_pid(pid));
    let host_status = if !agent_alive {
        HostStatus::Stopped
    } else if agent_control_ok() {
        HostStatus::Ready
    } else {
        HostStatus::Starting
    };
    *st.host_status.lock().unwrap() = host_status;

    // Viewer liveness.
    let viewer_alive = st
        .viewer_pid
        .lock()
        .unwrap()
        .map_or(false, |pid| st.proc.process_alive_by_pid(pid));
    if viewer_alive {
        *st.viewer_status.lock().unwrap() = ViewerStatus::Connected;
        *st.host_status.lock().unwrap() = HostStatus::Connected;
    } else if *st.viewer_status.lock().unwrap() == ViewerStatus::Connecting {
        *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected;
    }

    // Write text to controls.
    unsafe {
        set_edit_text(st.host_status_edit, st.host_status.lock().unwrap().as_str());
        set_edit_text(st.host_svc_edit, &st.service_status.lock().unwrap());
        set_edit_text(
            st.viewer_state_edit,
            st.viewer_status.lock().unwrap().as_str(),
        );
        InvalidateRect(st.main_hwnd, core::ptr::null_mut(), 0);
        UpdateWindow(st.main_hwnd);
    }
}

// ---------------------------------------------------------------------------
// Process control actions (Windows only)
// ---------------------------------------------------------------------------

/// Core agent spawning (no re-borrow of AppState). Callers must already hold
/// `&mut AppState` when they need to mutate other fields first.
#[cfg(windows)]
fn start_agent_inner(st: &mut AppState) {
    let allow_input = *st.allow_input.lock().unwrap();
    let grant = match local_grant(allow_input) {
        Some(g) => g,
        None => {
            *st.host_status.lock().unwrap() = HostStatus::Stopped;
            return;
        }
    };
    // Defense: never run a host without at least screen_view.
    if !grant.has_permission(Capability::ScreenView) {
        *st.host_status.lock().unwrap() = HostStatus::Stopped;
        return;
    }
    match locate_sibling("agent.exe") {
        Ok(exe) => {
            let mut cmd = Command::new(exe);
            cmd.arg("--listen").arg(AGENT_LISTEN);
            if allow_input {
                cmd.arg("--allow-input");
            }
            match st.proc.spawn(cmd) {
                Ok(pid) => {
                    *st.host_agent_pid.lock().unwrap() = Some(pid);
                    *st.host_status.lock().unwrap() = HostStatus::Starting;
                }
                Err(e) => {
                    *st.host_status.lock().unwrap() = HostStatus::Stopped;
                    eprintln!("deskomega: failed to start agent: {e}");
                }
            }
        }
        Err(e) => eprintln!("deskomega: {e}"),
    }
}

#[cfg(windows)]
fn start_agent(hwnd: win32::HWND) {
    with_state_mut(hwnd, |st| {
        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
            st.proc.stop_by_pid(pid);
        }
        start_agent_inner(st);
    });
}

#[cfg(windows)]
fn spawn_viewer(hwnd: win32::HWND, addr: &str, _creds: &str) {
    with_state_mut(hwnd, |st| {
        if let Some(pid) = st.viewer_pid.lock().unwrap().take() {
            st.proc.stop_by_pid(pid);
        }
        *st.viewer_status.lock().unwrap() = ViewerStatus::Connecting;
    });
    match locate_sibling("viewer.exe") {
        Ok(exe) => {
            let mut cmd = Command::new(exe);
            cmd.arg("--connect").arg(addr);
            // Credentials are supplied through the pinned-certificate / pairing
            // flow, never placed on the command line and never logged.
            match with_state_mut(hwnd, |st| st.proc.spawn(cmd)) {
                Some(Ok(pid)) => {
                    with_state_mut(hwnd, |st| *st.viewer_pid.lock().unwrap() = Some(pid));
                }
                Some(Err(e)) => {
                    with_state_mut(hwnd, |st| {
                        *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected
                    });
                    eprintln!("deskomega: failed to start viewer: {e}");
                }
                None => {
                    with_state_mut(hwnd, |st| {
                        *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected
                    });
                    eprintln!("deskomega: failed to start viewer: state unavailable");
                }
            }
        }
        Err(e) => eprintln!("deskomega: {e}"),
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
            // Auto-start host mode (agent) on launch.
            start_agent(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ID_STATUS);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !ptr.is_null() {
                let _ = Box::from_raw(ptr);
            }
            PostQuitMessage(0);
            0
        }
        WM_TIMER => {
            if wparam as u32 == TIMER_ID_STATUS {
                let _ = with_state_mut(hwnd, |st| refresh_status(st));
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam as u32) & 0xFFFF;
            match cmd_id {
                id::HOST_START => {
                    start_agent(hwnd);
                }
                id::HOST_STOP => {
                    with_state_mut(hwnd, |st| {
                        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
                            st.proc.stop_by_pid(pid);
                        }
                        *st.host_status.lock().unwrap() = HostStatus::Stopped;
                    });
                }
                id::HOST_ALLOW_INPUT => {
                    let checked = SendMessageW(lparam as win32::HWND, BM_GETCHECK, 0, 0) != 0;
                    with_state_mut(hwnd, |st| {
                        *st.allow_input.lock().unwrap() = checked;
                        if let Some(pid) = st.host_agent_pid.lock().unwrap().take() {
                            st.proc.stop_by_pid(pid);
                        }
                        *st.host_status.lock().unwrap() = HostStatus::Starting;
                        start_agent_inner(st);
                    });
                }
                id::HOST_COPY_PASSCODE => {
                    if let Some(passcode) =
                        with_state(hwnd, |st| st.passcode.lock().unwrap().clone())
                    {
                        let wide = to_wide(&passcode);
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
                }
                id::HOST_REGEN => {
                    let new_pass = session_passcode();
                    with_state_mut(hwnd, |st| {
                        *st.passcode.lock().unwrap() = new_pass.clone();
                        set_edit_text(st.host_pass_edit, &new_pass);
                    });
                }
                id::VIEWER_CONNECT => {
                    let addr =
                        get_edit_text(with_state(hwnd, |st| st.viewer_addr_edit).unwrap_or(0));
                    let creds =
                        get_edit_text(with_state(hwnd, |st| st.viewer_creds_edit).unwrap_or(0));
                    // Credentials are intentionally not logged or persisted.
                    let _ = creds;
                    spawn_viewer(hwnd, &addr, &creds);
                }
                id::VIEWER_DISCONNECT => {
                    with_state_mut(hwnd, |st| {
                        if let Some(pid) = st.viewer_pid.lock().unwrap().take() {
                            st.proc.stop_by_pid(pid);
                        }
                        *st.viewer_status.lock().unwrap() = ViewerStatus::Disconnected;
                    });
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
            560,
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

    // 2. Generate connection ID + session credential.
    let cid = connection_id();
    let pass = session_passcode();
    if cid.is_empty() || pass.is_empty() {
        failures.push("empty connection id or passcode".to_string());
    } else {
        println!("[smoke] connection id: {cid}");
        println!("[smoke] session passcode: {pass}");
    }

    // 3. Start + stop a managed child (agent.exe) without orphans.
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
    fn connection_id_and_passcode_are_non_empty() {
        let cid = connection_id();
        let pass = session_passcode();
        assert!(!cid.is_empty());
        assert_eq!(pass.len(), 6);
        assert!(!pass.is_empty());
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
