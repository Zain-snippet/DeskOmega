//! DeskOmega privileged helper (tiny typed IPC surface, no generic proxy).
//!
//! The helper is intentionally narrow: it performs **no** installation, no
//! driver loading, no service modification, no registry persistence and no
//! process/command execution. Its only privileged operations are read-only
//! queries:
//!
//! * `STATUS` — report the helper's own elevation state, session id and pid.
//! * `QUERY_SERVICE` — read-only `QueryServiceStatusEx` for one of the two
//!   known DeskOmega service names (selector `0` = `DeskOmegaSystemService`,
//!   selector `1` = `DeskOmegaHelper`). No arbitrary service name or command
//!   can be supplied.
//!
//! IPC hardening:
//! * Session-scoped ACL'd message-mode pipe (`\\.\pipe\deskomega-<session>-helper`,
//!   protected DACL for SYSTEM + Administrators + current user, remote clients
//!   rejected, single first instance).
//! * Kernel-derived peer identity (pid -> token user SID + session id) must
//!   match the owner SID and current session; self-connections are denied.
//! * Requests are strict versioned frames (`ipc::wire`), bounded payloads and
//!   typed fields only; unknown operations are rejected before any Win32 call.
//! * Every accepted/rejected request is audited as JSON with secret redaction.
//!
//! CLI:
//! * `privileged_helper --check`               print elevation status
//! * `privileged_helper --serve [--pipe-suffix <name>] [--audit-log <path>]`
//!   run the typed IPC server
//! * `privileged_helper --status [--pipe-suffix <name>]`
//!   query a running helper
//! * `privileged_helper --service-state [--pipe-suffix <name>]`
//!   read-only SCM query for the
//!   DeskOmega system service
//! * `privileged_helper --help` / `--version`

#![allow(non_snake_case)]

use core::ffi::c_void;
use ipc::wire::{self, Reader, WireResponse, WireStatus, Writer};
use ipc::{PeerPolicy, PipeConnection, PipeServer};
use std::path::PathBuf;
use telemetry::audit::AuditLog;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SC_STATUS_PROCESS_INFO: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

const HELPER_PROTOCOL_VERSION: u16 = 1;

/// Helper opcodes. Only these two typed operations exist.
mod hop {
    pub const STATUS: u8 = 1;
    pub const QUERY_SERVICE: u8 = 2;
}

/// Narrow allow-listed service selectors (never a free-form service name).
mod service_selector {
    pub const DESKOMEGA_SYSTEM_SERVICE: u8 = 0;
    pub const DESKOMEGA_HELPER: u8 = 1;
}

fn service_name_for_selector(selector: u8) -> Option<&'static str> {
    match selector {
        service_selector::DESKOMEGA_SYSTEM_SERVICE => Some("DeskOmegaSystemService"),
        service_selector::DESKOMEGA_HELPER => Some("DeskOmegaHelper"),
        _ => None,
    }
}

fn op_name(op: u8) -> Option<&'static str> {
    match op {
        hop::STATUS => Some("status"),
        hop::QUERY_SERVICE => Some("query_service"),
        _ => None,
    }
}

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[repr(C)]
struct ServiceStatusProcess {
    dwServiceType: u32,
    dwCurrentState: u32,
    dwControlsAccepted: u32,
    dwWin32ExitCode: u32,
    dwServiceSpecificExitCode: u32,
    dwCheckPoint: u32,
    dwWaitHint: u32,
    dwProcessId: u32,
    dwServiceFlags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn OpenSCManagerW(
        machine_name: *const u16,
        database_name: *const u16,
        desired_access: u32,
    ) -> isize;
    fn OpenServiceW(scm: isize, service_name: *const u16, desired_access: u32) -> isize;
    fn QueryServiceStatusEx(
        service: isize,
        info_level: u32,
        buffer: *mut c_void,
        buf_size: u32,
        bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(handle: isize) -> i32;
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Returns `Some(true/false)` if the token elevation query succeeded.
fn is_process_elevated() -> Option<bool> {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevation as *mut TokenElevation as *mut c_void,
            core::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        if ok == 0 {
            None
        } else {
            Some(elevation.token_is_elevated != 0)
        }
    }
}

fn service_state_label(state: u32) -> &'static str {
    match state {
        1 => "STOPPED",
        2 => "START_PENDING",
        3 => "STOP_PENDING",
        4 => "RUNNING",
        5 => "CONTINUE_PENDING",
        6 => "PAUSE_PENDING",
        7 => "PAUSED",
        _ => "UNKNOWN",
    }
}

struct ServiceStateInfo {
    state: u32,
    process_id: u32,
    checkpoint: u32,
    controls_accepted: u32,
}

/// Read-only SCM query for an allow-listed DeskOmega service selector.
fn query_service_state(selector: u8) -> Result<ServiceStateInfo, (WireStatus, String)> {
    let name = service_name_for_selector(selector).ok_or((
        WireStatus::BadRequest,
        "unknown service selector".to_string(),
    ))?;
    let wide = wide_null(name);
    unsafe {
        let scm = OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            let code = GetLastError();
            return Err(if code == ERROR_ACCESS_DENIED {
                (
                    WireStatus::Denied,
                    format!("OpenSCManagerW access denied (win32 error {code})"),
                )
            } else {
                (
                    WireStatus::Internal,
                    format!("OpenSCManagerW failed (win32 error {code})"),
                )
            });
        }
        let service = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if service == 0 {
            let code = GetLastError();
            CloseServiceHandle(scm);
            return Err(match code {
                ERROR_SERVICE_DOES_NOT_EXIST => (
                    WireStatus::NotFound,
                    format!("service {name} is not installed (win32 error {code})"),
                ),
                ERROR_ACCESS_DENIED => (
                    WireStatus::Denied,
                    format!("OpenServiceW({name}) access denied (win32 error {code})"),
                ),
                _ => (
                    WireStatus::Internal,
                    format!("OpenServiceW({name}) failed (win32 error {code})"),
                ),
            });
        }
        let mut status = ServiceStatusProcess {
            dwServiceType: 0,
            dwCurrentState: 0,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
            dwProcessId: 0,
            dwServiceFlags: 0,
        };
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            &mut status as *mut ServiceStatusProcess as *mut c_void,
            core::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        );
        let query_error = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(if query_error == ERROR_ACCESS_DENIED {
                (
                    WireStatus::Denied,
                    format!("QueryServiceStatusEx access denied (win32 error {query_error})"),
                )
            } else {
                (
                    WireStatus::Internal,
                    format!("QueryServiceStatusEx failed (win32 error {query_error})"),
                )
            });
        }
        Ok(ServiceStateInfo {
            state: status.dwCurrentState,
            process_id: status.dwProcessId,
            checkpoint: status.dwCheckPoint,
            controls_accepted: status.dwControlsAccepted,
        })
    }
}

// ---------------------------------------------------------------------------
// Typed payloads
// ---------------------------------------------------------------------------

fn encode_status_payload(
    elevated: Option<bool>,
    session_id: u32,
) -> Result<Vec<u8>, ipc::IpcError> {
    let mut w = Writer::new();
    w.u16(HELPER_PROTOCOL_VERSION)
        .u8(match elevated {
            Some(true) => 1,
            Some(false) => 0,
            None => 2,
        })
        .u32(session_id)
        .u32(std::process::id());
    if !w.string(env!("CARGO_PKG_VERSION")) {
        return Err(ipc::IpcError::Wire("helper version too long"));
    }
    Ok(w.into_vec())
}

struct StatusPayload {
    protocol_version: u16,
    elevated: Option<bool>,
    session_id: u32,
    pid: u32,
    version: String,
}

fn decode_status_payload(bytes: &[u8]) -> Result<StatusPayload, ipc::IpcError> {
    let mut r = Reader::new(bytes);
    let protocol_version = r.u16()?;
    let elevated = match r.u8()? {
        0 => Some(false),
        1 => Some(true),
        2 => None,
        _ => return Err(ipc::IpcError::Wire("invalid elevation encoding")),
    };
    let session_id = r.u32()?;
    let pid = r.u32()?;
    let version = r.string()?;
    r.finish()?;
    if protocol_version != HELPER_PROTOCOL_VERSION {
        return Err(ipc::IpcError::Wire("unsupported helper protocol version"));
    }
    Ok(StatusPayload {
        protocol_version,
        elevated,
        session_id,
        pid,
        version,
    })
}

fn encode_service_state_payload(info: &ServiceStateInfo) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(info.state)
        .u32(info.process_id)
        .u32(info.checkpoint)
        .u32(info.controls_accepted);
    w.into_vec()
}

fn decode_service_state_payload(bytes: &[u8]) -> Result<ServiceStateInfo, ipc::IpcError> {
    let mut r = Reader::new(bytes);
    let state = r.u32()?;
    let process_id = r.u32()?;
    let checkpoint = r.u32()?;
    let controls_accepted = r.u32()?;
    r.finish()?;
    Ok(ServiceStateInfo {
        state,
        process_id,
        checkpoint,
        controls_accepted,
    })
}

fn decode_selector(bytes: &[u8]) -> Result<u8, ipc::IpcError> {
    let mut r = Reader::new(bytes);
    let selector = r.u8()?;
    r.finish()?;
    if service_name_for_selector(selector).is_none() {
        return Err(ipc::IpcError::Wire("unknown service selector"));
    }
    Ok(selector)
}

// ---------------------------------------------------------------------------
// IPC server
// ---------------------------------------------------------------------------

fn handle_connection(
    mut conn: PipeConnection,
    policy: &PeerPolicy,
    audit: &AuditLog,
    elevated: Option<bool>,
) {
    let peer = match conn.peer_identity() {
        Ok(p) => p,
        Err(e) => {
            audit.record(
                "ipc.peer_identity_failed",
                &[("error", e.to_string().as_str())],
            );
            return;
        }
    };
    let pid_s = peer.pid.to_string();
    let session_s = peer.session_id.to_string();

    if let Err(reason) = policy.authorize(&peer) {
        audit.record(
            "ipc.unauthorized",
            &[
                ("pid", pid_s.as_str()),
                ("session_id", session_s.as_str()),
                ("user_sid", peer.user_sid.as_str()),
                ("reason", reason.to_string().as_str()),
            ],
        );
        let body = format!("unauthorized: {reason}");
        let _ = wire::send_response(&mut conn, WireStatus::Unauthorized, 0, body.as_bytes());
        return;
    }

    let raw = match conn.read_message() {
        Ok(b) => b,
        Err(e) => {
            audit.record(
                "ipc.bad_request",
                &[("pid", pid_s.as_str()), ("reason", e.to_string().as_str())],
            );
            return;
        }
    };
    let req = match wire::decode_request(&raw) {
        Ok(r) => r,
        Err(e) => {
            audit.record(
                "ipc.bad_request",
                &[
                    ("pid", pid_s.as_str()),
                    ("session_id", session_s.as_str()),
                    ("user_sid", peer.user_sid.as_str()),
                    ("reason", e.to_string().as_str()),
                ],
            );
            let _ = wire::send_response(&mut conn, WireStatus::BadRequest, 0, b"bad request frame");
            return;
        }
    };

    // Per-operation dispatch: unknown ops are rejected before any Win32 call.
    let Some(op_label) = op_name(req.op) else {
        audit.record(
            "ipc.unsupported_operation",
            &[
                ("pid", pid_s.as_str()),
                ("session_id", session_s.as_str()),
                ("user_sid", peer.user_sid.as_str()),
                ("op", req.op.to_string().as_str()),
            ],
        );
        let _ = wire::send_response(
            &mut conn,
            WireStatus::Unsupported,
            req.request_id,
            b"unsupported helper operation",
        );
        return;
    };

    let (status, payload) = match req.op {
        hop::STATUS => {
            if !req.payload.is_empty() {
                (WireStatus::BadRequest, b"status takes no payload".to_vec())
            } else {
                match encode_status_payload(elevated, ipc::current_session_id()) {
                    Ok(p) => (WireStatus::Ok, p),
                    Err(e) => (
                        WireStatus::Internal,
                        format!("encode failed: {e}").into_bytes(),
                    ),
                }
            }
        }
        hop::QUERY_SERVICE => match decode_selector(&req.payload) {
            Err(e) => (
                WireStatus::BadRequest,
                format!("bad selector: {e}").into_bytes(),
            ),
            Ok(selector) => match query_service_state(selector) {
                Ok(info) => (WireStatus::Ok, encode_service_state_payload(&info)),
                Err((status, msg)) => (status, msg.into_bytes()),
            },
        },
        _ => unreachable!("op_name allow-list checked above"),
    };

    let status_label = status.as_str();
    let payload_text = String::from_utf8_lossy(&payload);
    let detail: String = payload_text.chars().take(160).collect();
    let mut fields: Vec<(&str, String)> = vec![
        ("op", op_label.to_string()),
        ("status", status_label.to_string()),
        ("pid", pid_s.clone()),
        ("session_id", session_s.clone()),
        ("user_sid", peer.user_sid.clone()),
    ];
    if req.op == hop::QUERY_SERVICE {
        if let Ok(selector) = decode_selector(&req.payload) {
            if let Some(name) = service_name_for_selector(selector) {
                fields.push(("service", name.to_string()));
            }
        }
    }
    if status != WireStatus::Ok {
        fields.push(("detail", detail));
    }
    let borrowed: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    audit.record(
        if req.op == hop::STATUS {
            "helper.status"
        } else {
            "helper.query_service"
        },
        &borrowed,
    );

    if let Err(e) = wire::send_response(&mut conn, status, req.request_id, &payload) {
        eprintln!("[privileged_helper] failed to send reply: {e}");
    }
}

fn run_serve(pipe_suffix: &str, audit_log: Option<&PathBuf>) -> i32 {
    let _ = telemetry::init_tracing("info");
    let audit = match audit_log {
        Some(path) => match AuditLog::stderr_and_file(path) {
            Ok(a) => a,
            Err(e) => {
                eprintln!(
                    "[privileged_helper] cannot open audit log {}: {e}",
                    path.display()
                );
                return 1;
            }
        },
        None => AuditLog::stderr(),
    };
    let name = match ipc::session_pipe_name(pipe_suffix) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[privileged_helper] invalid pipe suffix '{pipe_suffix}': {e}");
            return 1;
        }
    };
    let server = match PipeServer::bind(&name) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[privileged_helper] cannot bind helper pipe {name}: {e}");
            return 1;
        }
    };
    let policy = match PeerPolicy::owner_only() {
        Ok(p) => p.with_deny_self(true),
        Err(e) => {
            eprintln!("[privileged_helper] cannot resolve peer policy: {e}");
            return 1;
        }
    };
    let elevated = is_process_elevated();
    let sid = ipc::current_user_sid_string().unwrap_or_else(|_| "unknown".into());
    let session = ipc::current_session_id();
    let active_dacl = server
        .active_dacl_sddl()
        .unwrap_or_else(|_| server.sddl().to_string());
    eprintln!("[privileged_helper] typed IPC server listening on {name}");
    eprintln!("[privileged_helper] requested SDDL: {}", server.sddl());
    eprintln!("[privileged_helper] active DACL:    {active_dacl}");
    eprintln!(
        "[privileged_helper] pid={} session={} user_sid={} elevated={:?} protocol=v{}",
        std::process::id(),
        session,
        sid,
        elevated,
        HELPER_PROTOCOL_VERSION
    );
    eprintln!("[privileged_helper] typed ops: status | query_service (DeskOmegaSystemService | DeskOmegaHelper, read-only)");
    audit.record(
        "helper.start",
        &[
            ("pipe", name.as_str()),
            ("pid", std::process::id().to_string().as_str()),
            ("session_id", session.to_string().as_str()),
            ("user_sid", sid.as_str()),
            ("elevated", format!("{elevated:?}").as_str()),
        ],
    );

    loop {
        let conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[privileged_helper] accept error: {e}");
                break;
            }
        };
        handle_connection(conn, &policy, &audit, elevated);
    }
    audit.record("helper.stop", &[]);
    eprintln!("[privileged_helper] stopped");
    0
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

fn helper_call(pipe_suffix: &str, op: u8, payload: &[u8]) -> Result<WireResponse, String> {
    let name =
        ipc::session_pipe_name(pipe_suffix).map_err(|e| format!("invalid pipe suffix: {e}"))?;
    let mut conn = PipeConnection::connect(&name, 1500)
        .map_err(|e| format!("helper pipe {name} not reachable: {e}"))?;
    let _server = conn
        .peer_identity()
        .map_err(|e| format!("cannot resolve helper peer identity: {e}"))?;
    wire::send_request(&mut conn, op, 1, payload).map_err(|e| format!("write failed: {e}"))?;
    let resp = wire::recv_response(&mut conn).map_err(|e| format!("read failed: {e}"))?;
    if resp.status != WireStatus::Ok {
        let detail = String::from_utf8_lossy(&resp.payload);
        return Err(format!(
            "helper rejected request: {} ({detail})",
            resp.status.as_str()
        ));
    }
    Ok(resp)
}

fn run_status(pipe_suffix: &str) -> i32 {
    match helper_call(pipe_suffix, hop::STATUS, b"") {
        Ok(resp) => match decode_status_payload(&resp.payload) {
            Ok(status) => {
                println!(
                    "helper: OK version={} protocol=v{} elevated={} session_id={} pid={}",
                    status.version,
                    status.protocol_version,
                    match status.elevated {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "unknown",
                    },
                    status.session_id,
                    status.pid
                );
                0
            }
            Err(e) => {
                eprintln!("[privileged_helper] malformed status payload: {e}");
                1
            }
        },
        Err(e) => {
            eprintln!("[privileged_helper] status failed: {e}");
            1
        }
    }
}

fn run_service_state(pipe_suffix: &str) -> i32 {
    let mut w = Writer::new();
    w.u8(service_selector::DESKOMEGA_SYSTEM_SERVICE);
    let selector = w.into_vec();
    match helper_call(pipe_suffix, hop::QUERY_SERVICE, &selector) {
        Ok(resp) => match decode_service_state_payload(&resp.payload) {
            Ok(info) => {
                println!(
                    "service DeskOmegaSystemService state={} (raw={}) pid={} checkpoint={} controls_accepted=0x{:X}",
                    service_state_label(info.state),
                    info.state,
                    info.process_id,
                    info.checkpoint,
                    info.controls_accepted
                );
                0
            }
            Err(e) => {
                eprintln!("[privileged_helper] malformed service state payload: {e}");
                1
            }
        },
        Err(e) => {
            eprintln!("[privileged_helper] service state query failed: {e}");
            1
        }
    }
}

fn print_help() {
    println!("DeskOmega privileged helper (typed, audited, read-only IPC; no install/driver/command proxy)");
    println!("USAGE:");
    println!("  privileged_helper --check");
    println!("        Report current token elevation");
    println!("  privileged_helper --serve [--pipe-suffix <name>] [--audit-log <path>]");
    println!("        Run the session-scoped ACL'd typed IPC server");
    println!("  privileged_helper --status [--pipe-suffix <name>]");
    println!("        Query the running helper (typed STATUS op)");
    println!("  privileged_helper --service-state [--pipe-suffix <name>]");
    println!("        Read-only SCM state query for DeskOmegaSystemService");
    println!("  privileged_helper --help | --version");
    println!();
    println!("The helper never installs services, loads drivers, writes persistence or");
    println!("executes commands; its only operations are the two read-only typed ops.");
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Notice,
    Check,
    Serve,
    Status,
    ServiceState,
    Help,
    Version,
}

fn parse_args<I: IntoIterator<Item = String>>(
    args: I,
) -> Result<(Mode, String, Option<PathBuf>), String> {
    let mut mode = Mode::Notice;
    let mut pipe_suffix = "helper".to_string();
    let mut audit_log = None;
    let mut iter = args.into_iter();
    let mut mode_set = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--check" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                mode = Mode::Check;
                mode_set = true;
            }
            "--serve" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                mode = Mode::Serve;
                mode_set = true;
            }
            "--status" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                mode = Mode::Status;
                mode_set = true;
            }
            "--service-state" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                mode = Mode::ServiceState;
                mode_set = true;
            }
            "--help" | "-h" => mode = Mode::Help,
            "--version" | "-V" => mode = Mode::Version,
            "--pipe-suffix" => {
                let value = iter.next().ok_or("--pipe-suffix requires a name")?;
                if value.is_empty()
                    || value.len() > 48
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err("--pipe-suffix must be 1..=48 chars of [A-Za-z0-9_-]".into());
                }
                pipe_suffix = value;
            }
            "--audit-log" => {
                let value = iter.next().ok_or("--audit-log requires a path")?;
                audit_log = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok((mode, pipe_suffix, audit_log))
}

fn main() {
    let (mode, pipe_suffix, audit_log) = match parse_args(std::env::args().skip(1)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("privileged_helper: {e}\n");
            print_help();
            std::process::exit(2);
        }
    };
    let code = match mode {
        Mode::Notice => {
            println!("[privileged_helper] inert privileged helper: typed IPC available with --serve (--help for usage)");
            0
        }
        Mode::Check => {
            match is_process_elevated() {
                Some(true) => {
                    println!("[privileged_helper] elevation: ELEVATED (administrator token)");
                    println!("[privileged_helper] typed read-only IPC only: no install/driver/command action performed");
                }
                Some(false) => {
                    println!("[privileged_helper] elevation: standard user (not elevated)");
                    println!("[privileged_helper] typed read-only IPC only: no install/driver/command action performed");
                }
                None => {
                    println!("[privileged_helper] elevation: unknown (token query failed)");
                }
            }
            0
        }
        Mode::Serve => run_serve(&pipe_suffix, audit_log.as_ref()),
        Mode::Status => run_status(&pipe_suffix),
        Mode::ServiceState => run_service_state(&pipe_suffix),
        Mode::Help => {
            print_help();
            0
        }
        Mode::Version => {
            println!("privileged_helper {}", env!("CARGO_PKG_VERSION"));
            0
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn cli_parses_modes_and_rejects_bad_args() {
        assert_eq!(parse_args(Vec::new()).unwrap().0, Mode::Notice);
        assert_eq!(
            parse_args(vec!["--check".to_string()]).unwrap().0,
            Mode::Check
        );
        let (mode, suffix, audit) = parse_args(vec![
            "--serve".into(),
            "--pipe-suffix".into(),
            "helper-test".into(),
            "--audit-log".into(),
            "audit.jsonl".into(),
        ])
        .unwrap();
        assert_eq!(mode, Mode::Serve);
        assert_eq!(suffix, "helper-test");
        assert_eq!(audit, Some(PathBuf::from("audit.jsonl")));
        assert_eq!(parse_args(vec!["--status".into()]).unwrap().0, Mode::Status);
        assert_eq!(
            parse_args(vec!["--service-state".into()]).unwrap().0,
            Mode::ServiceState
        );
        assert!(parse_args(vec!["--status".into(), "--serve".into()]).is_err());
        assert!(parse_args(vec!["--pipe-suffix".into()]).is_err());
        assert!(parse_args(vec!["--pipe-suffix".into(), "bad/name".into()]).is_err());
        assert!(parse_args(vec!["--bogus".into()]).is_err());
    }

    #[test]
    fn op_and_service_allow_lists_are_narrow() {
        assert_eq!(op_name(hop::STATUS), Some("status"));
        assert_eq!(op_name(hop::QUERY_SERVICE), Some("query_service"));
        assert_eq!(op_name(0), None);
        assert_eq!(op_name(3), None);
        assert_eq!(op_name(255), None);

        assert_eq!(
            service_name_for_selector(service_selector::DESKOMEGA_SYSTEM_SERVICE),
            Some("DeskOmegaSystemService")
        );
        assert_eq!(
            service_name_for_selector(service_selector::DESKOMEGA_HELPER),
            Some("DeskOmegaHelper")
        );
        assert_eq!(service_name_for_selector(2), None);
        assert_eq!(service_name_for_selector(0xFF), None);

        assert!(decode_selector(&[0]).is_ok());
        assert!(decode_selector(&[1]).is_ok());
        assert!(decode_selector(&[2]).is_err());
        assert!(decode_selector(&[]).is_err());
        assert!(decode_selector(&[0, 0]).is_err());

        let bad = query_service_state(9).err().unwrap();
        assert_eq!(bad.0, WireStatus::BadRequest);
    }

    #[test]
    fn typed_payloads_roundtrip_and_reject_malformed() {
        for elevated in [Some(true), Some(false), None] {
            let bytes = encode_status_payload(elevated, 3).unwrap();
            let decoded = decode_status_payload(&bytes).unwrap();
            assert_eq!(decoded.elevated, elevated);
            assert_eq!(decoded.protocol_version, HELPER_PROTOCOL_VERSION);
            assert_eq!(decoded.session_id, 3);
            assert_eq!(decoded.pid, std::process::id());
            assert_eq!(decoded.version, env!("CARGO_PKG_VERSION"));
            assert!(decode_status_payload(&bytes[..bytes.len() - 1]).is_err());
        }
        let mut bad = encode_status_payload(Some(true), 3).unwrap();
        bad[2] = 9; // elevation byte
        assert!(decode_status_payload(&bad).is_err());

        let info = ServiceStateInfo {
            state: 4,
            process_id: 1234,
            checkpoint: 0,
            controls_accepted: 0x25,
        };
        let bytes = encode_service_state_payload(&info);
        let decoded = decode_service_state_payload(&bytes).unwrap();
        assert_eq!(decoded.state, 4);
        assert_eq!(decoded.process_id, 1234);
        assert_eq!(decoded.controls_accepted, 0x25);
        assert!(decode_service_state_payload(&bytes[..7]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_service_state_payload(&trailing).is_err());

        assert_eq!(service_state_label(4), "RUNNING");
        assert_eq!(service_state_label(99), "UNKNOWN");
    }

    #[test]
    fn real_pipe_rejects_self_connection_before_reading_payload() {
        let suffix = format!("selftest-{}", std::process::id());
        let pipe_name = ipc::session_pipe_name(&suffix).unwrap();
        let server = PipeServer::bind(&pipe_name).unwrap();
        let audit = AuditLog::stderr();
        let policy = PeerPolicy::owner_only().unwrap().with_deny_self(true);
        let server_thread = thread::spawn(move || {
            let conn = server.accept().unwrap();
            handle_connection(conn, &policy, &audit, Some(false));
        });

        let mut conn = PipeConnection::connect(&pipe_name, 2000).unwrap();
        wire::send_request(&mut conn, hop::STATUS, 1, b"").unwrap();
        let resp = wire::recv_response(&mut conn).unwrap();
        assert_eq!(resp.status, WireStatus::Unauthorized);
        assert!(String::from_utf8_lossy(&resp.payload).contains("unauthorized"));
        drop(conn);
        server_thread.join().unwrap();
    }
}
