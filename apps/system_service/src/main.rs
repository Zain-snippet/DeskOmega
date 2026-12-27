#![allow(non_snake_case)]
//! DeskOmega system service (Session 0 service <-> user-session agent IPC).
//!
//! This foreground user-mode daemon implements the service half of the
//! DeskOmega process split:
//!
//! * It binds the machine-wide, ACL-protected named pipe
//!   `\\.\pipe\deskomega-svc-service` (`PIPE_REJECT_REMOTE_CLIENTS`, protected
//!   DACL granting only SYSTEM, Administrators and explicitly allowed user
//!   SIDs).
//! * Every accepted connection is checked against a kernel-derived peer
//!   identity (`GetNamedPipeClientProcessId` -> process token user SID +
//!   session id). The SID and session id must both be on the explicit
//!   allow-list; self-connections are denied.
//! * The only accepted messages are the narrow typed schemas in
//!   `ipc::service` (ping/describe/register/heartbeat/unregister/list).
//!   Registrations are bound to the peer pid + session; binary/media payloads
//!   are never parsed here.
//! * Register/unregister/expiry/unauthorized/bad-request events are written to
//!   the structured audit log with strict secret redaction.
//!
//! Windows Service Control Manager registration (`CreateServiceW`) is not
//! performed implicitly: it requires elevation and an explicit install step.
//! When deployed under the SCM the same binary runs with `--allow-sid` /
//! `--allow-session` for the interactive user/session it serves.
//!
//! CLI:
//! * `system_service [--allow-sid <S-1-...>]... [--allow-session <id>]...
//!   [--audit-log <path>] [--pipe-suffix <name>]`  run the foreground service
//! * `system_service --status [--pipe-suffix <name>]`  ping + describe
//! * `system_service --agents [--pipe-suffix <name>]`  list registered agents
//! * `system_service --sddl [--allow-sid <S-1-...>]...`  print resolved DACL
//! * `system_service --help` / `--version`

use ipc::service::{AgentList, Pong, ServiceInfo, ServiceRequest, ServiceState};
use ipc::wire::{self, WireRequest, WireResponse, WireStatus};
use ipc::{PeerPolicy, PipeConnection, PipeServer};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use telemetry::audit::AuditLog;

const SERVICE_NAME: &str = "DeskOmegaSystemService";
const SERVICE_DISPLAY_NAME: &str = "DeskOmega System Service";
const SERVICE_DESCRIPTION: &str =
    "DeskOmega Session 0 service: ACL-protected agent registration and control pipe";

fn recovery_policy_label(policy: RecoveryPolicy) -> &'static str {
    match policy {
        RecoveryPolicy::Restart => "restart(5s,15s,60s;reset=24h)",
        RecoveryPolicy::None => "none",
    }
}

mod win {
    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    pub const SERVICE_DEMAND_START: u32 = 0x0003;
    pub const SERVICE_DISABLED: u32 = 0x0004;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const DELETE: u32 = 0x0001_0000;
    pub const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
    pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    pub const SERVICE_AUTO_START: u32 = 0x0000_0002;
    pub const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    pub const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
    pub const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
    pub const SERVICE_STOPPED: u32 = 0x0000_0001;
    pub const SERVICE_START_PENDING: u32 = 0x0000_0002;
    pub const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    pub const SERVICE_RUNNING: u32 = 0x0000_0004;
    pub const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    pub const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    pub const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
    pub const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
    pub const SERVICE_CONFIG_FAILURE_ACTIONS_FLAG: u32 = 4;
    pub const SC_ACTION_RESTART: u32 = 1;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
    pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    pub const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    pub const ERROR_SERVICE_EXISTS: u32 = 1073;
    pub const NO_ERROR: u32 = 0;
}

#[repr(C)]
struct ServiceStatus {
    dwServiceType: u32,
    dwCurrentState: u32,
    dwControlsAccepted: u32,
    dwWin32ExitCode: u32,
    dwServiceSpecificExitCode: u32,
    dwCheckPoint: u32,
    dwWaitHint: u32,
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

#[repr(C)]
struct ServiceDescriptionW {
    lpDescription: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ScAction {
    Type: u32,
    Delay: u32,
}

#[repr(C)]
struct ServiceFailureActionsW {
    dwResetPeriod: u32,
    lpRebootMsg: *const u16,
    lpCommand: *const u16,
    cActions: u32,
    lpsaActions: *const ScAction,
}

#[repr(C)]
struct ServiceFailureActionsFlag {
    fFailureActionsOnNonCrashFailures: i32,
}

#[repr(C)]
struct ServiceTableEntryW {
    lpServiceName: *mut u16,
    lpServiceProc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        machine_name: *const u16,
        database_name: *const u16,
        desired_access: u32,
    ) -> isize;
    fn OpenServiceW(scm: isize, service_name: *const u16, desired_access: u32) -> isize;
    fn ChangeServiceConfigW(
        service: isize,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path_name: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        service_start_name: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn CreateServiceW(
        scm: isize,
        service_name: *const u16,
        display_name: *const u16,
        desired_access: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path_name: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        service_start_name: *const u16,
        password: *const u16,
    ) -> isize;
    fn DeleteService(service: isize) -> i32;
    fn StartServiceW(service: isize, argc: u32, argv: *const *const u16) -> i32;
    fn ControlService(service: isize, control: u32, status: *mut ServiceStatus) -> i32;
    fn QueryServiceStatusEx(
        service: isize,
        info_level: u32,
        buffer: *mut core::ffi::c_void,
        buf_size: u32,
        bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(handle: isize) -> i32;
    fn ChangeServiceConfig2W(
        service: isize,
        info_level: u32,
        info: *const core::ffi::c_void,
    ) -> i32;
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        service_name: *const u16,
        handler: Option<
            unsafe extern "system" fn(
                u32,
                u32,
                *mut core::ffi::c_void,
                *mut core::ffi::c_void,
            ) -> u32,
        >,
        context: *mut core::ffi::c_void,
    ) -> isize;
    fn SetServiceStatus(handle: isize, status: *mut ServiceStatus) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

static SVC_OPTS: OnceLock<Options> = OnceLock::new();
static SVC_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static SVC_STATE: AtomicU32 = AtomicU32::new(win::SERVICE_STOPPED);
static SVC_STOP: AtomicBool = AtomicBool::new(false);

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn win_error_hint(code: u32) -> &'static str {
    match code {
        win::ERROR_ACCESS_DENIED => " (access denied; run as Administrator for SCM operations)",
        win::ERROR_SERVICE_DOES_NOT_EXIST => " (service is not installed)",
        win::ERROR_SERVICE_EXISTS => " (service already exists; uninstall first)",
        _ => "",
    }
}

fn service_state_label(state: u32) -> &'static str {
    match state {
        win::SERVICE_STOPPED => "STOPPED",
        win::SERVICE_START_PENDING => "START_PENDING",
        win::SERVICE_STOP_PENDING => "STOP_PENDING",
        win::SERVICE_RUNNING => "RUNNING",
        _ => "UNKNOWN",
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Serve,
    Status,
    Agents,
    Sddl,
    Help,
    Version,
    Service,
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Configure,
    ScmStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupType {
    Auto,
    Demand,
    Disabled,
}

impl StartupType {
    fn scm_value(self) -> u32 {
        match self {
            Self::Auto => win::SERVICE_AUTO_START,
            Self::Demand => win::SERVICE_DEMAND_START,
            Self::Disabled => win::SERVICE_DISABLED,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Demand => "demand",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryPolicy {
    Restart,
    None,
}

#[derive(Debug, Clone)]
struct Options {
    mode: Mode,
    allow_sids: Vec<String>,
    allow_sessions: Vec<u32>,
    audit_log: Option<PathBuf>,
    pipe_suffix: String,
    startup_type: StartupType,
    recovery_policy: RecoveryPolicy,
}

fn is_valid_sid(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut opts = Options {
        mode: Mode::Serve,
        allow_sids: Vec::new(),
        allow_sessions: Vec::new(),
        audit_log: None,
        pipe_suffix: "service".into(),
        startup_type: StartupType::Auto,
        recovery_policy: RecoveryPolicy::Restart,
    };
    let mut iter = args.into_iter().peekable();
    let mut mode_set = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--status" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Status;
                mode_set = true;
            }
            "--agents" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Agents;
                mode_set = true;
            }
            "--sddl" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Sddl;
                mode_set = true;
            }
            "--service" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Service;
                mode_set = true;
            }
            "--install" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Install;
                mode_set = true;
            }
            "--uninstall" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Uninstall;
                mode_set = true;
            }
            "--start" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Start;
                mode_set = true;
            }
            "--stop" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Stop;
                mode_set = true;
            }
            "--restart" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Restart;
                mode_set = true;
            }
            "--configure" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::Configure;
                mode_set = true;
            }
            "--startup-type" => {
                opts.startup_type = match iter.next().as_deref() {
                    Some("auto") => StartupType::Auto,
                    Some("demand") => StartupType::Demand,
                    Some("disabled") => StartupType::Disabled,
                    Some(value) => {
                        return Err(format!(
                        "--startup-type: invalid value '{value}' (expected auto|demand|disabled)"
                    ))
                    }
                    None => return Err("--startup-type requires auto|demand|disabled".into()),
                };
            }
            "--recovery" => {
                opts.recovery_policy = match iter.next().as_deref() {
                    Some("restart") => RecoveryPolicy::Restart,
                    Some("none") => RecoveryPolicy::None,
                    Some(value) => {
                        return Err(format!(
                            "--recovery: invalid value '{value}' (expected restart|none)"
                        ))
                    }
                    None => return Err("--recovery requires restart|none".into()),
                };
            }
            "--scm-status" => {
                if mode_set {
                    return Err("only one mode flag may be given".into());
                }
                opts.mode = Mode::ScmStatus;
                mode_set = true;
            }
            "--help" | "-h" => opts.mode = Mode::Help,
            "--version" | "-V" => opts.mode = Mode::Version,
            "--allow-sid" => {
                let value = iter.next().ok_or("--allow-sid requires a SID value")?;
                let value = value.trim().to_ascii_uppercase();
                if !is_valid_sid(&value) {
                    return Err(format!("--allow-sid: malformed SID '{value}'"));
                }
                opts.allow_sids.push(value);
            }
            "--allow-session" => {
                let value = iter.next().ok_or("--allow-session requires an id")?;
                let id: u32 = value
                    .parse()
                    .map_err(|_| format!("--allow-session: invalid session id '{value}'"))?;
                if id == u32::MAX {
                    return Err("--allow-session: session id out of range".into());
                }
                if !opts.allow_sessions.contains(&id) {
                    opts.allow_sessions.push(id);
                }
            }
            "--audit-log" => {
                let value = iter.next().ok_or("--audit-log requires a path")?;
                opts.audit_log = Some(PathBuf::from(value));
            }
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
                opts.pipe_suffix = value;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    if (opts.startup_type != StartupType::Auto || opts.recovery_policy != RecoveryPolicy::Restart)
        && !matches!(opts.mode, Mode::Install | Mode::Configure)
    {
        return Err(
            "--startup-type and --recovery are only valid with --install or --configure".into(),
        );
    }
    Ok(opts)
}

/// Effective allow-lists: the invoking user/session are always included so a
/// foreground instance works out of the box; `--allow-sid`/`--allow-session`
/// add the interactive user/session when deployed as a Session 0 service.
fn resolved_allow_lists(opts: &Options) -> Result<(Vec<String>, Vec<u32>), String> {
    let current_sid = ipc::current_user_sid_string().map_err(|e| e.to_string())?;
    let current_session = ipc::current_session_id();
    let mut sids = vec![current_sid.clone()];
    for sid in &opts.allow_sids {
        let normalized = sid.trim().to_ascii_uppercase();
        if !is_valid_sid(&normalized) {
            return Err("malformed SID in allow-list".into());
        }
        if !sids.contains(&normalized) {
            sids.push(normalized);
        }
    }
    let mut sessions = vec![current_session];
    for id in &opts.allow_sessions {
        if !sessions.contains(id) {
            sessions.push(*id);
        }
    }
    Ok((sids, sessions))
}

fn build_audit_log(opts: &Options) -> Result<AuditLog, String> {
    match &opts.audit_log {
        Some(path) => AuditLog::stderr_and_file(path)
            .map_err(|e| format!("cannot open audit log {}: {e}", path.display())),
        None => Ok(AuditLog::stderr()),
    }
}

fn service_call(
    pipe_name: &str,
    op: u8,
    request_id: u32,
    payload: &[u8],
    audit: &AuditLog,
) -> Result<WireResponse, String> {
    let mut conn = PipeConnection::connect(pipe_name, 1500)
        .map_err(|e| format!("service pipe {pipe_name} not reachable: {e}"))?;
    let server = conn
        .peer_identity()
        .map_err(|e| format!("cannot resolve service peer identity: {e}"))?;
    if let Err(e) = wire::send_request(&mut conn, op, request_id, payload) {
        return Err(format!("write request failed: {e}"));
    }
    let resp = wire::recv_response(&mut conn).map_err(|e| format!("read response failed: {e}"))?;
    if resp.status != WireStatus::Ok {
        let op_s = op.to_string();
        let status_s = resp.status.as_str();
        let detail = String::from_utf8_lossy(&resp.payload);
        let detail_s: String = detail.chars().take(160).collect();
        let server_pid_s = server.pid.to_string();
        let server_session_s = server.session_id.to_string();
        audit.record(
            "service.call_rejected",
            &[
                ("op", op_s.as_str()),
                ("status", status_s),
                ("detail", detail_s.as_str()),
                ("server_pid", server_pid_s.as_str()),
                ("server_session", server_session_s.as_str()),
            ],
        );
        return Err(format!(
            "service rejected request: {} ({detail})",
            resp.status.as_str()
        ));
    }
    Ok(resp)
}

fn call_request(pipe_name: &str, req: &ServiceRequest) -> Result<WireResponse, String> {
    let audit = AuditLog::stderr();
    let payload = req.to_payload().map_err(|e| e.to_string())?;
    service_call(pipe_name, req.op(), 1, &payload, &audit)
}

fn run_status(opts: &Options) -> i32 {
    let name = match ipc::service_pipe_name(&opts.pipe_suffix) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[system_service] cannot resolve pipe name: {e}");
            return 1;
        }
    };
    let pong = match call_request(&name, &ServiceRequest::Ping) {
        Ok(r) => match Pong::from_payload(&r.payload) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[system_service] malformed pong payload: {e}");
                return 1;
            }
        },
        Err(e) => {
            eprintln!("[system_service] status failed: {e}");
            return 1;
        }
    };
    let info = match call_request(&name, &ServiceRequest::Describe) {
        Ok(r) => match ServiceInfo::from_payload(&r.payload) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("[system_service] malformed describe payload: {e}");
                return 1;
            }
        },
        Err(e) => {
            eprintln!("[system_service] describe failed: {e}");
            return 1;
        }
    };
    println!(
        "system_service: OK pipe={name} version={} service_session={} client_session={} uptime_ms={} registered_agents={} registrations_total={} expired_total={}",
        info.service_version,
        info.session_id,
        ipc::current_session_id(),
        info.uptime_ms,
        info.registered_agents,
        info.registrations_total,
        info.expired_total
    );
    let _ = pong.session_id;
    0
}

fn run_agents(opts: &Options) -> i32 {
    let name = match ipc::service_pipe_name(&opts.pipe_suffix) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[system_service] cannot resolve pipe name: {e}");
            return 1;
        }
    };
    let resp = match call_request(&name, &ServiceRequest::ListAgents) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[system_service] list agents failed: {e}");
            return 1;
        }
    };
    let list = match AgentList::from_payload(&resp.payload) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[system_service] malformed agent list payload: {e}");
            return 1;
        }
    };
    if list.agents.is_empty() {
        println!("no agents registered on {name}");
        return 0;
    }
    println!(
        "registered agents on {name}: {} (registration_id session_id pid version proto capabilities grant_policy listen_port expires_in_ms)",
        list.agents.len()
    );
    for a in &list.agents {
        println!(
            "  registration_id={} session_id={} pid={} version={} proto={} capabilities=0x{:02X} grant_policy=0x{:02X} listen_port={} expires_in_ms={}",
            a.registration_id,
            a.session_id,
            a.pid,
            a.agent_version,
            a.protocol_version,
            a.capabilities,
            a.grant_policy,
            a.listen_port,
            a.expires_in_ms
        );
    }
    0
}

fn print_sddl(opts: &Options) -> i32 {
    match resolved_allow_lists(opts) {
        Ok((sids, _)) => match ipc::pipe_sddl_for(&sids) {
            Ok(sddl) => {
                println!("{sddl}");
                0
            }
            Err(e) => {
                eprintln!("[system_service] SDDL resolution failed: {e}");
                1
            }
        },
        Err(e) => {
            eprintln!("[system_service] {e}");
            1
        }
    }
}

fn handle_client(
    conn: &mut PipeConnection,
    state: &mut ServiceState,
    policy: &PeerPolicy,
    audit: &AuditLog,
) {
    let peer = match conn.peer_identity() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[system_service] cannot resolve peer identity: {e}");
            audit.record(
                "ipc.peer_identity_failed",
                &[("error", e.to_string().as_str())],
            );
            return;
        }
    };

    // Authorize before reading any request payload from the peer.
    if let Err(reason) = policy.authorize(&peer) {
        eprintln!(
            "[system_service] unauthorized caller pid={} session={} sid={}: {reason}",
            peer.pid, peer.session_id, peer.user_sid
        );
        audit.record(
            "ipc.unauthorized",
            &[
                ("pid", peer.pid.to_string().as_str()),
                ("session_id", peer.session_id.to_string().as_str()),
                ("user_sid", peer.user_sid.as_str()),
                ("reason", reason.to_string().as_str()),
            ],
        );
        let body = format!("unauthorized: {reason}");
        let _ = wire::send_response(conn, WireStatus::Unauthorized, 0, body.as_bytes());
        return;
    }

    let raw = match conn.read_message() {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("[system_service] client read error: {e}");
            return;
        }
    };
    let req: WireRequest = match wire::decode_request(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[system_service] malformed request frame: {e}");
            audit.record(
                "ipc.bad_request",
                &[
                    ("pid", peer.pid.to_string().as_str()),
                    ("session_id", peer.session_id.to_string().as_str()),
                    ("user_sid", peer.user_sid.as_str()),
                    ("reason", e.to_string().as_str()),
                ],
            );
            let _ = wire::send_response(conn, WireStatus::BadRequest, 0, b"bad request frame");
            return;
        }
    };

    let service_req = match ServiceRequest::from_frame(req.op, &req.payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "[system_service] rejected malformed request op={} from pid={}: {e}",
                req.op, peer.pid
            );
            audit.record(
                "ipc.bad_request",
                &[
                    ("pid", peer.pid.to_string().as_str()),
                    ("session_id", peer.session_id.to_string().as_str()),
                    ("user_sid", peer.user_sid.as_str()),
                    ("op", req.op.to_string().as_str()),
                    ("reason", e.to_string().as_str()),
                ],
            );
            let body = format!("bad request: {e}");
            let _ = wire::send_response(
                conn,
                WireStatus::BadRequest,
                req.request_id,
                body.as_bytes(),
            );
            return;
        }
    };
    let op = service_req.op();
    let now = unix_ms();
    match state.handle(&peer, service_req, now) {
        Ok(outcome) => {
            for ev in &outcome.audit {
                let mut fields: Vec<(&str, String)> = ev.fields();
                fields.push(("caller_pid", peer.pid.to_string()));
                fields.push(("caller_session", peer.session_id.to_string()));
                fields.push(("caller_sid", peer.user_sid.clone()));
                let borrowed: Vec<(&str, &str)> =
                    fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
                audit.record(ev.event(), &borrowed);
            }
            match outcome.reply.to_payload() {
                Ok(payload) => {
                    if let Err(e) =
                        wire::send_response(conn, outcome.reply.status(), req.request_id, &payload)
                    {
                        eprintln!("[system_service] failed to send reply: {e}");
                    }
                }
                Err(e) => {
                    eprintln!("[system_service] failed to encode reply: {e}");
                    let _ = wire::send_response(
                        conn,
                        WireStatus::Internal,
                        req.request_id,
                        b"reply encoding failed",
                    );
                }
            }
        }
        Err(e) => {
            audit.record(
                "service.request_rejected",
                &[
                    ("op", op.to_string().as_str()),
                    ("status", e.status().as_str()),
                    ("reason", e.message()),
                    ("peer_pid", peer.pid.to_string().as_str()),
                    ("peer_session", peer.session_id.to_string().as_str()),
                    ("peer_sid", peer.user_sid.as_str()),
                ],
            );
            let _ = wire::send_response(conn, e.status(), req.request_id, e.message().as_bytes());
        }
    }
}

fn run_foreground(opts: &Options, stop_requested: Option<&AtomicBool>) -> i32 {
    let _ = telemetry::init_tracing("info");
    let audit = match build_audit_log(opts) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[system_service] {e}");
            return 1;
        }
    };
    let name = match ipc::service_pipe_name(&opts.pipe_suffix) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[system_service] cannot resolve pipe name: {e}");
            return 1;
        }
    };
    let (sids, sessions) = match resolved_allow_lists(opts) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[system_service] {e}");
            return 1;
        }
    };
    let sddl = match ipc::pipe_sddl_for(&sids) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[system_service] cannot build protected SDDL: {e}");
            return 1;
        }
    };
    let server = match PipeServer::bind_with_sddl(&name, &sddl) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[system_service] cannot bind service pipe {name}: {e}");
            return 1;
        }
    };
    let policy = PeerPolicy::new(sids.clone(), sessions.clone(), true);
    let active_dacl = server.active_dacl_sddl().unwrap_or_else(|_| sddl.clone());
    let my_sid = ipc::current_user_sid_string().unwrap_or_else(|_| "unknown".into());

    eprintln!("[system_service] listening on {name}");
    eprintln!("[system_service] requested SDDL: {sddl}");
    eprintln!("[system_service] active DACL:    {active_dacl}");
    eprintln!(
        "[system_service] session={} pid={} allowed_sessions={:?} allowed_sids={:?}",
        ipc::current_session_id(),
        std::process::id(),
        sessions,
        sids
    );
    if opts.mode == Mode::Service {
        eprintln!("[system_service] running under Service Control Manager");
    } else {
        eprintln!("[system_service] NOTE: SCM registration is not performed in foreground mode (use --install/--start; elevation required)");
    }
    eprintln!("[system_service] typed ops: ping | describe | register_agent | agent_heartbeat | unregister_agent | list_agents");
    audit.record(
        "service.start",
        &[
            ("pipe", name.as_str()),
            ("pid", std::process::id().to_string().as_str()),
            ("session_id", ipc::current_session_id().to_string().as_str()),
            ("user_sid", my_sid.as_str()),
            ("allowed_sessions", format!("{sessions:?}").as_str()),
            ("allowed_sids", format!("{sids:?}").as_str()),
        ],
    );

    let mut state = ServiceState::new(
        env!("CARGO_PKG_VERSION"),
        ipc::current_session_id(),
        unix_ms(),
    );
    let mut exit_code = 0;
    loop {
        if stop_requested.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            break;
        }
        let mut conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                if !stop_requested.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
                    eprintln!("[system_service] accept error: {e}");
                    exit_code = 1;
                }
                break;
            }
        };
        // SCM shutdown wakes this blocking accept with a local connection.
        // Do not process it; drop it and leave the loop cleanly.
        if stop_requested.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            break;
        }
        handle_client(&mut conn, &mut state, &policy, &audit);
    }
    audit.record(
        "service.stop",
        &[(
            "registered_agents",
            state.registered_count().to_string().as_str(),
        )],
    );
    eprintln!("[system_service] stopped");
    exit_code
}

fn quote_service_arg(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('"') || value.contains('\n') || value.contains('\r') {
        return Err("invalid characters in service command-line argument".into());
    }
    Ok(format!("\"{value}\""))
}

/// Build the ImagePath passed to `CreateServiceW` for the SCM service.
fn build_service_command_line(exe: &std::path::Path, opts: &Options) -> Result<String, String> {
    let mut parts = vec![
        quote_service_arg(&exe.to_string_lossy())?,
        "--service".to_string(),
    ];
    let (sids, sessions) = resolved_allow_lists(opts)?;
    for sid in &sids {
        if !is_valid_sid(sid) {
            return Err("malformed SID in allow-list".into());
        }
        parts.push("--allow-sid".into());
        parts.push(sid.clone());
    }
    for session in &sessions {
        parts.push("--allow-session".into());
        parts.push(session.to_string());
    }
    parts.push("--pipe-suffix".into());
    parts.push(opts.pipe_suffix.clone());
    if let Some(path) = &opts.audit_log {
        parts.push("--audit-log".into());
        parts.push(quote_service_arg(&path.to_string_lossy())?);
    }
    Ok(parts.join(" "))
}

fn query_scm_status(service: isize) -> Result<ServiceStatusProcess, u32> {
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
    let ok = unsafe {
        QueryServiceStatusEx(
            service,
            0,
            &mut status as *mut ServiceStatusProcess as *mut core::ffi::c_void,
            core::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(status)
    }
}

fn wait_scm_state(
    service: isize,
    target: u32,
    timeout_ms: u64,
) -> Result<ServiceStatusProcess, String> {
    let start = Instant::now();
    loop {
        let status = query_scm_status(service)
            .map_err(|code| format!("QueryServiceStatusEx failed (win32 error {code})"))?;
        if status.dwCurrentState == target {
            return Ok(status);
        }
        if start.elapsed().as_millis() as u64 > timeout_ms {
            return Err(format!(
                "timed out waiting for {} (last state={})",
                service_state_label(target),
                service_state_label(status.dwCurrentState)
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn open_scm(access: u32) -> Result<isize, String> {
    let scm = unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), access) };
    if scm == 0 {
        let code = unsafe { GetLastError() };
        Err(format!(
            "OpenSCManagerW failed (win32 error {code}){}",
            win_error_hint(code)
        ))
    } else {
        Ok(scm)
    }
}

fn open_deskomega_service(scm: isize, access: u32) -> Result<isize, (u32, String)> {
    let name_w = wide_null(SERVICE_NAME);
    let service = unsafe { OpenServiceW(scm, name_w.as_ptr(), access) };
    if service == 0 {
        let code = unsafe { GetLastError() };
        Err((
            code,
            format!(
                "OpenServiceW({SERVICE_NAME}) failed (win32 error {code}){}",
                win_error_hint(code)
            ),
        ))
    } else {
        Ok(service)
    }
}

fn stop_service_handle(service: isize) -> Result<(), String> {
    let status = query_scm_status(service)
        .map_err(|code| format!("QueryServiceStatusEx failed (win32 error {code})"))?;
    if status.dwCurrentState == win::SERVICE_STOPPED {
        return Ok(());
    }
    let mut raw = ServiceStatus {
        dwServiceType: win::SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: status.dwCurrentState,
        dwControlsAccepted: status.dwControlsAccepted,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let ok = unsafe { ControlService(service, win::SERVICE_CONTROL_STOP, &mut raw) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != win::ERROR_SERVICE_NOT_ACTIVE {
            return Err(format!(
                "ControlService(STOP) failed (win32 error {code}){}",
                win_error_hint(code)
            ));
        }
        return Ok(());
    }
    wait_scm_state(service, win::SERVICE_STOPPED, 20_000).map(|_| ())
}

fn start_service_handle(service: isize) -> Result<(), String> {
    let status = query_scm_status(service)
        .map_err(|code| format!("QueryServiceStatusEx failed (win32 error {code})"))?;
    if status.dwCurrentState == win::SERVICE_RUNNING {
        return Ok(());
    }
    if status.dwCurrentState != win::SERVICE_STOPPED {
        wait_scm_state(service, win::SERVICE_STOPPED, 20_000)?;
    }
    let ok = unsafe { StartServiceW(service, 0, core::ptr::null()) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != win::ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!(
                "StartServiceW failed (win32 error {code}){}",
                win_error_hint(code)
            ));
        }
    }
    wait_scm_state(service, win::SERVICE_RUNNING, 20_000).map(|_| ())
}

fn configure_service_handle(
    service: isize,
    startup_type: StartupType,
    recovery_policy: RecoveryPolicy,
) -> Result<(), String> {
    let changed = unsafe {
        ChangeServiceConfigW(
            service,
            win::SERVICE_NO_CHANGE,
            startup_type.scm_value(),
            win::SERVICE_NO_CHANGE,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    if changed == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "ChangeServiceConfigW startup type failed (win32 error {code}){}",
            win_error_hint(code)
        ));
    }

    let restart_actions = [
        ScAction {
            Type: win::SC_ACTION_RESTART,
            Delay: 5_000,
        },
        ScAction {
            Type: win::SC_ACTION_RESTART,
            Delay: 15_000,
        },
        ScAction {
            Type: win::SC_ACTION_RESTART,
            Delay: 60_000,
        },
    ];
    let failure = match recovery_policy {
        RecoveryPolicy::Restart => ServiceFailureActionsW {
            dwResetPeriod: 86_400,
            lpRebootMsg: core::ptr::null(),
            lpCommand: core::ptr::null(),
            cActions: restart_actions.len() as u32,
            lpsaActions: restart_actions.as_ptr(),
        },
        RecoveryPolicy::None => ServiceFailureActionsW {
            dwResetPeriod: 0,
            lpRebootMsg: core::ptr::null(),
            lpCommand: core::ptr::null(),
            cActions: 0,
            lpsaActions: core::ptr::null(),
        },
    };
    let configured = unsafe {
        ChangeServiceConfig2W(
            service,
            win::SERVICE_CONFIG_FAILURE_ACTIONS,
            &failure as *const ServiceFailureActionsW as *const core::ffi::c_void,
        )
    };
    if configured == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "ChangeServiceConfig2W failure recovery policy failed (win32 error {code}){}",
            win_error_hint(code)
        ));
    }
    let flag = ServiceFailureActionsFlag {
        fFailureActionsOnNonCrashFailures: i32::from(recovery_policy == RecoveryPolicy::Restart),
    };
    let configured = unsafe {
        ChangeServiceConfig2W(
            service,
            win::SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            &flag as *const ServiceFailureActionsFlag as *const core::ffi::c_void,
        )
    };
    if configured == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "ChangeServiceConfig2W non-crash recovery flag failed (win32 error {code}){}",
            win_error_hint(code)
        ));
    }
    Ok(())
}

fn install_scm_service(opts: &Options, audit: &AuditLog) -> Result<String, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot resolve current executable: {e}"))?;
    let bin = build_service_command_line(&exe, opts)?;
    let scm = match open_scm(win::SC_MANAGER_CONNECT | win::SC_MANAGER_CREATE_SERVICE) {
        Ok(scm) => scm,
        Err(e) => {
            audit.record("service.install_failed", &[("error", e.as_str())]);
            return Err(e);
        }
    };
    let name_w = wide_null(SERVICE_NAME);
    let display_w = wide_null(SERVICE_DISPLAY_NAME);
    let bin_w = wide_null(&bin);
    let service = unsafe {
        CreateServiceW(
            scm,
            name_w.as_ptr(),
            display_w.as_ptr(),
            win::SERVICE_ALL_ACCESS,
            win::SERVICE_WIN32_OWN_PROCESS,
            opts.startup_type.scm_value(),
            win::SERVICE_ERROR_NORMAL,
            bin_w.as_ptr(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    if service == 0 {
        let code = unsafe { GetLastError() };
        if code == win::ERROR_SERVICE_EXISTS {
            let existing = unsafe {
                OpenServiceW(
                    scm,
                    name_w.as_ptr(),
                    win::SERVICE_CHANGE_CONFIG | win::SERVICE_QUERY_STATUS,
                )
            };
            if existing != 0 {
                let update = unsafe {
                    ChangeServiceConfigW(
                        existing,
                        win::SERVICE_WIN32_OWN_PROCESS,
                        opts.startup_type.scm_value(),
                        win::SERVICE_ERROR_NORMAL,
                        bin_w.as_ptr(),
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null(),
                        display_w.as_ptr(),
                    )
                };
                let result = if update == 0 {
                    let update_code = unsafe { GetLastError() };
                    Err(format!(
                        "updating existing service failed (win32 error {update_code}){}",
                        win_error_hint(update_code)
                    ))
                } else {
                    configure_service_handle(existing, opts.startup_type, opts.recovery_policy)
                        .map(|()| format!("updated existing service {SERVICE_NAME}"))
                };
                unsafe {
                    CloseServiceHandle(existing);
                    CloseServiceHandle(scm);
                }
                match result {
                    Ok(summary) => {
                        audit.record(
                            "service.install_updated",
                            &[
                                ("service", SERVICE_NAME),
                                ("start_type", opts.startup_type.label()),
                                ("recovery", recovery_policy_label(opts.recovery_policy)),
                            ],
                        );
                        return Ok(summary);
                    }
                    Err(e) => {
                        audit.record(
                            "service.install_failed",
                            &[("error", e.as_str()), ("command", bin.as_str())],
                        );
                        return Err(e);
                    }
                }
            }
        }
        unsafe { CloseServiceHandle(scm) };
        audit.record(
            "service.install_failed",
            &[
                ("error", code.to_string().as_str()),
                ("command", bin.as_str()),
            ],
        );
        return Err(format!(
            "CreateServiceW({SERVICE_NAME}) failed (win32 error {code}){}",
            win_error_hint(code)
        ));
    }
    let desc_w = wide_null(SERVICE_DESCRIPTION);
    let desc = ServiceDescriptionW {
        lpDescription: desc_w.as_ptr(),
    };
    let desc_ok = unsafe {
        ChangeServiceConfig2W(
            service,
            win::SERVICE_CONFIG_DESCRIPTION,
            &desc as *const ServiceDescriptionW as *const core::ffi::c_void,
        )
    };
    let config_result = if desc_ok == 0 {
        let code = unsafe { GetLastError() };
        Err(format!(
            "setting service description failed (win32 error {code}){}",
            win_error_hint(code)
        ))
    } else {
        configure_service_handle(service, opts.startup_type, opts.recovery_policy)
    };
    if let Err(e) = config_result {
        unsafe {
            DeleteService(service);
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
        }
        audit.record(
            "service.install_failed",
            &[("error", e.as_str()), ("command", bin.as_str())],
        );
        return Err(e);
    }
    unsafe {
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
    }
    let summary = format!(
        "installed service name={SERVICE_NAME} start={} recovery={} command={bin}",
        opts.startup_type.label(),
        recovery_policy_label(opts.recovery_policy),
    );
    audit.record(
        "service.installed",
        &[
            ("service", SERVICE_NAME),
            ("start_type", "auto"),
            ("command", bin.as_str()),
        ],
    );
    Ok(summary)
}

fn manage_scm(mode: &Mode, opts: &Options, audit: &AuditLog) -> Result<String, String> {
    let scm = match open_scm(win::SC_MANAGER_CONNECT) {
        Ok(scm) => scm,
        Err(e) => {
            audit.record(
                "service.scm_operation_failed",
                &[
                    ("operation", format!("{mode:?}").as_str()),
                    ("error", e.as_str()),
                ],
            );
            return Err(e);
        }
    };
    let result = match mode {
        Mode::Install => {
            unsafe { CloseServiceHandle(scm) };
            return install_scm_service(opts, audit);
        }
        Mode::Configure => {
            let r = (|| {
                let service =
                    open_deskomega_service(scm, win::SERVICE_CHANGE_CONFIG).map_err(|(_, e)| e)?;
                let result =
                    configure_service_handle(service, opts.startup_type, opts.recovery_policy);
                unsafe { CloseServiceHandle(service) };
                result?;
                Ok(format!(
                    "configured {SERVICE_NAME} startup={} recovery={}",
                    opts.startup_type.label(),
                    recovery_policy_label(opts.recovery_policy),
                ))
            })();
            r
        }
        Mode::Start => {
            let r = (|| {
                let service =
                    open_deskomega_service(scm, win::SERVICE_START | win::SERVICE_QUERY_STATUS)
                        .map_err(|(_, e)| e)?;
                let r = start_service_handle(service);
                let status = query_scm_status(service).ok();
                unsafe { CloseServiceHandle(service) };
                r?;
                let status = status.ok_or_else(|| "status unavailable after start".to_string())?;
                Ok(format!(
                    "started {SERVICE_NAME} state={} pid={}",
                    service_state_label(status.dwCurrentState),
                    status.dwProcessId
                ))
            })();
            r
        }
        Mode::Stop => {
            let r = (|| {
                let service =
                    open_deskomega_service(scm, win::SERVICE_STOP | win::SERVICE_QUERY_STATUS)
                        .map_err(|(_, e)| e)?;
                let r = stop_service_handle(service);
                unsafe { CloseServiceHandle(service) };
                r?;
                Ok(format!("stopped {SERVICE_NAME} state=STOPPED"))
            })();
            r
        }
        Mode::Restart => {
            let r = (|| {
                let service = open_deskomega_service(
                    scm,
                    win::SERVICE_STOP | win::SERVICE_START | win::SERVICE_QUERY_STATUS,
                )
                .map_err(|(_, e)| e)?;
                let r = (|| {
                    stop_service_handle(service)?;
                    start_service_handle(service)?;
                    let status = query_scm_status(service).map_err(|code| {
                        format!("QueryServiceStatusEx failed (win32 error {code})")
                    })?;
                    Ok(format!(
                        "restarted {SERVICE_NAME} state={} pid={}",
                        service_state_label(status.dwCurrentState),
                        status.dwProcessId
                    ))
                })();
                unsafe { CloseServiceHandle(service) };
                r
            })();
            r
        }
        Mode::Uninstall => {
            let r = (|| {
                let service = match open_deskomega_service(
                    scm,
                    win::DELETE | win::SERVICE_STOP | win::SERVICE_QUERY_STATUS,
                ) {
                    Ok(s) => s,
                    Err((win::ERROR_SERVICE_DOES_NOT_EXIST, _)) => {
                        return Ok(format!("{SERVICE_NAME} is not installed"));
                    }
                    Err((_, e)) => return Err(e),
                };
                let stop = stop_service_handle(service);
                if let Err(e) = stop {
                    unsafe { CloseServiceHandle(service) };
                    return Err(e);
                }
                let ok = unsafe { DeleteService(service) };
                let code = if ok == 0 {
                    unsafe { GetLastError() }
                } else {
                    0
                };
                unsafe { CloseServiceHandle(service) };
                if ok == 0
                    && code != win::ERROR_SERVICE_MARKED_FOR_DELETE
                    && code != win::ERROR_SERVICE_DOES_NOT_EXIST
                {
                    return Err(format!(
                        "DeleteService({SERVICE_NAME}) failed (win32 error {code}){}",
                        win_error_hint(code)
                    ));
                }
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    let name_w = wide_null(SERVICE_NAME);
                    let probe =
                        unsafe { OpenServiceW(scm, name_w.as_ptr(), win::SERVICE_QUERY_STATUS) };
                    if probe == 0 {
                        let probe_code = unsafe { GetLastError() };
                        if probe_code == win::ERROR_SERVICE_DOES_NOT_EXIST {
                            break;
                        }
                    } else {
                        unsafe { CloseServiceHandle(probe) };
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "{SERVICE_NAME} is marked for deletion but still present (close handles/services using it and retry)"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Ok(format!("uninstalled {SERVICE_NAME}"))
            })();
            r
        }
        Mode::ScmStatus => {
            let r = (|| {
                let service =
                    open_deskomega_service(scm, win::SERVICE_QUERY_STATUS).map_err(|(_, e)| e)?;
                let status = query_scm_status(service)
                    .map_err(|code| format!("QueryServiceStatusEx failed (win32 error {code})"))?;
                unsafe { CloseServiceHandle(service) };
                Ok(format!(
                    "{SERVICE_NAME}: state={} pid={} checkpoint={} wait_hint_ms={} controls_accepted=0x{:02X}",
                    service_state_label(status.dwCurrentState),
                    status.dwProcessId,
                    status.dwCheckPoint,
                    status.dwWaitHint,
                    status.dwControlsAccepted
                ))
            })();
            r
        }
        _ => Err("not an SCM operation".into()),
    };
    unsafe { CloseServiceHandle(scm) };
    match &result {
        Ok(msg) => audit.record(
            "service.scm_operation",
            &[
                ("operation", format!("{mode:?}").as_str()),
                ("result", msg.as_str()),
            ],
        ),
        Err(err) => audit.record(
            "service.scm_operation_failed",
            &[
                ("operation", format!("{mode:?}").as_str()),
                ("error", err.as_str()),
            ],
        ),
    };
    result
}

fn set_svc_status_with(state: u32, exit_code: u32, checkpoint: u32, wait_hint: u32) {
    let handle = SVC_STATUS_HANDLE.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let mut status = ServiceStatus {
        dwServiceType: win::SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == win::SERVICE_RUNNING {
            win::SERVICE_ACCEPT_STOP | win::SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    SVC_STATE.store(state, Ordering::SeqCst);
    unsafe {
        SetServiceStatus(handle, &mut status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        win::SERVICE_CONTROL_STOP | win::SERVICE_CONTROL_SHUTDOWN => {
            set_svc_status_with(win::SERVICE_STOP_PENDING, 0, 1, 5_000);
            SVC_STOP.store(true, Ordering::SeqCst);
            win::NO_ERROR
        }
        win::SERVICE_CONTROL_INTERROGATE => {
            let state = SVC_STATE.load(Ordering::SeqCst);
            set_svc_status_with(state, 0, 0, 0);
            win::NO_ERROR
        }
        _ => win::ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn wake_service_worker(opts: &Options) {
    let Ok(name) = ipc::service_pipe_name(&opts.pipe_suffix) else {
        return;
    };
    // The local connection exists solely to release ConnectNamedPipe after
    // SCM has requested stop. The worker checks SVC_STOP before processing it.
    for _ in 0..20 {
        if PipeConnection::connect(&name, 100).is_ok() {
            return;
        }
        if SVC_STOP.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = wide_null(SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerExW(
        name_w.as_ptr(),
        Some(service_ctrl_handler),
        core::ptr::null_mut(),
    );
    if handle == 0 {
        return;
    }
    SVC_STATUS_HANDLE.store(handle, Ordering::SeqCst);
    SVC_STOP.store(false, Ordering::SeqCst);
    set_svc_status_with(win::SERVICE_START_PENDING, 0, 1, 10_000);
    let Some(opts) = SVC_OPTS.get() else {
        set_svc_status_with(win::SERVICE_STOPPED, 1, 0, 0);
        return;
    };
    let worker_opts = opts.clone();
    let worker = match std::thread::Builder::new()
        .name("deskomega-service-pipe".into())
        .spawn(move || run_foreground(&worker_opts, Some(&SVC_STOP)))
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[system_service] cannot spawn service worker: {e}");
            set_svc_status_with(win::SERVICE_STOPPED, 1, 0, 0);
            return;
        }
    };
    // The worker binds the pipe before entering its accept loop; give it a
    // brief moment and fail the service start if binding failed.
    std::thread::sleep(Duration::from_millis(300));
    if worker.is_finished() {
        eprintln!("[system_service] service worker exited during startup (pipe bind failed)");
        let _ = worker.join();
        set_svc_status_with(win::SERVICE_STOPPED, 1, 0, 0);
        return;
    }
    set_svc_status_with(win::SERVICE_RUNNING, 0, 0, 0);
    eprintln!(
        "[system_service] SCM service {SERVICE_NAME} running pid={}",
        std::process::id()
    );
    loop {
        if worker.is_finished() {
            eprintln!("[system_service] service worker exited unexpectedly");
            let code = worker.join().ok().unwrap_or(1).max(1);
            set_svc_status_with(win::SERVICE_STOPPED, code as u32, 0, 0);
            return;
        }
        if SVC_STOP.load(Ordering::SeqCst) {
            set_svc_status_with(win::SERVICE_STOP_PENDING, 0, 2, 5_000);
            // Wake the worker's blocking ConnectNamedPipe, allow its loop to
            // observe SVC_STOP, then join before reporting STOPPED.
            if let Some(opts) = SVC_OPTS.get() {
                wake_service_worker(opts);
            }
            for checkpoint in 3..=100 {
                if worker.is_finished() {
                    break;
                }
                set_svc_status_with(win::SERVICE_STOP_PENDING, 0, checkpoint, 1_000);
                std::thread::sleep(Duration::from_millis(100));
            }
            if worker.is_finished() {
                let code = worker.join().ok().unwrap_or(1);
                set_svc_status_with(win::SERVICE_STOPPED, code as u32, 0, 0);
            } else {
                eprintln!("[system_service] worker did not stop within 10 seconds");
                // Returning lets SCM terminate this process after its own
                // service timeout; report a failure rather than false success.
                set_svc_status_with(win::SERVICE_STOPPED, 1, 0, 0);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn run_under_scm(opts: Options) -> i32 {
    let _ = SVC_OPTS.set(opts);
    let mut name_w = wide_null(SERVICE_NAME);
    let table = [
        ServiceTableEntryW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        ServiceTableEntryW {
            lpServiceName: core::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        eprintln!(
            "[system_service] StartServiceCtrlDispatcherW failed (win32 error {code}); --service is only valid when launched by the Service Control Manager"
        );
        return 1;
    }
    0
}

fn run_scm_command(opts: &Options) -> i32 {
    let audit = match build_audit_log(opts) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[system_service] {e}");
            return 1;
        }
    };
    match manage_scm(&opts.mode, opts, &audit) {
        Ok(msg) => {
            println!("system_service: {msg}");
            0
        }
        Err(e) => {
            eprintln!("[system_service] SCM operation failed: {e}");
            1
        }
    }
}

fn print_help() {
    println!("DeskOmega system service (Session 0 service <-> user-session agent IPC)");
    println!("USAGE:");
    println!("  system_service [--allow-sid <S-1-...>]... [--allow-session <id>]...");
    println!("                 [--audit-log <path>] [--pipe-suffix <name>]");
    println!("                 Run the foreground ACL'd service pipe");
    println!("  system_service --status [--pipe-suffix <name>]");
    println!("                 Ping + describe the running service");
    println!("  system_service --agents [--pipe-suffix <name>]");
    println!("                 List agents registered with the service");
    println!("  system_service --sddl [--allow-sid <S-1-...>]...");
    println!("                 Print the resolved protected DACL SDDL");
    println!("  system_service --install [--allow-sid ...] [--allow-session ...]");
    println!("                 [--audit-log <path>] [--pipe-suffix <name>]");
    println!("                 Install DeskOmegaSystemService in the SCM (auto-start, recovery restarts)");
    println!("  system_service --uninstall | --start | --stop | --restart");
    println!("                 Manage the installed SCM service (requires Administrator)");
    println!("  system_service --configure [--startup-type auto|demand|disabled]");
    println!("                 [--recovery restart|none]");
    println!("                 Update startup and recovery policy (requires Administrator)");
    println!("  system_service --scm-status");
    println!("                 Query the SCM service state/pid (no pipe IPC)");
    println!("  system_service --service");
    println!("                 SCM entry point (invoked by the service control manager only)");
    println!("  system_service --help | --version");
    println!();
    println!("Defaults: machine-wide pipe \\\\.\\pipe\\deskomega-svc-service, protected DACL");
    println!("for SYSTEM + Administrators + current user, allow-list = current user SID +");
    println!("current session. Deployed as a Session 0 service, pass the interactive user's");
    println!("SID and session explicitly (e.g. --allow-sid S-1-5-21-... --allow-session 1).");
    println!("Audit lines are JSON on stderr and, with --audit-log, appended to a JSONL file.");
    println!("SCM notes: --install creates or updates the service ImagePath and configuration;");
    println!("default startup is auto and recovery is restart at 5s/15s/60s (reset 24h).");
    println!(
        "--configure changes startup/recovery without replacing the executable. SCM operations"
    );
    println!(
        "require an elevated Administrator token. The service runs in Session 0 as LocalSystem;"
    );
    println!("agents are still launched in interactive user sessions after logon.");
}

fn main() {
    let opts = match parse_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("system_service: {e}\n");
            print_help();
            std::process::exit(2);
        }
    };
    let code = match opts.mode {
        Mode::Serve => run_foreground(&opts, None),
        Mode::Service => run_under_scm(opts),
        Mode::Status => run_status(&opts),
        Mode::Agents => run_agents(&opts),
        Mode::Sddl => print_sddl(&opts),
        Mode::Install
        | Mode::Uninstall
        | Mode::Start
        | Mode::Stop
        | Mode::Restart
        | Mode::Configure
        | Mode::ScmStatus => run_scm_command(&opts),
        Mode::Help => {
            print_help();
            0
        }
        Mode::Version => {
            println!("system_service {}", env!("CARGO_PKG_VERSION"));
            0
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn cli_parses_modes_and_allow_lists() {
        let defaults = parse_args(args(&[])).unwrap();
        assert_eq!(defaults.mode, Mode::Serve);
        assert_eq!(defaults.pipe_suffix, "service");
        assert!(defaults.allow_sids.is_empty());

        let opts = parse_args(args(&[
            "--allow-sid",
            "s-1-5-21-1-2-3-1001",
            "--allow-session",
            "2",
            "--audit-log",
            "audit.jsonl",
            "--pipe-suffix",
            "svc-test",
        ]))
        .unwrap();
        assert_eq!(opts.allow_sids, vec!["S-1-5-21-1-2-3-1001"]);
        assert_eq!(opts.allow_sessions, vec![2]);
        assert_eq!(opts.audit_log, Some(PathBuf::from("audit.jsonl")));
        assert_eq!(opts.pipe_suffix, "svc-test");

        assert_eq!(parse_args(args(&["--status"])).unwrap().mode, Mode::Status);
        assert_eq!(parse_args(args(&["--agents"])).unwrap().mode, Mode::Agents);
        assert_eq!(parse_args(args(&["--sddl"])).unwrap().mode, Mode::Sddl);
        assert!(parse_args(args(&["--bogus"])).is_err());
        assert!(parse_args(args(&["--status", "--agents"])).is_err());
        assert!(parse_args(args(&["--allow-sid"])).is_err());
        assert!(parse_args(args(&["--allow-sid", "not-a-sid"])).is_err());
        assert!(parse_args(args(&["--allow-sid", "S-1-5-18)"])).is_err());
        assert!(parse_args(args(&["--allow-session", "abc"])).is_err());
        assert!(parse_args(args(&["--pipe-suffix", "bad/name"])).is_err());
    }

    #[test]
    fn allow_lists_always_include_current_user_and_session() {
        let opts = parse_args(args(&[
            "--allow-sid",
            "S-1-5-21-9-9-9-500",
            "--allow-session",
            "7",
        ]))
        .unwrap();
        let (sids, sessions) = resolved_allow_lists(&opts).unwrap();
        let current_sid = ipc::current_user_sid_string().unwrap();
        assert!(sids.contains(&current_sid));
        assert!(sids.contains(&"S-1-5-21-9-9-9-500".to_string()));
        assert!(sessions.contains(&ipc::current_session_id()));
        assert!(sessions.contains(&7));

        // The resulting SDDL is protected and contains every SID.
        let sddl = ipc::pipe_sddl_for(&sids).unwrap();
        assert!(sddl.starts_with("D:P("));
        assert!(sddl.contains(&current_sid));
        assert!(sddl.contains("S-1-5-21-9-9-9-500"));
        assert!(!sddl.contains("WD"));
    }
    #[test]
    fn cli_parses_scm_modes_and_rejects_conflicts() {
        assert_eq!(
            parse_args(args(&["--service"])).unwrap().mode,
            Mode::Service
        );
        assert_eq!(
            parse_args(args(&["--install"])).unwrap().mode,
            Mode::Install
        );
        assert_eq!(
            parse_args(args(&["--uninstall"])).unwrap().mode,
            Mode::Uninstall
        );
        assert_eq!(parse_args(args(&["--start"])).unwrap().mode, Mode::Start);
        assert_eq!(parse_args(args(&["--stop"])).unwrap().mode, Mode::Stop);
        assert_eq!(
            parse_args(args(&["--restart"])).unwrap().mode,
            Mode::Restart
        );
        assert_eq!(
            parse_args(args(&["--configure"])).unwrap().mode,
            Mode::Configure
        );
        assert_eq!(
            parse_args(args(&["--scm-status"])).unwrap().mode,
            Mode::ScmStatus
        );
        let config = parse_args(args(&[
            "--configure",
            "--startup-type",
            "disabled",
            "--recovery",
            "none",
        ]))
        .unwrap();
        assert_eq!(config.startup_type, StartupType::Disabled);
        assert_eq!(config.recovery_policy, RecoveryPolicy::None);
        let install = parse_args(args(&["--install", "--startup-type", "demand"])).unwrap();
        assert_eq!(install.startup_type, StartupType::Demand);
        assert_eq!(install.recovery_policy, RecoveryPolicy::Restart);
        assert!(parse_args(args(&["--configure", "--startup-type", "manual"])).is_err());
        assert!(parse_args(args(&["--stop", "--recovery", "none"])).is_err());
        assert!(parse_args(args(&["--install", "--start"])).is_err());
        assert!(parse_args(args(&["--service", "--status"])).is_err());
        assert!(parse_args(args(&["--service", "--pipe-suffix", "bad/name"])).is_err());
    }

    #[test]
    fn service_command_line_embeds_exe_options_and_quote_checks() {
        let opts = parse_args(args(&[
            "--install",
            "--allow-sid",
            "S-1-5-21-7-8-9-1001",
            "--allow-session",
            "3",
            "--audit-log",
            "C:\\ProgramData\\DeskOmega\\service.jsonl",
            "--pipe-suffix",
            "svc-a",
        ]))
        .unwrap();
        let line = build_service_command_line(
            std::path::Path::new("C:\\Program Files\\DeskOmega\\system_service.exe"),
            &opts,
        )
        .unwrap();
        assert!(line.starts_with("\"C:\\Program Files\\DeskOmega\\system_service.exe\" --service"));
        assert!(line.contains("--allow-sid S-1-5-21-7-8-9-1001"));
        assert!(line.contains("--allow-session 3"));
        assert!(line.contains("--allow-sid S-1-5-21-7-8-9-1001"));
        assert!(line.contains("--pipe-suffix svc-a"));
        assert!(line.contains("--audit-log \"C:\\ProgramData\\DeskOmega\\service.jsonl\""));
        // Current user's SID is also included explicitly for Session 0 use.
        let current = ipc::current_user_sid_string().unwrap();
        assert!(line.contains(&format!("--allow-sid {current}")));

        let mut bad = opts;
        bad.audit_log = Some(PathBuf::from("bad\"path"));
        assert!(build_service_command_line(std::path::Path::new("a.exe"), &bad).is_err());
    }
}
