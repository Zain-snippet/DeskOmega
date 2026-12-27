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
use std::time::{SystemTime, UNIX_EPOCH};
use telemetry::audit::AuditLog;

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
}

#[derive(Debug, Clone)]
struct Options {
    mode: Mode,
    allow_sids: Vec<String>,
    allow_sessions: Vec<u32>,
    audit_log: Option<PathBuf>,
    pipe_suffix: String,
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
    let mut conn = PipeConnection::connect(pipe_name, 1500).map_err(|e| {
        format!("service pipe {pipe_name} not reachable: {e}")
    })?;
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
        return Err(format!("service rejected request: {} ({detail})", resp.status.as_str()));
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
            audit.record("ipc.peer_identity_failed", &[("error", e.to_string().as_str())]);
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
            let _ = wire::send_response(conn, WireStatus::BadRequest, req.request_id, body.as_bytes());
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

fn run_foreground(opts: &Options) -> i32 {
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
    eprintln!("[system_service] NOTE: SCM registration is not performed (foreground mode; elevation required for service install)");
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

    let mut state = ServiceState::new(env!("CARGO_PKG_VERSION"), ipc::current_session_id(), unix_ms());
    loop {
        let mut conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[system_service] accept error: {e}");
                break;
            }
        };
        handle_client(&mut conn, &mut state, &policy, &audit);
    }
    audit.record("service.stop", &[("registered_agents", state.registered_count().to_string().as_str())]);
    eprintln!("[system_service] stopped");
    0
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
    println!("  system_service --help | --version");
    println!();
    println!("Defaults: machine-wide pipe \\\\.\\pipe\\deskomega-svc-service, protected DACL");
    println!("for SYSTEM + Administrators + current user, allow-list = current user SID +");
    println!("current session. Deployed as a Session 0 service, pass the interactive user's");
    println!("SID and session explicitly (e.g. --allow-sid S-1-5-21-... --allow-session 1).");
    println!("Audit lines are JSON on stderr and, with --audit-log, appended to a JSONL file.");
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
        Mode::Serve => run_foreground(&opts),
        Mode::Status => run_status(&opts),
        Mode::Agents => run_agents(&opts),
        Mode::Sddl => print_sddl(&opts),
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
}
