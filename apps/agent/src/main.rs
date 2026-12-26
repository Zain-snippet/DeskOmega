//! DeskOmega agent (receiving endpoint).
//!
//! * `agent --probe` prints hardware/runtime probe results and exits.
//! * `agent [--listen 127.0.0.1:4433] [--allow-input] [--no-control-pipe]`
//!   listens for QUIC connections and serves:
//!     - `Hello` -> `HelloAck`
//!     - `SessionGrant` -> validated via `security::SessionGrant::new`, acknowledged
//!       with `PermissionUpdate`
//!     - `Heartbeat` -> echoed
//!     - input messages (`KeyEvent`, `MouseMove`, `MouseButton`, `MouseWheel`,
//!       `InputReset`) -> **every action** goes through `SessionGrant::require`
//!       inside `InputDispatcher` before the sink is invoked
//!     - anything else -> denied with `Goodbye { reason }`
//!   By default the input sink is a dry-run logger. Pass `--allow-input` to use
//!   the real Win32 `SendInput` sink (still fully grant-gated).
//! * An ACL'd session-scoped control pipe (`\\.\pipe\deskomega-<session>-control`,
//!   DACL: SYSTEM + Administrators + current user only) answers `ping` -> `pong`
//!   and `status` -> `agent: ok`.

use capture::{probe_dxgi, enumerate_monitors};
use input::{InputDispatcher, InputError, InputSink, Win32InputSink};
use networking::QuicServer;
use protocol::{Message, PROTOCOL_VERSION};
use security::{SecurityError, SessionGrant};
use std::net::SocketAddr;

const GOODBYE_NO_GRANT: u16 = 1;
const GOODBYE_BAD_GRANT: u16 = 2;
const GOODBYE_PERMISSION: u16 = 3;
const GOODBYE_GRANT_INVALID: u16 = 4;
const GOODBYE_EPOCH: u16 = 5;
const GOODBYE_STALE_SEQ: u16 = 6;
const GOODBYE_UNSUPPORTED: u16 = 7;

/// Input sink that logs by default or forwards to real Win32 `SendInput` when
/// the operator explicitly opted in with `--allow-input`.
enum AgentSink {
    DryRun,
    Live(Win32InputSink),
}

impl AgentSink {
    fn new(live: bool) -> Self {
        if live {
            AgentSink::Live(Win32InputSink)
        } else {
            AgentSink::DryRun
        }
    }
}

impl InputSink for AgentSink {
    fn key_scan(&mut self, scan_code: u16, key_down: bool) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!(
                    "[agent] authorized key input scan=0x{scan_code:02X} down={key_down} (dry-run)"
                );
                Ok(())
            }
            AgentSink::Live(sink) => sink.key_scan(scan_code, key_down),
        }
    }

    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse move x={x} y={y} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => sink.mouse_move_absolute(x, y),
        }
    }

    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse button={button} down={down} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => sink.mouse_button(button, down),
        }
    }

    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse wheel delta_y={delta_y} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => sink.mouse_wheel(delta_y),
        }
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pure-ish per-frame state machine (kept separate so it is easy to reason
/// about and test). Returns the reply and whether the connection should close.
fn process_frame(
    epoch: u64,
    msg: Message,
    grant: &mut Option<SessionGrant>,
    dispatcher: &mut InputDispatcher<AgentSink>,
) -> (Message, bool) {
    let now_ms = unix_ms();
    match msg {
        Message::Hello {
            device_id,
            versions,
        } => {
            eprintln!(
                "[agent] Hello from device_id={device_id} versions={versions:?} (local protocol v{PROTOCOL_VERSION})"
            );
            let accepted = !device_id.is_empty();
            (Message::HelloAck { accepted }, !accepted)
        }
        Message::SessionGrant(payload) => match SessionGrant::new(payload) {
            Ok(g) => {
                eprintln!(
                    "[agent] SessionGrant accepted: permissions=0x{:02X} epoch={} valid={}..{}ms",
                    g.permissions().bits(),
                    g.session_epoch(),
                    g.issued_at_ms(),
                    g.expires_at_ms()
                );
                let reply = Message::PermissionUpdate {
                    permissions: g.permissions(),
                    expires_at_ms: g.expires_at_ms(),
                };
                *grant = Some(g);
                (reply, false)
            }
            Err(e) => {
                eprintln!("[agent] SessionGrant rejected: {e}");
                (
                    Message::Goodbye {
                        reason: GOODBYE_BAD_GRANT,
                    },
                    true,
                )
            }
        },
        Message::Heartbeat { seq } => (Message::Heartbeat { seq }, false),
        Message::Goodbye { reason } => {
            eprintln!("[agent] peer Goodbye reason={reason}");
            (Message::Goodbye { reason: 0 }, true)
        }
        other => {
            let Some(g) = grant.as_ref() else {
                eprintln!(
                    "[agent] rejected message type {} without a SessionGrant",
                    other.type_code()
                );
                return (
                    Message::Goodbye {
                        reason: GOODBYE_NO_GRANT,
                    },
                    true,
                );
            };
            match dispatcher.handle_protocol_input(g, now_ms, epoch, &other) {
                Ok(()) => (Message::Heartbeat { seq: 0 }, false),
                Err(e) => {
                    eprintln!("[agent] input rejected (type {}): {e}", other.type_code());
                    let reason = match e {
                        InputError::Security(SecurityError::PermissionDenied(_)) => {
                            GOODBYE_PERMISSION
                        }
                        InputError::Security(
                            SecurityError::GrantExpired { .. }
                            | SecurityError::GrantNotYetValid { .. }
                            | SecurityError::InvalidGrant(_)
                            | SecurityError::Crypto(_),
                        ) => GOODBYE_GRANT_INVALID,
                        InputError::Security(SecurityError::EpochMismatch { .. })
                        | InputError::EpochMismatch { .. } => GOODBYE_EPOCH,
                        InputError::StaleSequence { .. } => GOODBYE_STALE_SEQ,
                        InputError::UnsupportedMessage(_) => GOODBYE_UNSUPPORTED,
                        InputError::SendFailed(_) | InputError::Sink(_) => GOODBYE_UNSUPPORTED,
                    };
                    (Message::Goodbye { reason }, true)
                }
            }
        }
    }
}

async fn handle_connection(conn: quinn::Connection, allow_input: bool) {
    eprintln!("[agent] QUIC connection from {}", conn.remote_address());
    let mut dispatcher = InputDispatcher::with_sink(AgentSink::new(allow_input));
    let mut grant: Option<SessionGrant> = None;

    loop {
        let (mut send, _recv, epoch, msg) = match networking::accept_message(&conn).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[agent] connection stream ended: {e}");
                break;
            }
        };
        let (reply, close) = process_frame(epoch, msg, &mut grant, &mut dispatcher);
        let write_result = if close {
            networking::write_frame_and_wait(&mut send, epoch, &reply).await
        } else {
            networking::write_frame_to_stream(&mut send, epoch, &reply).await
        };
        if let Err(e) = write_result {
            eprintln!("[agent] failed to write reply: {e}");
            break;
        }
        if close {
            break;
        }
    }

    // Safety: release any keys held under the authorized session.
    dispatcher.on_disconnect();
    eprintln!(
        "[agent] connection from {} closed",
        conn.remote_address()
    );
}

fn print_probe() {
    let build = overlay_win32::current_os_build();
    let wda = overlay_win32::check_wda_supported();
    println!(
        "[agent] probe OS build={build:?} WDA_EXCLUDEFROMCAPTURE_supported={wda} (min build {})",
        overlay_win32::OS_BUILD_WDA_EXCLUDEFROMCAPTURE
    );

    let monitors = enumerate_monitors();
    let mon_summary: Vec<String> = monitors
        .iter()
        .map(|m| {
            format!(
                "{} {}x{} @({},{}) primary={}",
                m.device_name,
                m.rect.width(),
                m.rect.height(),
                m.rect.left,
                m.rect.top,
                m.primary
            )
        })
        .collect();
    println!(
        "[agent] probe monitors count={} [{}]",
        monitors.len(),
        mon_summary.join("; ")
    );

    let dxgi = probe_dxgi();
    println!(
        "[agent] probe DXGI factory_available={} adapters={:?} outputs={:?} desktop_duplication_supported={} note={:?}",
        dxgi.dxgi_factory_available,
        dxgi.adapters,
        dxgi.outputs,
        dxgi.desktop_duplication_supported,
        dxgi.note
    );

    let mft = encoder::probe_mft_runtime();
    println!("[agent] probe MediaFoundation MFStartup_ok={mft}");
    for probe in encoder::probe_mft_codecs() {
        println!(
            "[agent] probe MFT encoders codec={} hardware={:?} software={:?}",
            probe.codec.as_str(),
            probe.hardware_mfts,
            probe.software_mfts
        );
    }

    match capture::DxgiCapture::new() {
        Ok(mut cap) => {
            use capture::FrameCapture;
            println!(
                "[agent] probe DxgiCapture constructed: {} monitor(s)",
                cap.monitors().len()
            );
            match cap.acquire_frame(250) {
                Ok(frame) => println!(
                    "[agent] probe live capture frame {}x{} stride={} pixels={} gpu_backed={}",
                    frame.width,
                    frame.height,
                    frame.stride,
                    frame.pixels.len(),
                    frame.gpu_backed
                ),
                Err(e) => println!("[agent] probe live capture unavailable: {e}"),
            }
        }
        Err(e) => println!("[agent] probe DxgiCapture unavailable: {e}"),
    }

    match encoder::MftEncoder::select_best() {
        Ok(enc) => {
            use encoder::VideoEncoder;
            println!(
                "[agent] probe MftEncoder selected codec={} name='{}' hardware={} async={} force_keyframe={}",
                enc.codec().as_str(),
                enc.mft_name(),
                enc.is_hardware(),
                enc.is_async(),
                enc.force_keyframe_supported()
            );
        }
        Err(e) => println!("[agent] probe MftEncoder unavailable: {e}"),
    }
}

fn spawn_control_pipe() -> Result<std::thread::JoinHandle<()>, String> {
    let name = ipc::session_pipe_name("control").map_err(|e| e.to_string())?;
    let server = ipc::PipeServer::bind(&name).map_err(|e| e.to_string())?;
    eprintln!("[agent] ACL'd control pipe listening: {name}");
    eprintln!("[agent] control pipe requested SDDL: {}", server.sddl());
    Ok(std::thread::spawn(move || loop {
        let mut conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[agent] control pipe accept error: {e}");
                break;
            }
        };
        loop {
            let req = match conn.read_message() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[agent] control pipe connection ended: {e}");
                    break;
                }
            };
            let text = String::from_utf8_lossy(&req);
            let response: Vec<u8> = match text.trim() {
                "ping" => b"pong".to_vec(),
                "status" => b"agent: ok".to_vec(),
                other => format!("unknown command: {other}").into_bytes(),
            };
            if let Err(e) = conn.write_message(&response) {
                eprintln!("[agent] control pipe write error: {e}");
                break;
            }
        }
    }))
}

struct Config {
    probe_only: bool,
    listen: SocketAddr,
    allow_input: bool,
    control_pipe: bool,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        probe_only: false,
        listen: "127.0.0.1:4433".parse().unwrap(),
        allow_input: false,
        control_pipe: true,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--probe" => cfg.probe_only = true,
            "--allow-input" => cfg.allow_input = true,
            "--no-control-pipe" => cfg.control_pipe = false,
            "--listen" => {
                i += 1;
                let value = args.get(i).ok_or("--listen requires an address")?;
                cfg.listen = value
                    .parse()
                    .map_err(|e| format!("invalid --listen address '{value}': {e}"))?;
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("agent {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    Ok(cfg)
}

fn print_help() {
    println!("DeskOmega agent");
    println!("USAGE:");
    println!("  agent [--listen <ip:port>] [--allow-input] [--no-control-pipe]");
    println!("  agent --probe      Print hardware/runtime probes and exit");
    println!("  agent --help       Show this help");
    println!("  agent --version    Show version");
    println!();
    println!("Defaults: --listen 127.0.0.1:4433, input sink is a dry-run logger.");
    println!("Pass --allow-input to route authorized input to Win32 SendInput.");
}

#[tokio::main]
async fn main() {
    let _ = telemetry::init_tracing("info");
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent: {e}\n");
            print_help();
            std::process::exit(2);
        }
    };

    if cfg.probe_only {
        print_probe();
        return;
    }

    // Print probes at startup for diagnostics.
    print_probe();

    let server = match QuicServer::bind(cfg.listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("agent: failed to bind QUIC listener on {}: {e}", cfg.listen);
            std::process::exit(1);
        }
    };
    let local = server.local_addr().unwrap_or(cfg.listen);
    eprintln!("[agent] QUIC listening on {local} (dev self-signed cert)");
    eprintln!(
        "[agent] input sink: {}",
        if cfg.allow_input {
            "LIVE Win32 SendInput (grant-gated)"
        } else {
            "dry-run logger (pass --allow-input for live SendInput)"
        }
    );

    let _pipe_guard = if cfg.control_pipe {
        match spawn_control_pipe() {
            Ok(handle) => Some(handle),
            Err(e) => {
                eprintln!("[agent] warning: control pipe unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    loop {
        let Some(conn) = server.accept().await else {
            eprintln!("[agent] QUIC endpoint closed");
            break;
        };
        let allow = cfg.allow_input;
        tokio::spawn(async move {
            handle_connection(conn, allow).await;
        });
    }
}
