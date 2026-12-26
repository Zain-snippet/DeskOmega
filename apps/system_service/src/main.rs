//! DeskOmega service skeleton.
//!
//! This is a **foreground user-mode skeleton** that demonstrates the ACL'd
//! control pipe and a status probe. It does not register itself with the
//! Windows Service Control Manager (`CreateServiceW` requires elevation and a
//! service host binary); that wiring is intentionally left as a skeleton so
//! no privileged installation happens implicitly.
//!
//! * `system_service`          run the foreground control pipe (`ping`, `status`, `stop`)
//! * `system_service --status` connect to the control pipe, send `ping`, print reply
//! * `system_service --sddl`   print the resolved protected pipe DACL SDDL
//! * `system_service --help` / `--version`

use ipc::{PipeConnection, PipeServer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn control_pipe_name() -> Result<String, ipc::IpcError> {
    ipc::session_pipe_name("control")
}

fn probe_status() -> i32 {
    let name = match control_pipe_name() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[system_service] cannot resolve pipe name: {e}");
            return 1;
        }
    };
    let mut conn = match PipeConnection::connect(&name, 500) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[system_service] status: control pipe {name} not reachable: {e}");
            return 1;
        }
    };
    if let Err(e) = conn.write_message(b"ping") {
        eprintln!("[system_service] status: write failed: {e}");
        return 1;
    }
    match conn.read_message() {
        Ok(reply) if reply == b"pong" => {
            println!("[system_service] status: OK (pong from {name})");
            0
        }
        Ok(reply) => {
            eprintln!(
                "[system_service] status: unexpected reply {:?}",
                String::from_utf8_lossy(&reply)
            );
            1
        }
        Err(e) => {
            eprintln!("[system_service] status: read failed: {e}");
            1
        }
    }
}

fn print_sddl() -> i32 {
    match ipc::pipe_sddl() {
        Ok(sddl) => {
            println!("{sddl}");
            0
        }
        Err(e) => {
            eprintln!("[system_service] SDDL resolution failed: {e}");
            1
        }
    }
}

fn run_foreground() -> i32 {
    let _ = telemetry::init_tracing("info");
    let name = match control_pipe_name() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[system_service] cannot resolve pipe name: {e}");
            return 1;
        }
    };
    let server = match PipeServer::bind(&name) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "[system_service] cannot bind control pipe {name}: {e}\n\
                 (is the agent already running? both use the session control pipe)"
            );
            return 1;
        }
    };
    eprintln!("[system_service] foreground skeleton listening on {name}");
    eprintln!("[system_service] protected DACL: {}", server.sddl());
    eprintln!("[system_service] NOTE: SCM registration is not performed (elevation required, skeleton only)");
    eprintln!("[system_service] commands over pipe: ping | status | stop");

    let stop = Arc::new(AtomicBool::new(false));
    while !stop.load(Ordering::Relaxed) {
        let mut conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[system_service] accept error: {e}");
                break;
            }
        };
        loop {
            let req = match conn.read_message() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[system_service] client disconnected: {e}");
                    break;
                }
            };
            let text = String::from_utf8_lossy(&req);
            let (reply, should_stop): (Vec<u8>, bool) = match text.trim() {
                "ping" => (b"pong".to_vec(), false),
                "status" => (b"system_service: running".to_vec(), false),
                "stop" => (b"stopping".to_vec(), true),
                other => (format!("unknown command: {other}").into_bytes(), false),
            };
            if let Err(e) = conn.write_message(&reply) {
                eprintln!("[system_service] write failed: {e}");
                break;
            }
            if should_stop {
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
    }
    eprintln!("[system_service] stopped");
    0
}

fn print_help() {
    println!("DeskOmega system service skeleton (user-mode, foreground only)");
    println!("USAGE:");
    println!("  system_service            Run the ACL'd control pipe in the foreground");
    println!("  system_service --status   Send ping to the running control pipe");
    println!("  system_service --sddl     Print the protected control-pipe DACL SDDL");
    println!("  system_service --help     Show this help");
    println!("  system_service --version  Show version");
}

fn main() {
    let code = match std::env::args().nth(1).as_deref() {
        None => run_foreground(),
        Some("--status") => probe_status(),
        Some("--sddl") => print_sddl(),
        Some("--help") | Some("-h") => {
            print_help();
            0
        }
        Some("--version") | Some("-V") => {
            println!("system_service {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some(other) => {
            eprintln!("system_service: unknown argument '{other}'\n");
            print_help();
            2
        }
    };
    std::process::exit(code);
}
