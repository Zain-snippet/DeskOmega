//! DeskOmega opaque QUIC relay server.
//!
//! Forwards bounded, encrypted-at-the-endpoints payloads verbatim between
//! clients sharing a 16-byte session tag. The relay only parses the small
//! `RelayPacket` framing (`payload_len`, `session_tag`, `payload`) and never
//! decrypts or interprets `payload`.
//!
//! Run: `relay_server --listen 0.0.0.0:4434`

use networking::{QuicServer, RelayHub};
use std::net::SocketAddr;
use std::sync::Arc;

fn print_help() {
    println!("DeskOmega opaque QUIC relay server");
    println!("USAGE:");
    println!("  relay_server [--listen <ip:port>]");
    println!("  relay_server --help");
    println!("  relay_server --version");
    println!();
    println!("Default listen address: 0.0.0.0:4434");
    println!("Uses a dev self-signed QUIC certificate; production deployments must pin certificates.");
}

#[tokio::main]
async fn main() {
    let _ = telemetry::init_tracing("info");
    let mut listen: SocketAddr = "0.0.0.0:4434".parse().expect("valid default");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("relay_server: --listen requires an address");
                    std::process::exit(2);
                };
                listen = match value.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("relay_server: invalid address '{value}': {e}");
                        std::process::exit(2);
                    }
                };
            }
            "--help" | "-h" => {
                print_help();
                return;
            }
            "--version" | "-V" => {
                println!("relay_server {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("relay_server: unknown argument '{other}'\n");
                print_help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    // Dry-run style configuration guard: reject non-loopback binds only when
    // explicitly opted out would be a deployment policy, so we accept any
    // valid address but log it clearly.
    let server = match QuicServer::bind(listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("relay_server: failed to bind {listen}: {e}");
            std::process::exit(1);
        }
    };
    let local = server.local_addr().unwrap_or(listen);
    eprintln!("[relay_server] listening on {local} (QUIC dev cert, opaque forwarding)");
    eprintln!("[relay_server] payloads are never parsed or decrypted; framing cap is 64 KiB");

    let hub = Arc::new(RelayHub::new());
    loop {
        let Some(conn) = server.accept().await else {
            eprintln!("[relay_server] QUIC endpoint closed");
            break;
        };
        eprintln!(
            "[relay_server] connection from {}",
            conn.remote_address()
        );
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.serve_connection(conn).await;
        });
    }
}
