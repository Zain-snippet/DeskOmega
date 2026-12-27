//! DeskOmega Phase 10 latency benchmarks.
//!
//! Measures real loopback QUIC request/response latency through the same
//! grant-gated `InputDispatcher` used by the agent, under three profiles:
//!
//! * `lan`   - direct loopback QUIC connection, no artificial delay.
//! * `wan`   - direct loopback QUIC connection with emulated one-way network
//!             delay in both directions (25 ms base + 0..=5 ms deterministic
//!             jitter agent-side before processing, and the same again
//!             client-side after reply), i.e. ~50-60 ms RTT. The measurement
//!             starts before the request and ends after the client-side
//!             post-reply delay (simulating the input -> photon commit point).
//! * `relay` - real `RelayHub`/`RelayClient` opaque relay forwarding over
//!             loopback QUIC, no artificial delay.
//!
//! The reported figures are "input-to-commit" proxy latencies (client submit
//! -> `InputDispatcher` grant check -> reply -> client commit). They do not
//! include physical display scanout/photon time, which requires a physical
//! two-machine camera measurement. Emulated WAN delay is synthetic because no
//! physical WAN link is available in this environment.
//!
//! A separate simulated media pipeline microbenchmark measures the CPU cost of
//! simulated capture -> simulated encode -> protocol fragmentation -> datagram
//! decoding -> reassembly per frame.

use capture::{CapturedFrame, FrameCapture, SimulatedCapture};
use encoder::{Codec, RawFrame, SimulatedEncoder, VideoEncoder};
use protocol::{
    decode_frame, decode_video_datagram, fragment_video_frame, Message,
};
use networking::VideoReassembler;
use quinn::Connection;
use security::{Permissions, SessionGrant};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const EPOCH: u64 = 1;
const GRANT_ISSUED_MS: u64 = 1_000;
const GRANT_EXPIRES_MS: u64 = u64::MAX / 2;

#[derive(Debug, Clone, Copy)]
struct Profile {
    name: &'static str,
    one_way_base_ms: u64,
    one_way_jitter_ms: u64,
}

const LAN: Profile = Profile {
    name: "lan",
    one_way_base_ms: 0,
    one_way_jitter_ms: 0,
};
const WAN: Profile = Profile {
    name: "wan",
    one_way_base_ms: 25,
    one_way_jitter_ms: 5,
};

#[derive(Debug, Clone)]
struct Stats {
    samples: usize,
    min_us: u64,
    p50_us: u64,
    p90_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
    mean_us: u64,
}

impl Stats {
    fn from_samples_us(mut samples: Vec<u64>) -> Self {
        assert!(!samples.is_empty(), "benchmark produced no samples");
        samples.sort_unstable();
        let len = samples.len();
        let sum: u128 = samples.iter().map(|v| *v as u128).sum();
        Self {
            samples: len,
            min_us: samples[0],
            p50_us: percentile_us(&samples, 50),
            p90_us: percentile_us(&samples, 90),
            p95_us: percentile_us(&samples, 95),
            p99_us: percentile_us(&samples, 99),
            max_us: samples[len - 1],
            mean_us: (sum / len as u128) as u64,
        }
    }

    fn print_row(&self, label: &str) {
        println!(
            "{:<34} {:>6} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>9.3}",
            label,
            self.samples,
            self.p50_us as f64 / 1000.0,
            self.p90_us as f64 / 1000.0,
            self.p95_us as f64 / 1000.0,
            self.p99_us as f64 / 1000.0,
            self.min_us as f64 / 1000.0,
            self.max_us as f64 / 1000.0,
            self.mean_us as f64 / 1000.0,
        );
    }
}

/// Nearest-rank percentile on an ascending-sorted slice.
fn percentile_us(sorted: &[u64], percentile: u32) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let p = percentile.clamp(1, 100) as usize;
    let rank = (p * sorted.len() + 99) / 100; // ceil(p/100 * n)
    sorted[(rank.max(1) - 1).min(sorted.len() - 1)]
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn keyboard_grant() -> SessionGrant {
    SessionGrant::issue(
        [0x42; 16],
        EPOCH,
        Permissions::from_bits(Permissions::KEYBOARD_INPUT),
        GRANT_ISSUED_MS,
        GRANT_EXPIRES_MS,
    )
    .expect("issue benchmark grant")
}

fn deterministic_jitter(seq: u64, jitter_ms: u64) -> u64 {
    if jitter_ms == 0 {
        return 0;
    }
    let mixed = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    mixed % (jitter_ms + 1)
}

async fn emulated_delay(profile: Profile, seq: u64) {
    let ms = profile.one_way_base_ms + deterministic_jitter(seq, profile.one_way_jitter_ms);
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

/// Server loop mirroring the agent's grant-gated input handling.
async fn serve_direct_connection(
    conn: Connection,
    grant: SessionGrant,
    profile: Profile,
) {
    let mut dispatcher = input::InputDispatcher::with_sink(input::testing::RecordingSink::default());
    loop {
        let Ok((mut send, _recv, epoch, msg)) = networking::accept_message(&conn).await else {
            break;
        };
        let seq = match &msg {
            Message::KeyEvent { seq, .. } => *seq,
            _ => 0,
        };
        emulated_delay(profile, seq).await;
        let reply = match dispatcher.handle_protocol_input(&grant, unix_ms(), epoch, &msg) {
            Ok(()) => Message::Heartbeat { seq: 0 },
            Err(e) => {
                eprintln!("[bench] server input rejected: {e}");
                Message::Goodbye { reason: 7 }
            }
        };
        if networking::write_frame_to_stream(&mut send, epoch, &reply)
            .await
            .is_err()
        {
            break;
        }
    }
    dispatcher.on_disconnect();
}

async fn spawn_direct_server_arc(
    profile: Profile,
) -> (
    Arc<networking::QuicServer>,
    SocketAddr,
    networking::CertPin,
    JoinHandle<()>,
) {
    let server = Arc::new(
        networking::QuicServer::bind("127.0.0.1:0".parse().unwrap())
            .expect("bind benchmark QUIC server"),
    );
    let addr = server.local_addr().expect("server local_addr");
    let pin = server.pin();
    let accept_server = server.clone();
    let grant = keyboard_grant();
    let task = tokio::spawn(async move {
        while let Some(conn) = accept_server.accept().await {
            let grant = grant.clone();
            tokio::spawn(async move {
                serve_direct_connection(conn, grant, profile).await;
            });
        }
    });
    (server, addr, pin, task)
}

async fn bench_direct(
    profile: Profile,
    warmup: usize,
    samples: usize,
) -> Result<Stats, String> {
    let (_server, addr, pin, task) = spawn_direct_server_arc(profile).await;
    let client = networking::QuicClient::bind_pinned(pin).map_err(|e| e.to_string())?;
    let conn = tokio::time::timeout(Duration::from_secs(10), client.connect(addr, "localhost"))
        .await
        .map_err(|_| "benchmark connect timed out".to_string())?
        .map_err(|e| format!("benchmark connect: {e}"))?;

    let mut latencies_us = Vec::with_capacity(samples);
    for i in 0..(warmup + samples) {
        let seq = (i + 1) as u64;
        let started = Instant::now();
        let (_epoch, reply) = tokio::time::timeout(
            Duration::from_secs(10),
            networking::request(
                &conn,
                EPOCH,
                &Message::KeyEvent {
                    seq,
                    scan_code: 0x1E,
                    key_down: false,
                },
            ),
        )
        .await
        .map_err(|_| format!("{} request timed out", profile.name))?
        .map_err(|e| format!("{} request failed: {e}", profile.name))?;
        match reply {
            Message::Heartbeat { .. } => {}
            other => {
                return Err(format!(
                    "{} unexpected reply type {}",
                    profile.name,
                    other.type_code()
                ))
            }
        }
        // Emulated agent/reply network leg + client render commit point.
        emulated_delay(profile, seq).await;
        let elapsed_us = started.elapsed().as_micros() as u64;
        if i >= warmup {
            latencies_us.push(elapsed_us);
        }
    }
    conn.close(quinn::VarInt::from_u32(0), b"bench-done");
    task.abort();
    Ok(Stats::from_samples_us(latencies_us))
}

async fn serve_relay_agent(relay: networking::RelayClient, grant: SessionGrant) {
    let mut dispatcher = input::InputDispatcher::with_sink(input::testing::RecordingSink::default());
    loop {
        let packet = match relay.recv_opaque().await {
            Ok(p) => p,
            Err(_) => break,
        };
        if packet.payload.is_empty() {
            continue;
        }
        let frame = match decode_frame(&packet.payload) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let reply = match dispatcher.handle_protocol_input(
            &grant,
            unix_ms(),
            frame.session_epoch,
            &frame.message,
        ) {
            Ok(()) => Message::Heartbeat { seq: 0 },
            Err(_) => Message::Goodbye { reason: 7 },
        };
        let bytes = match protocol::encode_frame(frame.session_epoch, &reply) {
            Ok(b) => b,
            Err(_) => break,
        };
        if relay.send_opaque(&bytes).await.is_err() {
            break;
        }
    }
    dispatcher.on_disconnect();
}

async fn spawn_relay_server() -> (
    Arc<networking::QuicServer>,
    Arc<networking::RelayHub>,
    SocketAddr,
    networking::CertPin,
    JoinHandle<()>,
) {
    let server = Arc::new(
        networking::QuicServer::bind("127.0.0.1:0".parse().unwrap())
            .expect("bind benchmark relay QUIC server"),
    );
    let addr = server.local_addr().expect("relay local_addr");
    let pin = server.pin();
    let hub = Arc::new(networking::RelayHub::new());
    let accept_server = server.clone();
    let accept_hub = hub.clone();
    let task = tokio::spawn(async move {
        while let Some(conn) = accept_server.accept().await {
            let hub = accept_hub.clone();
            tokio::spawn(async move {
                hub.serve_connection(conn).await;
            });
        }
    });
    (server, hub, addr, pin, task)
}

async fn bench_relay(warmup: usize, samples: usize) -> Result<Stats, String> {
    let (_server, hub, addr, pin, task) = spawn_relay_server().await;
    let tag = [0x5Au8; 16];
    let client = networking::RelayClient::connect(addr, "localhost", pin.clone(), tag)
        .await
        .map_err(|e| format!("relay client connect: {e}"))?;
    let agent = networking::RelayClient::connect(addr, "localhost", pin, tag)
        .await
        .map_err(|e| format!("relay agent connect: {e}"))?;
    let grant = keyboard_grant();
    let agent_task = tokio::spawn(serve_relay_agent(agent, grant));

    // Wait until both relay clients are registered in the hub before sending.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if hub.route_count(&tag).await >= 2 {
            break;
        }
        if Instant::now() > deadline {
            return Err("relay clients did not register in time".into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let mut latencies_us = Vec::with_capacity(samples);
    for i in 0..(warmup + samples) {
        let seq = (i + 1) as u64;
        let request_bytes = protocol::encode_frame(
            EPOCH,
            &Message::KeyEvent {
                seq,
                scan_code: 0x1E,
                key_down: false,
            },
        )
        .map_err(|e| format!("encode request: {e}"))?;
        let started = Instant::now();
        client
            .send_opaque(&request_bytes)
            .await
            .map_err(|e| format!("relay send: {e}"))?;
        let reply_packet = tokio::time::timeout(Duration::from_secs(10), client.recv_opaque())
            .await
            .map_err(|_| "relay recv timed out".to_string())?
            .map_err(|e| format!("relay recv: {e}"))?;
        let elapsed_us = started.elapsed().as_micros() as u64;
        let frame = decode_frame(&reply_packet.payload)
            .map_err(|e| format!("relay reply decode: {e}"))?;
        match frame.message {
            Message::Heartbeat { .. } => {}
            other => {
                return Err(format!(
                    "relay unexpected reply type {}",
                    other.type_code()
                ))
            }
        }
        if i >= warmup {
            latencies_us.push(elapsed_us);
        }
    }
    let stats = Stats::from_samples_us(latencies_us);
    client.connection().close(quinn::VarInt::from_u32(0), b"bench-done");
    agent_task.abort();
    task.abort();
    Ok(stats)
}

/// Simulated capture -> simulated encode -> protocol fragmentation -> datagram
/// decode -> reassembly latency (no real codec/display hardware involved).
fn bench_simulated_media_pipeline(warmup: usize, samples: usize) -> Result<Stats, String> {
    let mut capture = SimulatedCapture::new(640, 360);
    let mut encoder = SimulatedEncoder::new(Codec::H264);
    let mut reassembler = VideoReassembler::new();
    let mut latencies_us = Vec::with_capacity(samples);

    for i in 0..(warmup + samples) {
        let started = Instant::now();
        let captured: CapturedFrame = capture
            .acquire_frame(0)
            .map_err(|e| format!("simulated capture: {e}"))?;
        let raw = RawFrame::bgra8(
            captured.width,
            captured.height,
            captured.timestamp_us,
            captured.pixels,
        );
        let encoded = encoder
            .encode(&raw, i == 0)
            .map_err(|e| format!("simulated encode: {e}"))?;
        let datagrams = fragment_video_frame(
            EPOCH,
            encoded.frame_id,
            encoded.frame_id.saturating_sub(1),
            encoded.is_keyframe,
            encoded.timestamp_us,
            &encoded.data,
        )
        .map_err(|e| format!("fragment: {e}"))?;
        let mut completed = None;
        for dg in &datagrams {
            let v = decode_video_datagram(dg).map_err(|e| format!("decode dg: {e}"))?;
            if let Some(frame) = reassembler
                .push(v.header, &v.payload)
                .map_err(|e| format!("reassemble: {e}"))?
            {
                completed = Some(frame);
            }
        }
        let elapsed_us = started.elapsed().as_micros() as u64;
        if completed.is_none() {
            return Err("simulated media pipeline did not complete a frame".into());
        }
        if i >= warmup {
            latencies_us.push(elapsed_us);
        }
    }
    Ok(Stats::from_samples_us(latencies_us))
}

fn parse_args() -> Result<(usize, usize), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut samples = 200usize;
    let mut warmup = 20usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--samples" => {
                i += 1;
                let value = args.get(i).ok_or("--samples requires a count")?;
                samples = value
                    .parse()
                    .map_err(|e| format!("invalid --samples '{value}': {e}"))?;
            }
            "--warmup" => {
                i += 1;
                let value = args.get(i).ok_or("--warmup requires a count")?;
                warmup = value
                    .parse()
                    .map_err(|e| format!("invalid --warmup '{value}': {e}"))?;
            }
            "--help" | "-h" => {
                println!("DeskOmega Phase 10 latency benchmark");
                println!("USAGE: deskomega-bench [--warmup N] [--samples N]");
                println!("  LAN direct loopback QUIC, WAN emulated (25ms + 0..5ms jitter one-way),");
                println!("  relay via real RelayHub loopback, plus simulated media pipeline.");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    if samples == 0 {
        return Err("--samples must be >= 1".into());
    }
    Ok((warmup, samples))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let (warmup, samples) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("deskomega-bench: {e}");
            std::process::exit(2);
        }
    };
    println!(
        "DeskOmega Phase 10 benchmarks (warmup={warmup}, samples={samples}, loopback unless emulated)"
    );
    println!(
        "{:<34} {:>6} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "profile", "n", "p50_ms", "p90_ms", "p95_ms", "p99_ms", "min_ms", "max_ms", "mean_ms"
    );

    let mut failures = 0usize;
    match bench_direct(LAN, warmup, samples).await {
        Ok(stats) => stats.print_row("lan (direct QUIC loopback)"),
        Err(e) => {
            failures += 1;
            eprintln!("[bench] lan failed: {e}");
        }
    }
    match bench_direct(WAN, warmup, samples).await {
        Ok(stats) => stats.print_row("wan (emulated 50-60ms RTT)"),
        Err(e) => {
            failures += 1;
            eprintln!("[bench] wan failed: {e}");
        }
    }
    match bench_relay(warmup, samples).await {
        Ok(stats) => stats.print_row("relay (RelayHub QUIC loopback)"),
        Err(e) => {
            failures += 1;
            eprintln!("[bench] relay failed: {e}");
        }
    }
    match bench_simulated_media_pipeline(warmup, samples) {
        Ok(stats) => stats.print_row("sim media pipeline (640x360)"),
        Err(e) => {
            failures += 1;
            eprintln!("[bench] simulated media failed: {e}");
        }
    }
    if failures > 0 {
        eprintln!("[bench] {failures} benchmark(s) failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_nearest_rank_edge_cases() {
        let values = [10u64, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(percentile_us(&values, 50), 50);
        assert_eq!(percentile_us(&values, 90), 90);
        assert_eq!(percentile_us(&values, 95), 100);
        assert_eq!(percentile_us(&values, 99), 100);
        assert_eq!(percentile_us(&values, 1), 10);
        assert_eq!(percentile_us(&values, 100), 100);
        assert_eq!(percentile_us(&[], 50), 0);
        assert_eq!(percentile_us(&[7], 99), 7);
        let stats = Stats::from_samples_us(vec![5, 1, 4, 2, 3]);
        assert_eq!(stats.samples, 5);
        assert_eq!(stats.min_us, 1);
        assert_eq!(stats.max_us, 5);
        assert_eq!(stats.p50_us, 3);
        assert_eq!(stats.mean_us, 3);
    }

    #[test]
    fn jitter_is_bounded_and_deterministic() {
        assert_eq!(deterministic_jitter(99, 0), 0);
        for seq in 0..1000u64 {
            let j = deterministic_jitter(seq, 5);
            assert!(j <= 5);
            assert_eq!(j, deterministic_jitter(seq, 5));
        }
    }

    #[test]
    fn keyboard_grant_is_valid_at_current_time() {
        let g = keyboard_grant();
        assert!(g.has_permission(security::Capability::KeyboardInput));
        assert!(g.is_valid(unix_ms()));
    }
}
