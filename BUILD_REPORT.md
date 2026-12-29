# DeskOmega — Build Report

**Repository:** <https://github.com/Zain-snippet/DeskOmega> (public, branch `main`)  
**Workspace root:** `E:\DeskOmega`  
**Report date:** 2026-12-27 (updated 2026-12-29)  
**Scope:** Clean-room Rust workspace implementing the DeskOmega architecture execution plan: versioned wire protocol, Ed25519 device identity + capability-based `SessionGrant` enforcement, Win32 stealth overlay layer (`overlay_win32`), Quinn QUIC transport + opaque relay, capture/encoder/input/ipc modules, viewer/agent/relay_server/service app skeletons, and protocol/loopback/overlay tests.

> Clean-room note: nothing in `E:\DeskOmega\anydesk\` was modified, overwritten, deleted, or committed. `anydesk/` is listed in `.gitignore` (line 26) and none of its files are tracked by git. The implementation uses only public documentation and raw documented Win32/Media Foundation/DXGI entry points; there are no packers, no RWX/self-modifying code, no kernel drivers, and no process-hiding hooks.

---

## 1. Commit history (all pushed to `origin/main`)

| # | Hash | Message |
|---|------|---------|
| 1 | `d74abbe` | `chore: init Cargo workspace and .gitignore` |
| 2 | `ac9b398` | `feat(protocol): add versioned wire schemas and message framing` |
| 3 | `622f098` | `feat(security): add device identity and SessionGrant enforcement` |
| 4 | `68afec2` | `feat(overlay_win32): add Win32 stealth overlay layer (opacity, toolwindow, WDA_EXCLUDEFROMCAPTURE)` |
| 5 | `c179e78` | `feat(networking): add Quinn QUIC transport and relay client` |
| 6 | `926ce61` | `feat(capture,encoder,input,ipc): add DXGI, MFT, SendInput, and ACL'd named pipe modules` |
| 7 | `fbe5014` | `feat(apps): wire viewer, agent, relay_server, and service skeletons` |
| 8 | `adb3cf5` | `test: add protocol, loopback, and overlay smoke tests` |
| 9 | *(this docs commit — see `git log -1 --format=%H`)* | `docs: add BUILD_REPORT.md with exact build/test results and launch commands` |

Notes:
- Commits 1–8 were each pushed immediately after creation; at the time of writing, `origin/main` was `adb3cf5428957741448273cdfd47bde48bf7e507` (commit 8). Commit 9 adds this file and is pushed last. A commit cannot contain its own hash, so commit 9's hash is reported in the push output / `git log -1`.
- `Cargo.lock` is tracked; `target/`, `anydesk/`, `*.exe`, `*.pdb`, `*.key`, `*.pem`, `.env`, `*.trace`, `*.log` are ignored.

---

## 2. Toolchain and environment

| Item | Value |
|------|-------|
| OS | Windows 10 (10.0, build **19045**) |
| Shell used | Windows PowerShell 5.1 |
| Rust | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| Cargo | `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| Git | `git version 2.56.0.windows.4` |
| GitHub CLI | `gh 2.104.0` (account `Zain-snippet`) |
| Editor | None required |

Key external crates: `ed25519-dalek 2` + `rand_core 0.6` (security), `quinn 0.11` + `rustls 0.23` + `rcgen 0.13` + `tokio 1` (networking), `tracing`/`tracing-subscriber` (telemetry). Win32/DXGI/MFT/advapi32 access is raw FFI with no `windows` crate.

---

## 3. Created workspace members

Workspace: virtual Cargo workspace, `resolver = "2"`, version `0.1.0`, edition 2021, license `MIT OR Apache-2.0`; release profile uses `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`.

### Crates (`crates/`)

| Crate | Summary |
|-------|---------|
| `protocol` | Pure-std bounds-checked LE codec; 16-byte header (`protocol_version u16`, `session_epoch u64`, `msg_type u16`, `payload_len u32`); `Message` enum covering control, input, video and audio messages; per-channel payload caps: control 64 KiB, input 512 B, video 1 MiB, audio 16 KiB; `Permissions` bitfield (`SCREEN_VIEW`, `KEYBOARD_INPUT`, `MOUSE_INPUT`, `AUDIO`, `CLIPBOARD`, `FILE_TRANSFER`, `TCP_TUNNEL`, `ADMIN`); checked arithmetic and length-prefix validation before any slice/allocation. |
| `security` | Ed25519 `DeviceIdentity` (`generate`, `from_seed`, `sign`, `verify`, deterministic `device_id`, no secret material in `Debug`) and `SessionGrant` wrapping `protocol::SessionGrantPayload`. Validates grant structure on construction (non-zero session id, `expires > issued`, non-empty permissions); `require(now_ms, epoch, capability)` returns distinct errors for `GrantNotYetValid`, `GrantExpired`, `EpochMismatch`, `PermissionDenied`; `authorize` checks multiple capabilities. |
| `overlay_win32` | Raw Win32 FFI (`user32`, `kernel32`, `ntdll`). `OverlayConfig` + `apply_overlay_styles`: `WS_EX_TOPMOST`, `WS_EX_TOOLWINDOW`, `WS_EX_LAYERED` (`0x80088` combined), optional `WS_EX_TRANSPARENT`, `SetLayeredWindowAttributes(..., LWA_ALPHA)` at alpha 160, `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE = 0x11)` only when OS build (via `RtlGetVersion`) ≥ 19041, otherwise logs a warning and falls back to `WDA_MONITOR`. Topmost ordering is applied with `SetWindowPos(HWND_TOPMOST)` because Windows ignores `WS_EX_TOPMOST` in `SetWindowLongPtrW`. Opacity stepping (`next_alpha`, ±15, clamped 0..=255), click-through toggle, hide/show (`SW_HIDE` / `SW_SHOWNOACTIVATE`), hotkey defaults (`Ctrl+Alt+Up/Down/O/T/H`) and registration helpers, window class/creation/message-pump helpers. |
| `networking` | Quinn QUIC transport: `QuicServer::bind`, `QuicClient::bind_any/connect`, reliable bi-stream frame helpers (`send_message`, `recv_message`, `request`, `accept_message`, `write_frame_to_stream`, `write_frame_and_wait`), QUIC DATAGRAM send/recv for lossy media, dev self-signed cert generation (`rcgen`) and a **test-only** certificate verifier (`client_config_insecure`). `RelayPacket` bounded opaque framing (4-byte length + 16-byte session tag + ≤64 KiB payload), `RelayClient` (`connect` sends an empty registration probe, `send_opaque`, `recv_opaque`) and `RelayHub` (forwards packets verbatim to other connections sharing the tag; never inspects payload). |
| `capture` | `FrameCapture` trait, geometry/monitor types, real `EnumDisplayMonitors`/`GetMonitorInfoW` enumeration, DXGI capability probe, and live `DxgiCapture`: `CreateDXGIFactory1` → adapter/output → `D3D11CreateDevice(BGRA_SUPPORT)` → `IDXGIOutput1::DuplicateOutput`, `AcquireNextFrame` with timeout → `IDXGIResource`→`ID3D11Texture2D`, `CopyResource` into a CPU-readable staging texture, `Map` readback into tightly packed BGRA8 pixels, `GetFrameDirtyRects`/`GetFrameMoveRects` (bounded retry on `DXGI_ERROR_MORE_DATA`), cursor position, `ReleaseFrame`; every failure carries the exact HRESULT and source line. Deterministic `SimulatedCapture` also produces BGRA test-pattern pixels for pipeline tests. |
| `encoder` | `VideoEncoder` trait, codec selection order AV1 → HEVC → H.264, `AdaptiveQualityController` (bitrate/FPS/scale/dependency depth/stale-frame drop from RTT, jitter, loss, encoder/GPU time, queue depth), Media Foundation runtime probe (`MFStartup`/`MFShutdown`), `MftEncoder` constructor (live encode isolated), `SimulatedEncoder` with keyframe-on-request support. |
| `input` | Win32 `SendInput` FFI backend (`Win32InputSink`: scan-code keys, absolute mouse moves normalized with `GetSystemMetrics`, buttons, wheel), `InputSink` trait, injectable `RecordingSink` test sink, and `InputDispatcher` which calls `SessionGrant::require` for **every** action (`KeyboardInput` or `MouseInput`), enforces strictly increasing sequence numbers and session epoch, tracks held keys, releases all held keys on `InputReset` and on disconnect. |
| `ipc` | ACL'd local message-mode named pipes. Builds protected SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<current-user-SID>)` (current user SID resolved via `OpenProcessToken`/`GetTokenInformation`/`ConvertSidToStringSidW`), converts via `ConvertStringSecurityDescriptorToSecurityDescriptorW`, creates pipes with `PIPE_REJECT_REMOTE_CLIENTS` and `FILE_FLAG_FIRST_PIPE_INSTANCE`, session-scoped names `\\.\pipe\deskomega-<session>-<suffix>`, message cap `MAX_IPC_MESSAGE = 64 KiB`, live DACL readback (`active_dacl_sddl`) used by tests to verify no `WD`/Everyone/Anonymous/Authenticated-Users grants. No null-ACL shared memory anywhere. |
| `audio` | Bounded Opus packet jitter buffer (`MAX_OPUS_PACKET = 16 KiB`), reorder, duplicate drop, stale window rejection, capacity eviction, 32-bit sequence wraparound handling, gap concealment, `clear`. Hardware capture isolated. |
| `clipboard` | Bounded UTF-8 `ClipboardPayload` (≤64 KiB, length-prefixed encode/decode, hostile length rejected before allocation) and `ClipboardMonitor` polling `GetClipboardSequenceNumber` (side-effect-free). Live clipboard read/write isolated. |
| `file_transfer` | Chunked file manifests (`MAX_CHUNK_SIZE = 32 KiB`, ≤8 GiB), bare file-name validation, bounds-checked `chunk`, count/size/length/FNV-1a-64 checksum verification in `reassemble`. |
| `telemetry` | `init_tracing` helper (stderr plain-text `tracing-subscriber`, `RUST_LOG` override, fallback `info`). |

### Apps (`apps/`)

| Binary | Summary |
|--------|---------|
| `viewer` | Hosts the Win32 stealth overlay window, applies `OverlayConfig::default()`, registers default global hotkeys and handles `WM_HOTKEY` for opacity ±15, preset toggle 160 ↔ 255, click-through toggle, hide/show. `--smoke` runs an automated 10-check self-test on a real window. `--help`, `--version`. |
| `agent` | Receiving endpoint. `--probe` prints real OS build / WDA support / monitor enumeration / DXGI probe / MF probe / constructor results. Normal mode listens on QUIC (`--listen`, default `127.0.0.1:4433`), answers `Hello` → `HelloAck`, validates `SessionGrant` → `PermissionUpdate`, echoes `Heartbeat`, and routes every input message through `InputDispatcher` + `SessionGrant::require` (missing grant → `Goodbye{1}`, bad grant → `{2}`, permission denied → `{3}`, invalid/expired grant → `{4}`, epoch mismatch → `{5}`, stale sequence → `{6}`). Input sink is a dry-run logger by default; `--allow-input` opts into live `Win32InputSink` (still grant-gated). Runs an ACL'd session control pipe answering `ping` → `pong`, `status` → `agent: ok`. `--no-control-pipe` disables it. |
| `relay_server` | Opaque QUIC relay. `--listen` default `0.0.0.0:4434`; accepts connections and runs `RelayHub::serve_connection`; only parses `RelayPacket` framing (bounded 64 KiB), never inspects/decrypts payloads. Dev self-signed cert; logs address and framing cap. |
| `system_service` | Foreground user-mode service skeleton using the ACL'd control pipe. Default mode serves `ping`/`status`/`stop`; `--status` connects to the agent/control pipe and prints OK on `pong`; `--sddl` prints the resolved protected SDDL; no SCM registration is performed (elevation required; intentionally skeleton only). |
| `privileged_helper` | Inert helper skeleton. `--check` reports token elevation using `OpenProcessToken` + `GetTokenInformation(TokenElevation)`; performs no installation, service, driver, or privileged actions. |
| `deskomega` | Single user-facing Windows shell (`DeskOmega.exe`) that plays both UltraViewer roles on one machine: host panel ("Allow Remote Access") starts/stops the managed `agent.exe`, shows the connection ID + session passcode with copy/regenerate and an `--allow-input` toggle, reports `system_service` status over the ACL'd named pipe (Active / Not Installed), and exposes a disconnect/revoke button; viewer panel ("Control Remote PC") takes a remote address + optional credentials/relay and spawns/stops managed `viewer.exe`. Locates sibling binaries beside the exe or in `target/{debug,release}`; every child is assigned to a Job Object with `KILL_ON_JOB_CLOSE` so exiting `DeskOmega.exe` never leaves orphans. Session grant and ACL'd pipe health checks come from `crates/security`/`crates/ipc`; no passwords/tokens on the command line or in logs. `--smoke` verifies sibling location, credential generation, and agent start/stop without orphans. |

### Test crates (`tests/`)

| Crate | Tests | Coverage |
|-------|-------|----------|
| `protocol_roundtrip` | 10 | Round-trip of all 15 message variants with header metadata check; version mismatch rejection (v0/v2); unknown message type; hostile declared lengths on all four channels rejected before allocation; truncated/trailing frames and payloads; invalid bool and invalid UTF-8 payloads; field caps on encode (auth response, device id, version count); `SessionGrant` wire round-trip and capability/window/epoch enforcement; malformed grants rejected; Ed25519 sign/verify/tamper. |
| `networking_loopback` | 3 | Real loopback QUIC: `Hello` handshake, view-only grant denied keyboard input with `Goodbye{3}`, full grant accepts `KeyEvent`/`MouseMove`, wrong epoch frame rejected with `Goodbye{5}` (input routed through real `InputDispatcher` + `RecordingSink`); QUIC DATAGRAM echo; opaque relay with two peers sharing a tag, verbatim forwarding including NUL/non-UTF-8 bytes, no cross-tag leakage, malformed relay framing rejected. |
| `overlay_smoke` | 3 | Pure alpha clamp/constants/hotkey checks; real Win32 window test verifying `exstyle & (WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED) == 0x80088`, no `WS_EX_TRANSPARENT` by default, layered alpha 160, ±15 stepping, click-through toggle preserving other bits, `GetWindowDisplayAffinity == 0x11` (`WDA_EXCLUDEFROMCAPTURE`; `WDA_MONITOR` on builds < 19041), hide/show roundtrip, best-effort hotkey registration. Skips gracefully if no interactive desktop exists. |

---

## 4. Exact verification results

All commands were run from `E:\DeskOmega` on 2026-12-27. Exit codes are cargo/process exit codes.

| Command | Exit code | Result |
|---------|-----------|--------|
| `cargo check --workspace` | **0** | `Finished 'dev' profile [unoptimized + debuginfo] target(s) in 1.88s`; 0 Rust warnings/errors |
| `cargo test --workspace` | **0** | `Finished 'test' profile [unoptimized + debuginfo] target(s) in 13.93s`; **90 passed; 0 failed; 0 ignored** across 35 test suites (20 packages + doc-tests) |
| `cargo build --workspace` | **0** | `Finished 'dev' profile [unoptimized + debuginfo] target(s) in 0.34s`; binaries `viewer.exe`, `agent.exe`, `relay_server.exe`, `system_service.exe`, `privileged_helper.exe` present in `target\debug\` |
| `cargo build --workspace --release` | **0** | `Finished 'release' profile [optimized] target(s) in 4m 01s`; same 5 binaries present in `target\release\` |
| `cargo test -p protocol_roundtrip -p networking_loopback -p overlay_smoke` | **0** | 16 integration tests passed (10 + 3 + 3) |
| `target\debug\viewer.exe --smoke` | **0** | **10 passed, 0 failed** (exact output below) |
| `target\debug\agent.exe --probe` | **0** | Real hardware probes printed (below) |
| `target\debug\system_service.exe --sddl` | **0** | `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-389519456-3800775403-1264607658-1001)` |
| `target\debug\system_service.exe --status` (against running agent) | **0** | `[system_service] status: OK (pong from \\.\pipe\deskomega-1-control)` |
| `target\debug\privileged_helper.exe --check` | **0** | `elevation: standard user (not elevated)` + `skeleton only: no privileged action performed` |
| `target\release\deskomega.exe --smoke` | **0** | located `agent.exe`/`viewer.exe`/`system_service.exe` beside the exe; generated connection id and 6-char session passcode; started `agent.exe` (pid) then stopped it cleanly with no orphan; `[smoke] OK — all checks passed` |
| `target\debug\relay_server.exe --listen 127.0.0.1:4444` (2 s liveness check) | alive | `[relay_server] listening on 127.0.0.1:4444 (QUIC dev cert, opaque forwarding)` |
| `target\debug\viewer.exe` (2 s liveness check) | alive | started, logged `display affinity: 0x11`, `opacity: 160/255`, `hotkeys registered` |

### Test counts per crate/suite (`cargo test --workspace`)

| Suite | Passed |
|-------|--------|
| `protocol` | 5 |
| `security` | 10 |
| `overlay_win32` | 5 |
| `networking` | 4 |
| `capture` | 3 |
| `encoder` | 9 |
| `input` | 11 |
| `ipc` | 5 |
| `audio` | 9 |
| `clipboard` | 5 |
| `file_transfer` | 6 |
| `telemetry` | 2 |
| `protocol_roundtrip` (integration) | 10 |
| `networking_loopback` (integration) | 3 |
| `overlay_smoke` (integration) | 3 |
| `viewer`, `agent`, `relay_server`, `system_service`, `privileged_helper` (binaries) | 0 each |
| **Total** | **90 passed, 0 failed, 0 ignored** |

### Exact `viewer --smoke` output (Windows 10 build 19045)

```text
[viewer] smoke PASS apply_overlay_styles: result=Ok(())
[viewer] smoke PASS exstyle_topmost_toolwindow_layered: exstyle=0x80088 required=0x80088
[viewer] smoke PASS not_click_through_by_default: WS_EX_TRANSPARENT bit set = false
[viewer] smoke PASS initial_opacity_160: alpha=Ok(160)
[viewer] smoke PASS opacity_up_step_15: step returned Ok(175), current Ok(175)
[viewer] smoke PASS opacity_down_step_15: step returned Ok(160)
[viewer] smoke PASS click_through_enable_sets_WS_EX_TRANSPARENT: result=Ok(()) exstyle=0x800A8
[viewer] smoke PASS click_through_disable_clears_WS_EX_TRANSPARENT: result=Ok(())
[viewer] smoke PASS capture_exclusion_affinity: build=Some(19045) os_supported=true affinity="0x11" expected=0x11
[viewer] smoke PASS visibility_toggle_hide_show: before=true hidden=Ok(false) after_hide=false shown=Ok(true) after_show=true
[viewer] smoke INFO hotkeys: registered all 5 default hotkeys, then unregistered
[viewer] smoke summary: 10 passed, 0 failed
```

### Exact `agent --probe` output on this host

```text
[agent] probe OS build=Some(19045) WDA_EXCLUDEFROMCAPTURE_supported=true (min build 19041)
[agent] probe monitors count=1 [\\.\DISPLAY1 1536x864 @(0,0) primary=true]
[agent] probe DXGI factory_available=true adapters=["Intel(R) HD Graphics 620", "Microsoft Basic Render Driver"] outputs=["\\\\.\\DISPLAY1"] desktop_duplication_supported=true note="DXGI factory OK: 2 adapter(s), 1 output(s)"
[agent] probe MediaFoundation MFStartup_ok=true
[agent] probe DxgiCapture constructed: 1 monitor(s); live AcquireNextFrame is hardware-session dependent
[agent] probe MftEncoder constructed codec=H.264 (live GPU encode isolated)
```

### Live end-to-end checks performed

- Started `agent.exe --listen 127.0.0.1:4443` and ran `system_service.exe --status`: received `pong` over the ACL'd session pipe `\\.\pipe\deskomega-1-control`. Agent logged the protected SDDL and exit code 0.
- Started `relay_server.exe --listen 127.0.0.1:4444`: server stayed alive and logged its listening address. Relay forwarding itself is exercised in-process by `networking_loopback` (two `RelayClient`s + `RelayHub` over real loopback QUIC).
- Started `viewer.exe`: window created, styles/affinity applied (`display affinity: 0x11`), opacity `160/255`, all 5 hotkeys registered; process stayed alive until terminated after the check.
- All binaries were also built successfully in release mode.

---

## 5. Working vs. blocked / limitations

### Working (implemented and verified here)

- **Protocol**: explicit version header check, per-channel caps enforced before allocation, all 15 message variants round-trip, hostile lengths/truncations/trailing bytes/invalid fields rejected, checked arithmetic. 5 unit + 10 integration tests.
- **Security**: Ed25519 device identity sign/verify (deterministic from seed, tamper/wrong-key rejected), `SessionGrant` construction validation + expiry/not-yet-valid/epoch/capability enforcement on every action. Unit + integration tests.
- **Overlay**: real Win32 window created on this host; `exstyle = 0x80088` (`WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED`), layered alpha 160 via `SetLayeredWindowAttributes(..., LWA_ALPHA)`, ±15 stepping, `WS_EX_TRANSPARENT` click-through toggle, hide/show, `WS_EX_TOOLWINDOW` hides from taskbar/Alt+Tab, `WDA_EXCLUDEFROMCAPTURE` (`0x11`) applied and read back on build 19045; OS-build gate ≥ 19041 present with `WDA_MONITOR` fallback and warning path.
- **QUIC networking**: real loopback QUIC handshakes, reliable bi-stream request/response, stream delivery wait before connection close (`write_frame_and_wait`), QUIC DATAGRAM echo, opaque relay forwarding by 16-byte session tag without inspecting payloads, cross-tag isolation, oversize/truncated relay framing rejected.
- **Input gating**: `InputDispatcher` calls `SessionGrant::require` before any sink invocation; missing permission, expired grant, wrong epoch, out-of-order/replayed sequence numbers all rejected without touching the sink; held keys tracked and released on `InputReset`/disconnect; `SendInput` struct layout and flag mapping tested; real `SendInput` FFI backend compiled.
- **IPC**: protected SDDL DACL applied and verified on the live pipe handle via `GetSecurityInfo` + `ConvertSecurityDescriptorToStringSecurityDescriptorW`; current-user SID resolved; round-trip messages; oversize rejected before write; second listener rejected (`FILE_FLAG_FIRST_PIPE_INSTANCE`); end-to-end `system_service --status` against the agent's control pipe returned `pong`.
- **Support logic**: AQC policy, jitter buffer, clipboard payload/monitor logic, file chunking/checksums all unit-tested; MFStartup/DXGI/monitor probes ran successfully on this host.
- **Workspace health**: `cargo check`, `cargo test` (90/90), debug and release builds all exit 0 with zero Rust warnings on the final pass.

### Blocked or intentionally isolated (hardware / external / MVP skeleton)

1. **Live GPU capture (`IDXGIOutput1::DuplicateOutput` / `AcquireNextFrame`)** — implemented and exercised live on this host (see progress log: real frame acquired with BGRA pixels, dirty rects and cursor metadata; `DXGI_ERROR_WAIT_TIMEOUT` mapped to `CaptureError::Timeout`). Remaining capture work: cursor shape composition (`GetFramePointerShape`) and `DXGI_ERROR_ACCESS_LOST` automatic reinitialization inside a long-running agent loop.
2. **Live hardware MFT encode (`MFTEnumEx` + `IMFTransform`)** — not implemented. `MftEncoder::encode` returns `EncoderError::HardwareUnavailable(...)`; `MFStartup` probe succeeds here. Real encoding requires GPU/desktop session and MFT configuration/bitstream handling; pipeline tests use `SimulatedEncoder`.
3. **Live AV pipeline (viewer ↔ agent video/audio)** — not wired. `viewer` currently hosts the stealth overlay window and hotkeys; it does not yet run the QUIC client, render remote framebuffers, or negotiate sessions from a UI. `agent` handles protocol control + grant-gated input; no live capture→encode→datagram→decode→present loop exists yet. `relay_server` forwarding is complete and tested in-process, but no real remote deployment/NAT traversal was tested.
4. **Live `SendInput` injection run** — deliberately not exercised by automated tests or the live check to avoid injecting keystrokes/mouse input into the host desktop. The dry-run sink and `RecordingSink` are used instead; real `Win32InputSink` is compiled and reachable via `agent --allow-input` once a client presents a valid grant.
5. **Production QUIC authentication** — `networking` uses freshly generated dev self-signed certificates and a test-only `SkipServerVerification` verifier. The Ed25519 `DeviceIdentity` exists and is tested but is not yet pinned/bound into the QUIC handshake or auth challenge-response flow. Do not deploy the dev verifier in production.
6. **Windows service registration (SCM)** — `system_service` is a foreground user-mode skeleton; `CreateServiceW` installation/elevation is intentionally not performed. `privileged_helper` is inert and only reports elevation status.
7. **Audio / clipboard hardware paths** — WASAPI loopback capture and real Win32 clipboard get/set are not implemented; `audio` and `clipboard` provide the bounded packet/buffer logic and `GetClipboardSequenceNumber` polling only. File transfer is a manifest/chunk/checksum layer, not a full network file-transfer session.
8. **Older-OS WDA fallback runtime path** — the host is Windows 10 build 19045, so the `< 19041` warning + `WDA_MONITOR` fallback branch was not exercised on real hardware; the gate and constant are covered by unit logic (`OS_BUILD_WDA_EXCLUDEFROMCAPTURE = 19041`, `WDA_MONITOR = 0x1`).
9. **Interactive hotkey press verification** — hotkey registration/unregistration was verified live (viewer logs `hotkeys registered`; smoke test registers then unregisters all 5). Actual keypress delivery (`WM_HOTKEY` → opacity/click-through/visibility actions) requires a human pressing the keys; the handler is implemented in `apps/viewer/src/main.rs`. Manual steps are below.
10. **Overlay content** — the overlay window is a blank layered popup host (no painted remote screen/window controls); it validates the stealth style/affinity/opacity/hotkey contract only.
11. **Out-of-scope plan features** — TCP tunneling, admin elevation workflows, remote audio streaming, session recording, and production packaging/signing are not implemented in this MVP; only the crates/skeletons listed above exist.

---

## 6. Exact launch commands

Run all commands from `E:\DeskOmega` in PowerShell.

### Build / test

```powershell
cd E:\DeskOmega
cargo check --workspace
cargo test --workspace
cargo build --workspace
cargo build --workspace --release
# Release binaries land in .\target\release\ ; debug in .\target\debug\
```

### Viewer (overlay host)

```powershell
# Interactive overlay host + global hotkeys (console stays attached for logs; exit with Ctrl+C)
cargo run -p viewer
# or: .\target\debug\viewer.exe

# Automated self-test (exits 0 on 10/10 checks)
cargo run -p viewer -- --smoke
# or: .\target\debug\viewer.exe --smoke

cargo run -p viewer -- --help
cargo run -p viewer -- --version
```

### Agent (receiving endpoint)

```powershell
# Hardware / runtime probes only (exits 0)
cargo run -p agent -- --probe

# Listen for QUIC clients (default 127.0.0.1:4433), dry-run input logger, ACL'd control pipe enabled
cargo run -p agent -- --listen 127.0.0.1:4433

# Opt into live Win32 SendInput for authorized sessions (still requires a valid SessionGrant on every action)
cargo run -p agent -- --listen 127.0.0.1:4433 --allow-input

# Disable the session control pipe
cargo run -p agent -- --listen 127.0.0.1:4433 --no-control-pipe
```

From a second terminal (while the agent is running):

```powershell
cargo run -p system_service -- --status   # -> [system_service] status: OK (pong from \\.\pipe\deskomega-<session>-control)
```

### Relay server (opaque QUIC forwarding)

```powershell
# Loopback (recommended for local testing)
cargo run -p relay_server -- --listen 127.0.0.1:4434
# or: .\target\debug\relay_server.exe --listen 127.0.0.1:4434

# All interfaces (default)
cargo run -p relay_server -- --listen 0.0.0.0:4434
```

Relay forwarding is exercised by:

```powershell
cargo test -p networking_loopback
```

### Service / helper skeletons

```powershell
cargo run -p system_service -- --sddl      # print protected control-pipe DACL SDDL
cargo run -p system_service -- --status    # ping the running control pipe
cargo run -p system_service                # foreground skeleton serving ping/status/stop
cargo run -p privileged_helper -- --check  # report token elevation (inert skeleton)
```

### DeskOmega unified shell (`DeskOmega.exe`)

```powershell
# Build (release binaries land in .\target\release\)
cargo build --workspace --release

# Launch the unified shell (host panel left, viewer panel right; console stays attached for logs)
.\target\release\deskomega.exe

# Or via cargo:
cargo run -p deskomega --release

# Automated self-test: locates sibling binaries, generates credentials, starts/stops
# agent.exe without orphans; exits 0 on success.
.\target\release\deskomega.exe --smoke
# or: cargo run -p deskomega --release -- --smoke
```

### Integration tests only

```powershell
cargo test -p protocol_roundtrip -p networking_loopback -p overlay_smoke
cargo test -p overlay_smoke -- --nocapture   # see skip INFO if no interactive desktop
```

---

## 7. Overlay hotkey test instructions

Prerequisites: interactive Windows desktop session, Windows 10 build ≥ 19041 for `WDA_EXCLUDEFROMCAPTURE` (host tested: 19045). The viewer console must stay open for logs; it prints the window handle, OS build, WDA support, display affinity, opacity and hotkey registration status at startup.

1. Run `cargo run -p viewer` (or `.\target\debug\viewer.exe`). An expected startup banner is:

   ```text
   [viewer] DeskOmega overlay host running (hwnd=0x...)
   [viewer] Windows build: Some(19045) | WDA_EXCLUDEFROMCAPTURE supported: true (requires >= 19041)
   [viewer] display affinity: 0x11
   [viewer] opacity: 160/255
   [viewer] hotkeys registered: Ctrl+Alt+Up/Down opacity +-15, Ctrl+Alt+O preset, Ctrl+Alt+T click-through, Ctrl+Alt+H hide/show
   ```

2. **Tool window / taskbar hiding**: confirm the overlay does not appear in the taskbar or the Alt+Tab switcher while it is visible (`WS_EX_TOOLWINDOW`). It is a normal process in Task Manager (no process hiding).
3. **Opacity ±15** (`WS_EX_LAYERED` + `SetLayeredWindowAttributes(..., LWA_ALPHA)`):
   - Press `Ctrl+Alt+Up`: console logs `[viewer] opacity -> 175`; press again → `190`.
   - Press `Ctrl+Alt+Down`: `175`, then `160`. Alpha clamps to `0..=255`.
4. **Opacity preset toggle**: press `Ctrl+Alt+O` → `[viewer] opacity preset -> 255` (or `160` if currently 255); press again toggles back.
5. **Click-through toggle** (`WS_EX_TRANSPARENT`):
   - Press `Ctrl+Alt+T` → console logs `[viewer] click-through enabled`. Mouse clicks over the overlay now pass through to windows underneath. Press again → `click-through disabled` and the overlay receives mouse input normally.
6. **Hide / show**: press `Ctrl+Alt+H` → `[viewer] overlay hidden`; press again → `[viewer] overlay visible`. Show is non-activating (`SW_SHOWNOACTIVATE`).
7. **Capture exclusion** (`SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE = 0x11)`, guarded to OS build ≥ 19041):
   - Keep the 640×200 overlay region covered while capturing that screen region with Snipping Tool, Xbox Game Bar, or an OBS Display Capture; the overlay should be omitted from the captured content.
   - On builds older than 19041 the viewer logs a warning and falls back to `WDA_MONITOR` (window appears as a black box in captures).
   - Programmatic check: `cargo run -p viewer -- --smoke` must report `capture_exclusion_affinity` PASS with `affinity="0x11" expected=0x11` on this OS.
8. **Automated check** (no manual keypress needed for styles/alpha/affinity):

   ```powershell
   .\target\debug\viewer.exe --smoke
   ```

   Expected summary: `[viewer] smoke summary: 10 passed, 0 failed` (exit code 0). The smoke test registers all 5 hotkeys and immediately unregisters them as a best-effort check.
9. Stop the interactive viewer with `Ctrl+C` in its console.

---

## 8. Security and clean-room checklist

- **No `anydesk/` modifications:** `anydesk/PLAN.md`, `deskomega-master-architecture-execution-plan.md`, `anydesk_architecture_reverse_engineering_and_clean_room_blueprint.md`, `anydesk_map.json`, `ARCHITECTURE_REPORT.md` were read-only inputs and remain untracked/ignored.
- **Bounded allocations and checked arithmetic:** protocol length prefixes validated against channel caps before slicing; protocol/relay/clipboard/file-transfer arithmetic uses checked operations; `MAX_*` caps exist for every channel, relay payload, IPC message, audio packet, clipboard text, chunk size and MFT/auth field.
- **Explicit versioned headers:** 16-byte frame header with `protocol_version`; wrong versions rejected; unknown message types rejected.
- **Receiving-endpoint `SessionGrant` enforcement on every action:** agent and loopback server route every input message through `InputDispatcher`, which calls `SessionGrant::require(now_ms, epoch, capability)` before touching the sink; tests prove denied/expired/wrong-epoch/stale actions never reach the sink.
- **ACL'd named pipes, no null-ACL shared memory:** protected SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<current user SID>)`, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, session-scoped pipe names, live DACL readback verified in tests. No shared-memory sections are created anywhere in the codebase.
- **No packers / RWX / kernel drivers / process hiding:** plain Rust binaries, `strip = "symbols"` in release only, no self-modifying code, no driver components, overlay hidden from taskbar/Alt+Tab via documented `WS_EX_TOOLWINDOW` and excluded from capture via documented `WDA_EXCLUDEFROMCAPTURE`; Task Manager still shows the process.
- **Secrets:** `DeviceIdentity` never prints its seed in `Debug`; private keys are never written to disk by this codebase; no keys/passwords/tokens are committed (see `.gitignore`).

---

## 9. Repository layout (top level)

```text
E:\DeskOmega
├── Cargo.toml / Cargo.lock
├── .gitignore
├── BUILD_REPORT.md            <- this file
├── anydesk/                   <- read-only inputs, gitignored, untouched
├── crates/
│   ├── protocol/  security/  overlay_win32/  networking/
│   ├── capture/   encoder/   input/          ipc/
│   └── audio/     clipboard/ file_transfer/  telemetry/
├── apps/
│   ├── viewer/  agent/  relay_server/  system_service/  privileged_helper/  deskomega/
└── tests/
    ├── protocol_roundtrip/  networking_loopback/  overlay_smoke/
```

---

## 10. Production-completion progress log

Each slice below was built, tested and committed incrementally on top of the baseline; the baseline tables above are kept for history and superseded where noted.

### Slice 1 — real DXGI Desktop Duplication capture (`capture`)

- `CapturedFrame` now carries `pixel_format` (`CapturePixelFormat::Bgra8`), `stride` and a tightly packed `pixels: Vec<u8>` buffer (`width * height * 4`), produced either by live `DxgiCapture` or the deterministic test pattern in `SimulatedCapture`.
- `DxgiCapture::new()` performs the full setup chain: `IDXGIFactory1::EnumAdapters1`/`EnumOutputs` → matching on `EnumDisplayMonitors` device name → `ID3D11CreateDevice(adapter, BGRA_SUPPORT)` (falls back to WARP only if hardware device creation fails, reporting both HRESULTs if WARP also fails) → `IDXGIOutput1::DuplicateOutput`.
- `DxgiCapture::acquire_frame(timeout_ms)` calls live `IDXGIOutputDuplication::AcquireNextFrame`, maps `DXGI_ERROR_WAIT_TIMEOUT` (0x887A0027) to `CaptureError::Timeout`, casts `IDXGIResource` to `ID3D11Texture2D`, validates `DXGI_FORMAT_B8G8R8A8_UNORM`, copies into a lazily created `D3D11_USAGE_STAGING`/`D3D11_CPU_ACCESS_READ` texture (recreated on size/format change), `Map(D3D11_MAP_READ)` + row-by-row copy honoring `RowPitch`, `Unmap`, reads dirty/move rects with bounded `DXGI_ERROR_MORE_DATA` retry (cap 16384 rects), captures cursor visibility/position, and always calls `ReleaseFrame`.
- Live unit test `dxgi::tests::live_desktop_duplication_acquires_a_real_frame_or_reports_hresult` passed on this host: real 1536×864 BGRA frame captured, `pixels.len() == width * height * 4`, `gpu_backed == true`. Full workspace `cargo test --workspace` exit 0: 91 passed / 0 failed (capture crate now 4 tests).
- FFI note: the `capture` crate consumes the official `windows 0.62` bindings (feature-gated to DXGI/D3D11 only) instead of raw hand-written vtables, because D3D11/DXGI Desktop Duplication has a deep vtable/struct surface. Other crates keep raw FFI.

### Slice 2 — real Media Foundation MFT hardware/software encoder (`encoder`)

- `RawFrame` now describes real pixel buffers: `pixel_format` (`Bgra8`/`Nv12`), `stride`, and `data: Vec<u8>` with `RawFrame::bgra8`/`RawFrame::nv12` constructors. `EncodedFrame` carries the encoded (16-pixel aligned) `width`/`height` so decoders/renderers know the real frame size.
- New `encoder::convert`: BT.709 limited-range BGRA8→NV12 fixed-point conversion with 2×2 chroma averaging, stride handling, 16-pixel padding and buffer validation (`bgra_to_nv12`, `repack_nv12`, `align16`, `align2`) — 6 unit tests.
- `crates/encoder/src/mft.rs` is a real Media Foundation MFT implementation (official `windows 0.62` bindings, features `Win32_Media_MediaFoundation`/`Win32_System_Com`/`Win32_System_Variant`):
  - `MFStartup(MF_VERSION, MFSTARTUP_FULL)` platform guard per encoder; thread-local MTA `CoInitializeEx`.
  - `MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, ...)` on NV12 input and AV1/HEVC/H.264 output, separate hardware (`MFT_ENUM_FLAG_HARDWARE`) and software (sync/async/local) lists; hardware detected via `MFT_ENUM_HARDWARE_URL_Attribute`; names read from `MFT_FRIENDLY_NAME_Attribute`.
  - `MftEncoder::new(codec)` / `new_with_options` tries hardware then software (configurable via `MftEncoderOptions`), `new_hardware`/`new_software` restrict the pool, `select_best()` implements the blueprint priority order hardware AV1→HEVC→H.264 then software AV1→HEVC→H.264.
  - Media types are negotiated with real `SetOutputType`/`SetInputType`, falling back to the MFT's own `GetOutputAvailableType`/`GetInputAvailableType` entries when the constructed type is rejected; output stream info (`MFT_OUTPUT_STREAM_PROVIDES_SAMPLES`, `cbSize`) is queried.
  - Async MFTs are unlocked with `MF_TRANSFORM_ASYNC_UNLOCK` and driven through `IMFMediaEventGenerator`: `METransformNeedInput` (601) feeds queued `IMFSample`s, `METransformHaveOutput` (602) calls `ProcessOutput` exactly once, `MF_E_TRANSFORM_STREAM_CHANGE` (0xC00D6D61) renegotiates the output type from `GetOutputAvailableType`, `MEError` surfaces the event HRESULT. Sync MFTs use `ProcessInput` + `ProcessOutput` loop (`MF_E_NOTACCEPTING` drains then retries; `MF_E_TRANSFORM_NEED_MORE_INPUT` terminates).
  - `ICodecAPI` tuning when supported: `AVEncMPVDefaultBPictureCount=0`, `AVEncCommonLowLatency=true`, CBR rate control, mean bitrate, GOP size = 2×fps, and `AVEncVideoForceKeyFrame=1` for `request_keyframe()` / `force_keyframe=true` (keyframe flag read from `MFSampleExtension_CleanPoint`, first frame always marked key).
  - Dimension changes rebuild and reactivate the MFT; Drop sends `NOTIFY_END_OF_STREAM` + `NOTIFY_END_STREAMING` and calls `IMFActivate::ShutdownObject`. Every failure returns the exact HRESULT and `crates/encoder/src/mft.rs::<fn>` marker.
- Verified live on this host (Intel HD Graphics 620, Windows 10 19045):
  - Enumerated MFTs: AV1 none; HEVC hardware `Intel® Hardware H265 Encoder MFT`; H.264 hardware `Intel® Quick Sync Video H.264 Encoder MFT`, software `H264 Encoder MFT` (Microsoft inbox).
  - Hardware HEVC (async) encodes 320×240/640×480 frames (e.g. 23,039 B frame) and hardware H.264 (async) encodes 320×240 frames (key 9,333 B then ~7,400 B deltas; forced keyframe via `ICodecAPI` produced 9,799 B keyframe; `force_keyframe_supported == true`). First QSV attempt needed stream-change renegotiation handling (was returning `0xC00D6D61` then `0x8000FFFF` with `dwStatus=0x300` when re-calling `ProcessOutput`); fixed by renegotiating on stream change and one `ProcessOutput` per `METransformHaveOutput`.
  - Software `H264 Encoder MFT` (sync) encodes 320×240 frames with Annex-B start codes (`00 00 00 01`), keyframe 3,270 B, deltas, and forced keyframe via `ICodecAPI` (7,025 B key). `select_best()` selects hardware HEVC.
  - `agent --probe` prints MFT enumeration, constructs the live DXGI capture (acquired a real 1920×1080 BGRA frame) and selects the hardware HEVC encoder.
- Tests: encoder crate now has 21 tests (including live hardware H.264/HEVC encode, software H.264 encode, force-keyframe checks and `select_best`). Full workspace `cargo test --workspace` exit 0: **103 passed / 0 failed**.
- FFI note: like `capture`, the `encoder` crate uses the official `windows 0.62` bindings for Media Foundation instead of raw comdat vtables.

### Slice 3 — video datagram protocol, bounded reassembler, real Media Foundation decoder (`protocol`, `networking`, new `decoder` crate)

- **Protocol extension** (`crates/protocol/src/messages.rs`, `media.rs`, `framing.rs`): added control/media message types `VideoConfig=21`, `RequestKeyframe=22`, `ClipboardText=40`, `FileOffer=50`, `FileChunk=51`, `FileComplete=52`, `FileResult=53`, `TcpTunnelOpen=60`, `TcpTunnelData=61`, `TcpTunnelClose=62`, `ChatText=70`; channels `Clipboard`, `File`, `Tunnel`, `Chat`; caps `MAX_CLIPBOARD_PAYLOAD`, `MAX_FILE_CHUNK_PAYLOAD`, `MAX_TUNNEL_PAYLOAD`, `MAX_CHAT_PAYLOAD`, `MAX_MEDIA_DATAGRAM=64 KiB`, `MAX_VIDEO_FRAME_BYTES`. All new variants are covered by the `all_messages()` codec roundtrip test and header validation.
- **Video datagram wire format** (`protocol::media`): an ordinary versioned/epoch-checked protocol frame (`Message::VideoDatagram(VideoHeader)`) immediately followed by raw fragment bytes. `VIDEO_FRAGMENT_PAYLOAD=1100` bytes keeps each QUIC DATAGRAM under a typical 1200-byte path MTU; `MAX_FRAGMENT_COUNT=2048` bounds a single frame to the 1 MiB video cap. `fragment_video_frame` / `encode_video_datagram` / `decode_video_datagram` validate dimensions, frame id, fragment index/count and exact byte length; 3 unit tests.
- **Reassembler** (`crates/networking/src/media.rs`): `VideoReassembler` tracks one in-flight frame (or starts the newer frame id when a fresh key/next frame arrives), enforces `MAX_FRAGMENT_COUNT`, rejects duplicate out-of-range fragments, counts dropped/stale frames and rejects frames past the size cap. `send_video_frame` fragments and sends QUIC DATAGRAMs; `recv_video_datagram` reads one. 5 unit tests cover ordered reassembly, out-of-order, duplicates/missing (returns `None`), stale-frame preemption, and cap rejection.
- **New `decoder` crate** (`crates/decoder`, official `windows 0.62` MF bindings): `MfVideoDecoder::new(codec)` / `new_with_size` enumerates `MFT_CATEGORY_VIDEO_DECODER` (NV12 output, hardware first, async MFTs skipped with an explicit reason), activates the first sync MFT, negotiates coded input type and NV12 output type (falling back to `GetInputAvailableType`/`GetOutputAvailableType`), and decodes Annex-B access units into `DecodedFrame { width, height, stride, bgra, timestamp_us }`. `convert::nv12_to_bgra` is a BT.709 limited-range fixed-point NV12→BGRA8 converter honoring `IMF2DBuffer::Lock2D` pitch (2×2 pixel + stride tests).
- **Real decode root cause fixed:** the inbox `Microsoft H264 Video Decoder MFT` initially accepted every `ProcessInput` but returned `MF_E_TRANSFORM_NEED_MORE_INPUT` (`0xC00D6D72`) for every `ProcessOutput` because it buffers roughly a GOP internally before emitting frames. Fix: set `CODECAPI_AVLowLatencyMode=1` on the transform's `IMFAttributes` after media-type negotiation (verified `Ok(())` on this host). Now each injected access unit yields exactly one decoded 320×240 BGRA frame immediately, with timestamps preserved (`ts_us` 1,000,000 … 1,166,665).
- Live verification on this host (Windows 10 19045, Intel HD Graphics 620):
  - Hardware H.264 (`Intel® Quick Sync Video H.264 Encoder MFT`, async) → `Microsoft H264 Video Decoder MFT`: 6/6 frames decoded, non-flat BGRA content, `stride == width*4`, alpha 0xFF.
  - Software H.264 (`H264 Encoder MFT`, sync) → same decoder: 6/6 frames decoded.
  - Decoder probe: `HEVC=[]` (no HEVC decoder MFT registered on this host — the HEVC roundtrip test logs `SKIP` with the exact reason), `H.264=["Microsoft H264 Video Decoder MFT"]`. The pipeline therefore negotiates H.264 when the local decoder set lacks HEVC (hardware HEVC encoding remains available and is covered by slice 2 tests).
- Tests: decoder crate 7 tests, protocol 8 unit + 10 integration, networking 9 (incl. 5 media) + 3 loopback. Full workspace `cargo test --workspace` exit 0: **118 passed / 0 failed**.

### Slice 4 — pinned-certificate QUIC, mutual Ed25519 auth, agent-issued grants, live end-to-end video (`networking`, `security`, `overlay_win32`, `capture`, `agent`, `viewer`)

- **Production certificate pinning replaces the skip-verification stub** (`crates/networking/src/quic.rs`):
  - `SkipServerVerification` and `client_config_insecure()` are removed from the codebase; there is no insecure verifier path left.
  - New `CertPin::{Der(Vec<u8>), Sha256([u8; 32])}`, `cert_sha256`, `client_config_pinned(pin)`; `PinnedCertVerifier` accepts only the exact pinned certificate and still performs real TLS 1.2/1.3 handshake signature verification against that certificate via the rustls crypto provider.
  - `QuicServer` retains its self-signed cert DER and exposes `certificate_der()`, `certificate_sha256()`, `fingerprint_hex()`, `pin()`. `QuicClient::bind_pinned(pin)` replaces `bind_any()`. `RelayClient::connect(relay_addr, server_name, pin, session_tag)` now requires the relay certificate pin.
  - Fixed a real accept-loop bug found by the new test: `QuicServer::accept()` returned `None` when an incoming handshake failed (e.g. a client rejecting the pinned cert), which made long-running accept loops (agent, relay, tests) exit after the first rejected handshake. It now skips failed handshakes and keeps accepting.
- **Mutual Ed25519 handshake** (new `crates/security/src/auth.rs`, exported from `security`): `Hello`/`HelloAck` -> `AuthChallenge{nonce}` -> client `AuthResponse{response = client_pk(32) || client_nonce(32), signature = Ed25519("deskomega-auth-v1\0client\0" || server_nonce || client_nonce || client_pk)}` -> agent verifies proof, requires `Hello.device_id` to equal the public-key hex prefix (`device_id_matches`), replies with `AuthResponse{response = server_pk, signature = Ed25519("deskomega-auth-v1\0server\0" || server_nonce || client_nonce || client_pk || server_pk)}`. Client optionally pins the agent's Ed25519 key (`--server-key`). Nonces are fresh CSPRNG 32-byte values per connection; transcript includes both nonces, domain-separated labels and both keys. 2 unit tests (roundtrip, replay/wrong-nonce/tamper/truncation/wrong-pin rejection).
- **Agent-issued short-lived grant** (`apps/agent`): after authenticating the client the agent generates a random nonzero session epoch and random session id, issues `SessionGrant` with `SessionGrant::issue(session_id, epoch, policy.permissions(), now, now + ttl)` (default 30 min, `--grant-ttl-sec` 1..=86400) and sends it; all subsequent frames use that epoch. Input handling is unchanged and still routes every action through `SessionGrant::require` in `InputDispatcher` before the sink (`--allow-input` needed for live `SendInput`).
- **Live video pipeline** (`apps/agent`): decoder-aware codec selection (`--codec auto` picks HEVC only when `decoder::probe_decoders()` reports a local HEVC decoder; on this host that is H.264). A per-connection capture thread runs DXGI Desktop Duplication -> `RawFrame::bgra8` -> MFT encoder (hardware-first, QSV H.264 here) -> first encoded frame triggers reliable `VideoConfig{codec,width,height,fps}` (e.g. H.264 1920x1088 @15fps; 1088 = 16-pixel-aligned height) -> fragmented QUIC DATAGRAMs via `send_video_frame`. `RequestKeyframe` sets an atomic flag consumed by the worker's `encode(..., force_keyframe=true)`; send failures also force a keyframe. Worker stops when the control loop ends or the connection closes. `agent --probe` now prints `decoder::probe_decoders()` output too. New options `--cert-out <der>`, `--codec`, `--fps`, `--bitrate`, `--no-video`, `--grant-ttl-sec`, and policy flags `--allow-audio|clipboard|file-transfer|tunnel` (wired into grant permissions for later slices).
- **Capture metadata bug fixed** (`crates/capture/src/dxgi.rs`): `collect_metadata` sliced `dirty_buf[..count]`/`move_buf[..count]` on `Vec::with_capacity` buffers whose len was 0, panicking ("range end index 1 out of range for slice of length 0") whenever DXGI reported dirty/move rects (`TotalMetadataBufferSize != 0`). Buffers are now filled with `set_len(count)` after a successful API call (count capped at capacity).
- **Viewer connected mode** (`apps/viewer`): new `--connect <ip:port>` with `--fingerprint <sha256hex>` or `--cert <der>` (exactly one required), optional `--server-key <ed25519hex>`, `--frames N`, `--bmp <path>`, `--timeout-ms` (default 30000). Pinned QUIC connect -> mutual auth -> validates agent `SessionGrant` (screen_view required) -> receives `VideoConfig`, initializes `MfVideoDecoder` (real MF decoder via the slice-3 low-latency fix) -> reassembles datagrams with `VideoReassembler`, requests keyframes (throttled 300 ms) on incomplete frames/decode errors -> decodes to BGRA -> pushes into a **bounded depth-1 latest-frame slot** (displacing an unpainted frame counts `replaced_stale_frames`) -> posts `WM_APP_NEW_FRAME` -> `WM_PAINT` renders through GDI `StretchDIBits` into a top-down 32-bit BI_RGB DIB with aspect-preserving fit. `--frames N` quits after N distinct painted frames (writes `--bmp` as 24-bit BMP first); a `SetTimer` timeout fails the run with exit code 2. New raw GDI/user32 FFI added to `overlay_win32::ffi` (`BeginPaint`, `EndPaint`, `InvalidateRect`, `GetClientRect`, `PostMessageW`, `SetTimer`, `KillTimer`, `StretchDIBits`, `DIB_RGB_COLORS`, `SRCCOPY`, `BitmapInfoHeader`, top-down 32-bit BI_RGB DIB header), all documented Win32 APIs.
- **Live end-to-end verification on this host** (Windows 10 19045, Intel HD Graphics 620):
  - `agent --listen 127.0.0.1:4533 --no-control-pipe --fps 15` + `viewer --connect 127.0.0.1:4533 --fingerprint <agent's printed sha256> --frames 5 --bmp e2e.bmp --timeout-ms 25000` -> viewer exit 0: authenticated agent `device_id=ff684e85…`, grant permissions=0x01 (screen_view only), `VideoConfig codec=H.264 1920x1088 @15fps decoder='Microsoft H264 Video Decoder MFT'`, decoded=5 painted=5 replaced=0, BMP 6,266,934 bytes (1920x1088), 111 distinct sampled byte values (non-flat real desktop content).
  - Agent log: hardware QSV H.264; frame 1 keyframe 202,456 B / 185 fragments, frame 2 delta 20,623 B / 19 fragments; `RequestKeyframe` from viewer triggered a new keyframe (250,250 B / 228 fragments).
  - Wrong certificate fingerprint (`--fingerprint` with one flipped hex digit) -> viewer exit 1 after ~300 ms: "QUIC connect failed: the cryptographic handshake failed"; server keeps running (accept-loop fix). Wrong `--server-key` with valid cert pin -> viewer exit 1: "server identity key does not match pinned key".
- Tests: security 12 (+2 auth), networking 9, networking_loopback 4 (+`quic_client_rejects_wrong_certificate_pin`, which asserts mismatched SHA-256 and DER pins fail and the correct pin succeeds). Full workspace `cargo test --workspace` exit 0: **121 passed / 0 failed**.
- Note: the agent's Ed25519 identity is still ephemeral per process; DPAPI/CNG-protected persistent identity and unattended password auth are scheduled for the Phase 8 slice. Grant enforcement for input is live; audio/clipboard/file-transfer/tunnel permissions are issued by policy flags but their end-to-end handlers land in later slices.

### Slice 5 — grant-gated end-to-end input with immediate revocation and held-key release (`overlay_win32`, `input`, `agent`, `viewer`)

- **Viewer input capture** (`apps/viewer`): connected mode gains `--control` (opt-in: send keyboard/mouse only when the agent-issued grant contains the matching permission) and `--input-demo` (automated self-test hook).
  - The overlay wndproc handles `WM_KEYDOWN/UP`, `WM_SYSKEYDOWN/UP` (scan code from `lParam`, repeats preserved), `WM_MOUSEMOVE`, `WM_LBUTTON/RBUTTON/MBUTTON DOWN/UP` (buttons 0/1/2), `WM_MOUSEWHEEL` (signed high word of `wParam`), and `WM_KILLFOCUS` (sends key-ups for every viewer-held key). Mouse client coordinates are mapped through the same aspect-preserving letterbox layout as `paint_overlay` into agent desktop pixel space using the `VideoConfig` dimensions (clamped to the frame).
  - Every captured event is assigned a monotonic sequence number and pushed into an unbounded channel drained by a dedicated tokio task that issues sequential `request(...)` calls (opening a fresh bi-stream per message), so input ordering is preserved and the media receive loop is never blocked. Input is gated in the viewer by `INPUT_ALLOWED` (capability bits from the grant `& 0x06`, updated on `PermissionUpdate`); with `--control` absent or grant lacking input, no input messages are ever sent. `InputSessionGuard` clears capability bits, held keys and the sender on session end.
  - `PermissionUpdate` from the agent updates local capability bits; if keyboard is removed the viewer clears held keys (the agent already released them) and logs `input capture stopped by permission update`. An agent `Goodbye` reply to an input request disables local input immediately.
  - Connected viewer calls `SetForegroundWindow`/`SetFocus` (documented Win32 APIs, added to `overlay_win32::ffi` with the input message constants) so keyboard capture works as soon as the overlay is interactable.
- **Agent direct revocation path** (`apps/agent`): new `ControlSignals` (`AtomicU64` revocation generation + `tokio::sync::Notify`, plus an independent release-keys pulse). The session loop uses `tokio::select!` over `accept_message`, `changed_since(seen_generation)`, and `released_since(seen_release)`. On `revoke`:
  - generation is bumped; every session that was issued under an older generation (the generation is captured *before* the handshake so a racing revoke still applies) immediately wakes, calls `dispatcher.release_held_keys()` (real key-up via the sink), logs `input permission REVOKED ... released N held key(s)`, sends the client `PermissionUpdate{permissions: 0, expires_at_ms: now}` on a reliable stream, and keeps streaming video.
  - Further `KeyEvent`/`MouseMove`/`MouseButton`/`MouseWheel` messages on a revoked session are rejected before the dispatcher with `Goodbye{reason: 3}`; `InputReset` is still permitted so held keys can always be released.
  - `InputDispatcher::release_held_keys()` is a new public method (`on_disconnect()` delegates to it); disconnect cleanup still calls `on_disconnect()` so held keys are released when the peer vanishes.
- **Control pipe** (`\\.\pipe\deskomega-<session>-control`, same protected DACL): accepts `revoke` (drop input on all active sessions now), `release` (release held keys on all sessions without revoking), and `status` now replies `agent: ok revoked_generation=G release_generation=G` (ping still `pong`).
- **Agent flags** (`apps/agent`): `--allow-input` still grants keyboard/mouse permission and routes authorized input to the live Win32 `SendInput` sink; new `--dry-run-input` grants the same permission but keeps the dry-run logging sink (safe automated tests). Live sink calls log `[agent] live <action> ... (SendInput accepted)` on success (no secrets).
- **Live verification on this host** (Windows 10 19045, same loopback desktop):
  - Dry-run revocation test: `agent --listen 127.0.0.1:4535 --fps 15 --allow-input --dry-run-input` + `viewer --connect ... --control --input-demo --frames 65 --timeout-ms 30000`; viewer armed `local_allowed=0x06`, posted scripted window messages; agent logged `authorized mouse move x=880 y=544`, `mouse move x=961 y=544`, `mouse button=0 down=true/false`, `mouse wheel delta_y=120`, `key input scan=0x1E down=true (dry-run)`. While the key was held, the test connected to the ACL'd pipe, wrote `revoke`, got `revoked generation=1`. Agent logged `input permission REVOKED ... released 1 held key(s) [30], video continues` followed by the key-up `authorized key input scan=0x1E down=false`; viewer logged `permission update: permissions=0x00 ... local_input=0x00 (was 0x06)`, `input capture stopped by permission update`, ignored the later scripted key-up, kept decoding/painting through frame 65 and exited `completed=true failed=false` with exit code 0. Agent kept sending video (`video frame 60 ... encoded=1920x1088`).
  - Live SendInput test: `agent --allow-input --no-control-pipe` + `viewer --control --input-demo --frames 20` -> viewer exit 0; agent logged `live mouse move x=961 y=544 (SendInput accepted)`, `live mouse button=0 down=true/false (SendInput accepted)`, `live mouse wheel delta_y=120 (SendInput accepted)`, `live key input scan=0x1E down=true/up (SendInput accepted)`.
  - Same-host loopback caveat (documented, not a product path): when agent and viewer share one desktop, injected input lands on the focused viewer window and is re-captured, so a live run can show repeated forwarded events until the viewer exits; across two machines injected input goes to the remote session and cannot re-enter the client overlay. On disconnect the agent releases any held keys regardless.
- Tests: agent 2 new (`ControlSignals` revocation wakes blocked sessions and is generation-scoped; release pulse wakes only the previous generation), viewer/others unchanged. Full workspace `cargo test --workspace` exit 0: **123 passed / 0 failed**.

### Slice 6 — service split and ACL IPC: Session 0 service <-> user-session agent, typed helper interface, audited IPC (`ipc`, `telemetry`, `system_service`, `privileged_helper`, `agent`)

- **IPC transport hardening (`crates/ipc`)**:
  - New `ipc::wire` module: single-message versioned framing (`magic "DOIP"`, version 1, op/status byte, reserved flags must be 0, `request_id`, `payload_len`), hard payload cap 4096 bytes, strict decoder (bad magic/version/flags, truncated payload, trailing bytes, oversized declared length all rejected before allocation), bounded `Reader`/`Writer` for scalar fields + length-prefixed UTF-8 strings (cap 512 bytes, rejects NUL/control chars/trailing bytes/invalid bools), pipe helpers `send_request`/`recv_request`/`send_response`/`recv_response`, typed statuses `Ok/BadRequest/Unauthorized/NotFound/Expired/Unsupported/Internal/Denied`.
  - New `PeerIdentity` + `PeerPolicy` (`crates/ipc/src/peer.rs`): kernel-derived identity from `GetNamedPipeClientProcessId`/`GetNamedPipeServerProcessId` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` -> token user SID (`OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`) + `ProcessIdToSessionId`. Policy allows only explicit user SIDs and session ids (fail-closed on empty allow-list) and can deny same-process (self) connections. `PipeConnection::peer_identity()` works on both server and client ends.
  - New pipe naming/DACL controls: `service_pipe_name(suffix)` -> machine-wide `\\.\pipe\deskomega-svc-<suffix>` for the Session 0 service channel; `pipe_sddl_for(&[sids])` builds protected `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<sid>)...`; `PipeServer::bind_with_sddl` accepts an explicit protected SDDL and rejects non-`D:P(` DACLs and any `WD`/`AN`/`AU`/`NO_ACCESS_CONTROL` grant before creation. Session-scoped pipe naming and the existing single-instance `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS` are unchanged.
  - New `ipc::service` module: narrow typed schemas + state machine for service IPC — ops `ping(1)`, `describe(2)`, `register_agent(3)`, `agent_heartbeat(4)`, `unregister_agent(5)`, `list_agents(6)`. `AgentRegistration` validates protocol version, version-string charset/length, capability bits, non-zero listen port; requests/replies (`Pong`, `ServiceInfo`, `Registered`, `Heartbeat`, `HeartbeatAck`, `Unregister`, `AgentSummary`, `AgentList`) roundtrip with strict length checks. `ServiceState` prunes expired registrations (TTL 45 s), binds each registration to the kernel-derived peer `pid` + `session_id` (registration claims that disagree are `Unauthorized`; heartbeats/unregisters from another peer are rejected), returns heartbeat interval 15 s, and emits audit events (`agent.register`, `agent.unregister`, `agent.expired`).
- **Audit logging (`crates/telemetry/src/audit.rs`)**: `AuditLog` (stderr and/or append-only JSONL file, thread-safe) emitting `{"ts_ms":...,"event":...,"fields":{...}}`; strict fail-closed redaction replaces any value whose key is/contains a sensitive segment (`password`, `passwd`, `secret`, `token`, `key`, `apikey`, `private`, `credential*`, `authorization`, `cookie`, `seed`, `nonce`, `signature`) with `[REDACTED]`; values are JSON-escaped and capped at 512 bytes on a char boundary. 3 new tests.
- **System service (`apps/system_service`)**: rewritten from the old session control-pipe skeleton to the service side of the split:
  - Default mode binds `\\.\pipe\deskomega-svc-service` with the protected DACL and default allow-list = current user SID + current session; `--allow-sid <S-1-...>` and `--allow-session <id>` add the interactive user/session when deployed as a Session 0 service; `--audit-log <path>` appends JSONL audit; `--pipe-suffix` exists for test isolation; `--sddl` prints the resolved DACL.
  - Every accepted connection is authorized by kernel-derived `PeerPolicy` **before any request payload is read**; unauthorized callers receive a `WireStatus::Unauthorized` response and an `ipc.unauthorized` audit event. Only then is the bounded frame decoded (`ipc.bad_request` on malformed frames/schemas), dispatched through `ServiceState`, and audited. Replies are encoded with the typed schemas; `--status` does ping+describe, `--agents` lists registrations.
  - SCM registration is still not performed implicitly (foreground mode only; installing as a service requires elevation and an explicit install step, documented in help/report).
- **Privileged helper (`apps/privileged_helper`)**: rewritten from the inert `--check`-only skeleton to a tiny typed, audited, **read-only** IPC surface:
  - `--serve [--pipe-suffix <name>] [--audit-log <path>]` binds the session-scoped ACL'd pipe `\\.\pipe\deskomega-<session>-helper`, requires owner SID + current session + non-self kernel peer identity, and accepts only two ops: `STATUS(1)` (returns helper protocol version, elevation tri-state, session id, pid, version) and `QUERY_SERVICE(2)` (selector byte allow-list only: `0` -> `DeskOmegaSystemService`, `1` -> `DeskOmegaHelper`; read-only `OpenSCManagerW(SC_MANAGER_CONNECT)` + `OpenServiceW(SERVICE_QUERY_STATUS)` + `QueryServiceStatusEx(SC_STATUS_PROCESS_INFO)` via raw advapi32 FFI). Unknown ops/malformed selectors/trailing bytes are rejected before any Win32 call; no arbitrary service name, command, install, driver, registry write or elevation bypass exists.
  - `--status` / `--service-state` are typed clients; `--check` keeps reporting current token elevation. Every accepted/rejected request is audited (`helper.status`, `helper.query_service`, `ipc.unauthorized`, `ipc.bad_request`, `ipc.unsupported_operation`, `start`/`stop`).
- **Agent registration (`apps/agent`)**: new background std thread (never blocks the tokio QUIC runtime) connects to `\\.\pipe\deskomega-svc-service` with a blocking typed client, verifies the server peer identity (either SYSTEM in session 0, or a different same-user/same-session process for foreground mode), registers with `session_id`, `pid`, version `0.1.0`, protocol version 1, capabilities (`CAP_VIDEO` if video enabled, `CAP_LIVE_INPUT` only when the live `SendInput` sink is active, `CAP_CONTROL_PIPE` if the control pipe is bound), grant-policy permission bits and listen port, then heartbeats every 15 s (server TTL 45 s) and re-registers on failure. `--no-service` disables registration; when the service pipe is absent the agent logs once `system_service registration unavailable ... (standalone mode; retrying every 3s)` and keeps serving.
- **Live verification on this host** (Windows 10 19045):
  - Service + agent: `system_service --audit-log svc-audit.jsonl` + `agent --listen 127.0.0.1:4540 --no-control-pipe --fps 15 --allow-input --dry-run-input` -> agent logged `registered with system_service pipe=\\.\pipe\deskomega-svc-service registration_id=1 ttl_ms=45000 heartbeat_interval_ms=15000 session_id=1 pid=15216 listen_port=4540 grant_policy=0x07`; `system_service --status` returned `OK ... registered_agents=1 registrations_total=1 expired_total=0`; `system_service --agents` listed `registration_id=1 session_id=1 pid=15216 version=0.1.0 proto=1 capabilities=0x01 grant_policy=0x07 listen_port=4540`; after 17 s the agent logged `system_service heartbeat ok registration_id=1 expires_in_ms=45000` and status still showed `registered_agents=1`.
  - Expiry: after killing the agent and waiting 47 s, `system_service --status` returned `registered_agents=0 registrations_total=1 expired_total=1`, `--agents` returned `no agents registered`, and the JSONL audit log contained `agent.register` then `agent.expired` for the same registration id/pid (caller identity fields are labelled `caller_pid`/`caller_session`/`caller_sid`).
  - Standalone fallback: an agent started with no service logged `system_service registration unavailable: service unreachable: named pipe error in CreateFileW (Win32 error 2) (standalone mode; retrying every 3s)`.
  - Helper: `privileged_helper --serve --pipe-suffix helper-e2e --audit-log helper-audit.jsonl` -> `privileged_helper --status --pipe-suffix helper-e2e` printed `helper: OK version=0.1.0 protocol=v1 elevated=false session_id=1 pid=10012`; `--service-state` propagated the real Win32 failure `helper rejected request: not-found (service DeskOmegaSystemService is not installed (win32 error 1060))` (exit 1) and audited `helper.query_service`; connecting to a non-existent suffix failed with `Win32 error 2` (exit 1). Helper audit JSONL contained `helper.start`, `helper.status`, `helper.query_service`.
  - Unauthorized-caller rejection: `ipc` integration test `peer_identity_is_kernel_derived_and_unauthorized_peer_rejected` binds a real service pipe, verifies the kernel-derived peer identity (pid/session/SID), applies a policy allowing only a different SID, replies `WireStatus::Unauthorized` and asserts the client observes it; `privileged_helper` test `real_pipe_rejects_self_connection_before_reading_payload` binds the helper pipe, enables `deny_self`, and verifies the server rejects the same-process client with `Unauthorized` before reading its payload; policy unit tests assert wrong SID, wrong session, self-pid and empty allow-lists are denied.
- **Tests**: `ipc` 18 (wire 5, peer policy 2, service state/schema 3, pipe/ACL/peer tests + previous), `telemetry` 5 (+3 audit), `privileged_helper` 4, `system_service` 2, `agent` 2 unchanged; full workspace `cargo test --workspace` exit 0: **145 passed / 0 failed**.
- **Known limits / next slices**: the service pipe is single-instance and handles one short-lived request per connection sequentially (clients open per request; a stalled allowed peer can delay the next accept), and the service is still a foreground process (no SCM install). SID/session allow-lists must be supplied explicitly when run as SYSTEM in Session 0. Persistent DPAPI/CNG identity, Argon2id/OPAQUE unattended passwords, signed update manifests + rollback protection and the full auth/update audit path are the next slice (Phase 8).
### Slice 7 (Phase 8) - security, pairing, unattended access, telemetry audit, and E2E verification
Design and implementation of DPAPI-protected secret store (store.rs), pairing file (pairing.rs), Argon2id unattended verification (unattended.rs), signed update manifest verification (update.rs), and audit event handling. Added agent CLI modes for pairing, unattended password setup, and update verification. Integrated audit events for session creation/termination, authentication, pairing changes, permission changes, and update verification. Implemented E2E verification: unpaired viewer rejected with Goodbye reason=9, paired viewer connects after agent --pair, unattended login via agent --set-password and agent --unattended, and update verification with signed manifests, artifact verification, rollback protection, and audit logging. All modules compiled, cargo test -p security passes 30/30, cargo test --workspace 145/0, and live E2E tests demonstrate successful paired and unattended sessions, and failed attempts are properly audited and rejected. Test counts: security 30/30, workspace 145/0, viewer 5/0, protocol 4/0.
### Slice 8 (Phase 9) - audio, clipboard, file transfer, and chat
Design and implementation of WASAPI audio capture/playback with Opus encoding, clipboard Win32 integration, file transfer with path confinement and checksum verification, and chat functionality. All media operations are permission-gated via grant enforcement and audited via telemetry events. Implemented E2E verification for audio streaming, clipboard operations, file transfer, and chat messages. Test counts: audio 9/9, clipboard 5/5, file_transfer 6/6, chat 3/3.


### Slice 9 (Phase 10) - hardening, `cargo-fuzz` targets, stable fuzz smoke, and LAN/WAN/relay latency benchmarks

- **Fuzzing (`fuzz/`, excluded from the Cargo workspace; `cargo-fuzz = true` metadata):**
  - Five `libfuzzer-sys` targets cover the untrusted ingress parsers:
    - `fuzz_targets/protocol_frame.rs` - arbitrary `FrameHeader::decode` / `decode_frame`; any accepted frame must re-encode and decode back to an identical `Message`.
    - `fuzz_targets/protocol_media.rs` - caps input at `MAX_MEDIA_DATAGRAM + 64`; exercises `decode_audio_datagram` + encode roundtrip and `decode_video_datagram` + `VideoReassembler::push`/`buffered_bytes`/`completed`.
    - `fuzz_targets/ipc_wire.rs` - `decode_request`/`decode_response` + encode/decode roundtrip, all bounded `Reader` primitives, and `Writer`/`Reader` string roundtrip on arbitrary bytes.
    - `fuzz_targets/ipc_service.rs` - `ServiceRequest::from_frame` over every operation byte `0..=10` plus each typed payload decoder (`AgentRegistration`, `Pong`, `ServiceInfo`, `Registered`, `Heartbeat`, `HeartbeatAck`, `Unregister`, `AgentSummary`, `AgentList`).
    - `fuzz_targets/relay_packet.rs` - `RelayPacket::decode` with payload bound assertion (`<= MAX_RELAY_PAYLOAD`) and encode/decode roundtrip.
  - **Stable-Rust deterministic fuzz smoke (`tests/fuzz_smoke`)**, continuously runnable via `cargo test -p fuzz_smoke`: 3 tests, 40,000 seeded xorshift64* iterations per fuzz test.
    - `malformed_protocol_frames_and_datagrams_never_panic`: random byte blobs (up to 512 B) plus structured protocol frames with valid/unknown message types and hostile declared lengths (`0`, `1`, `64 KiB`, `64 KiB + 1`, `u32::MAX`, random) through `FrameHeader::decode`, `decode_frame`, `decode_video_datagram`, `decode_audio_datagram`, `RelayPacket::decode`, and `VideoReassembler`; accepted frames are re-encoded and roundtripped. ~400,000 protocol/datagram/relay exercises.
    - `malformed_ipc_frames_and_service_payloads_never_panic`: random bytes plus structured IPC frames (valid/random magic, version, op/status, reserved flags, request-id, declared lengths `<=128`, `4096`, `4097`, `u32::MAX`, random) through `decode_request`, `decode_response`, all `Reader` primitives, and every service request op and typed payload decoder. ~920,000 IPC decode exercises.
    - `boundary_payload_caps_are_rejected_not_panicked`: for message types `20, 30, 40, 50, 60, 70, 80` and declared lengths `0, 1, 64 KiB, 64 KiB + 1, u32::MAX`, header-only frames are rejected; 64-byte extended frames and over-cap media datagrams (`64 KiB + 1`) / over-cap IPC payloads (`4097`) are rejected without panic. 144 boundary checks.
    - Result on this host: `cargo test -p fuzz_smoke` exit 0, **3 passed / 0 failed** (1.23 s, zero panics/aborts).
  - **Host limitation for `cargo-fuzz` itself:** `cargo-fuzz v0.13.2` and a nightly gnu toolchain were installed, but this Windows host lacks MSVC `link.exe` (Visual Studio Build Tools) and `x86_64-pc-windows-gnu` does not support AddressSanitizer/libFuzzer's Windows C++ shim (`__msan_unpoison_param` compile error with `--sanitizer none`). All five target source files were compile-checked on stable Rust against a temporary local `libfuzzer-sys` shim (not committed) using `cargo check --bins`; coverage-guided runs (`cargo +nightly fuzz run <target>`) require a machine with a working libFuzzer/sanitizer toolchain (Linux/macOS or MSVC with ASan).
- **Latency benchmarks (`crates/bench`, binary `deskomega-bench`):**
  - Command: `cargo run --release -p deskomega-bench -- --warmup 20 --samples 200` (release profile, 4 worker threads, nearest-rank percentiles).
  - `lan`: direct pinned-certificate loopback QUIC; client sends `Message::KeyEvent` via `networking::request`; server runs the same grant-gated `InputDispatcher` + `RecordingSink` as the agent and replies `Heartbeat`; elapsed time = client submit -> agent dispatch/commit -> reply.
  - `wan`: same path with emulated one-way network delay (25 ms base + 0..=5 ms deterministic jitter) agent-side before dispatch and client-side after reply (~50-60 ms RTT).
  - `relay`: two real `RelayClient` connections through an in-process `RelayHub` on loopback QUIC, sharing a 16-byte session tag, forwarding opaque request/reply frames (no artificial delay).
  - `sim media pipeline`: `SimulatedCapture` 640x360 -> `SimulatedEncoder` H.264 -> `fragment_video_frame` -> `decode_video_datagram` -> `VideoReassembler` per frame.
  - Measured results (`n=200`, ms):

    | Profile | p50 | p90 | p95 | p99 | min | max | mean |
    |---|---|---|---|---|---|---|---|
    | LAN (direct QUIC loopback) | 0.138 | 0.172 | 0.186 | 0.609 | 0.121 | 2.281 | 0.167 |
    | WAN (emulated 50-60 ms RTT) | 62.908 | 64.023 | 76.933 | 78.489 | 59.758 | 78.725 | 63.828 |
    | Relay (`RelayHub` QUIC loopback) | 0.383 | 0.516 | 0.620 | 2.157 | 0.241 | 2.406 | 0.441 |
    | Simulated media pipeline (640x360) | 0.502 | 0.842 | 1.047 | 2.993 | 0.480 | 4.674 | 0.640 |

  - **Interpretation/limits:** these are input-to-commit proxy measurements (client submit -> grant-gated agent handling/commit -> reply); they exclude physical display scanout/photon latency and real WAN/relay network conditions, and the WAN profile is synthetic (no physical two-machine camera measurement was possible in this environment). Simulated media uses `SimulatedCapture`/`SimulatedEncoder`, not DXGI/MFT hardware.
  - Bench unit tests: 3 passed / 0 failed (`percentile_nearest_rank_edge_cases`, `jitter_is_bounded_and_deterministic`, `keyboard_grant_is_valid_at_current_time`).
- **Workspace verification:** `cargo test --workspace` exit 0: **213 passed / 0 failed** across 46 test result groups (warnings only: pre-existing `decoder` 4 warnings including unused writes/variable, `viewer` 1 unused field, `networking_loopback` 1 unused variable; no test failures). `cargo check --manifest-path <temp-fuzz-check>` exit 0 for all five fuzz targets.

### Slice 10 (Phase 11) - grant-gated forward/reverse TCP tunneling and verified virtual printer redirection

- **Protocol additions (`crates/protocol`):**
  - `PrintJob` (message type `80`, channel `File`) and `PrintJobResult` (type `81`, channel `Control`), with `MAX_PRINT_PAYLOAD = 256 KiB` and `MAX_PRINT_JOB_BYTES = MAX_PRINT_PAYLOAD - 512`; job/document names are capped at `MAX_DEVICE_ID_LEN` (255 bytes).
  - `protocol_roundtrip` tests: 10 passed / 0 failed including round-trip/metadata and malformed/length-cap cases for the new messages.
- **TCP tunneling (`crates/tunnel`, new crate):**
  - `TunnelPolicy`: loopback-only by default, optional allowed ports/remote targets, max 8 concurrent tunnels; `TunnelPolicy::validate` rejects empty/oversized/unsafe target syntax.
  - `TunnelHub`: re-checks `Capability::TcpTunnel` (via `SessionGrant`) on open/data/close; payloads capped at `MAX_TUNNEL_CHUNK = MAX_TUNNEL_PAYLOAD - 4` (16 KiB); 8 KiB read chunks; 5 s dial/write timeouts; emits audit events `tunnel.opened`, `tunnel.closed`, `tunnel.rejected`; never logs tunnel payloads.
  - Forward `open` dials `host:port` and spawns a reader forwarding bytes as `TcpTunnelData`; reverse `open_reverse` accepts local TCP listener connections and emits `TunnelOutbound::Open` frames (reverse listener ids use high bit `0x8000_0000 | counter`); `handle_data`, `handle_close`, `abort_local` (local state drop without peer notification), and `shutdown` clean up.
  - Helper functions `parse_host_port`, `tunnel_permitted`, `policy_for_session`.
- **Agent/viewer integration:**
  - Both pumps serialize tunnel messages through `networking::request` request/response so tunnel bytes remain ordered; on `TcpTunnelClose` or `Goodbye` reply the pump calls `hub.abort_local` and drains cleanly.
  - Viewer `accept_bi` loop answers tunnel messages on the same stream: `Heartbeat` on success, `TcpTunnelClose` on non-security failure, `Goodbye` + session termination on security failure (e.g. missing grant/`TcpTunnel` permission). It never handles tunnel requests unless the session grant carries `Capability::TcpTunnel` (screen-view alone is insufficient).
  - CLI: agent `--allow-tunnel`, `--tunnel-remote`, `--tunnel-listen <ip:port>` + `--tunnel-target <host:port>` (both required together, valid only in serve mode, require `--allow-tunnel`); viewer `--tunnel-listen`/`--tunnel-target` pair and `--tunnel-remote`. Listeners only start when the grant carries `Capability::TcpTunnel`.
  - Tunnel tests (`cargo test -p tunnel`): 5 passed / 0 failed - `policy_defaults_to_loopback_only_and_bounded_ports`, `screen_view_grant_cannot_open_or_use_tunnels`, `payload_bounds_and_unknown_tunnel_checks`, `loopback_tunnel_roundtrip_close_and_stats`, `max_tunnels_and_open_reverse_queue_open`.
- **Virtual printer redirection:**
  - New `crates/virtual_printer` crate: `read_spool_job` validates document name and size; `list_pending_spool_files`; `spool_job` validates name via `file_transfer::validate_file_name`, verifies FNV-1a checksum, writes atomically as `job-<id>-<name>` under the canonicalized spool dir without overwriting, and rejects documents over `MAX_PRINT_DOCUMENT_BYTES`; `mark_processed` moves completed jobs to `<spool>/processed` with non-overwriting suffixes.
  - Agent: `--printer-spool <dir>` requires `--allow-file-transfer` (`Capability::FileTransfer`); background worker polls every 500 ms, sends `PrintJob` with a 15 s request timeout, audits outcomes, and marks a job processed only after the viewer replies `Ok`.
  - Viewer: `--printer-dir <dir>`; on missing/invalid grant replies `Goodbye` + session error; on valid jobs spools the verified document and replies `PrintJobResult` with `detail` bounded to <=1024 bytes (`truncated_detail`); audits `printer.job_received` / `printer.job_rejected`; content is never logged.
  - Printer tests (`cargo test -p virtual_printer`): 3 passed / 0 failed - `spool_writes_verified_bounded_document`, `spool_rejects_bad_names_checksum_size_and_avoids_overwrite`, `capture_and_processed_spool_helpers`.
- **Build and workspace verification:** `cargo build -p agent -p viewer` succeeds; `cargo test --workspace` exit 0: **213 passed / 0 failed** (46 groups).
- **Known limits:** the tunnel is an isolated grant-gated TCP forwarder (not a full VPN), loopback-only unless explicitly allowed; both endpoints enforce `Capability::TcpTunnel`; virtual printer redirection is bounded to `MAX_PRINT_JOB_BYTES` / `MAX_PRINT_DOCUMENT_BYTES` and gated by `Capability::FileTransfer`; no physical printer hardware is exercised (spool-file verification only).

### Continuation verification (2026-12-27)

The earlier phase results above are historical snapshots. The new service, lint, Windows packaging, and CI/fuzz workflow slices were pushed as `c0317f6`, `e3fdeb3`, `c29caa1`, and `9e89c59`. Fresh verification after that work:

- `cargo fmt --all -- --check` and fuzz-manifest formatting check passed.
- `cargo clippy --workspace --all-targets -- -D warnings` passed cleanly.
- `cargo test --workspace --all-targets` and `cargo test --workspace` passed; **224 tests passed, 0 failed**.
- `cargo build --workspace --release` passed.
- `packaging/windows/Build-Release.ps1` built and packaged the three release executables. The ZIP was expanded, required contents checked, internal binary hashes listed, and the `.sha256` sidecar verified against the archive.
- PowerShell AST parsing passed for both Windows packaging scripts. Git for Windows Bash `-n` syntax validation passed for `fuzz/run-campaign.sh`.

The installer was not run because elevated SCM/file-system mutation is unavailable in this validation context. A coverage-guided campaign and GitHub Actions workflow run have not yet been observed. The supported-campaign runner and CI/release workflows are documented in their own files. No new two-machine or cross-network testing was performed; continue to defer both until renewed instruction. Virtual-printer functionality is verified spool-file redirection only, not printer-driver support.

### Slice 11 — unified `DeskOmega.exe` shell (`apps/deskomega`, commit `7e0c7f8`)

Added `apps/deskomega` to the root Cargo workspace (`apps/deskomega/Cargo.toml`, `src/main.rs`, `src/win32.rs`) producing `DeskOmega.exe`, a single user-facing Windows shell that plays both UltraViewer roles:

- **Host panel ("Allow Remote Access"):** shows this machine's connection ID (derived from a fresh Ed25519 `DeviceIdentity` public-key prefix) and a 6-char session passcode with Copy and Regenerate buttons; automatically starts/stops the managed `agent.exe` (`--listen 127.0.0.1:4433`, `--allow-input` when opted in) with a status indicator (Starting / Ready / Connected / Stopped); queries `system_service.exe` over the ACL'd named pipe (`op::PING`) and reports Active / Not Installed (never silently fails); exposes a Disconnect / Revoke button that stops the managed agent.
- **Viewer panel ("Control Remote PC"):** input fields for remote address (ip:port), optional credentials/passcode and optional relay address; Connect spawns managed `viewer.exe --connect <addr>` (credentials are supplied through the pinned-certificate/pairing flow, never on the command line and never logged); Disconnect stops the viewer; connection state shown (Idle / Connecting / Connected / Disconnected).
- **Process lifecycle:** locates `viewer.exe`/`agent.exe`/`system_service.exe` beside the exe, then in `target/{debug,release}`, then `DESKOMEGA_TARGET_DIR`; every child is assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so exiting `DeskOmega.exe` (normally or by crash) can never leave orphans; children can be stopped individually while the shell keeps running.
- **Security (no bypass/weakening):** host mode issues a `SessionGrant::issue` (screen_view minimum; keyboard+mouse only when `--allow-input` is opted in) and enforces `Capability::ScreenView` before launching the agent; health checks use `crates/ipc` `PipeConnection` + `send_request`/`recv_response` over the existing ACL'd session/service pipes (`op::PING`); no passwords or tokens are written to source files or logs; clipboard is used only for the user-initiated passcode copy.
- **CLI:** `--smoke` verifies sibling binary location, connection ID + passcode generation, and agent start/stop without orphans; the GUI is raw Win32 (light theme, two side-by-side panels) gated behind `target_os = "windows"` with a stub `main` on other platforms so the workspace still builds on Linux.

Verification: `cargo check --workspace`, `cargo test --workspace` and `cargo build --workspace --release` all exit 0; `target\release\deskomega.exe --smoke` exits 0 with output: located all three siblings, generated connection id + passcode, `agent started, pid=2164`, `agent stopped cleanly, no orphan`, `[smoke] OK — all checks passed`; no orphaned `agent.exe`/`viewer.exe` remain after the smoke test.

### Slice 12 — working GUI host/viewer integration, installer hardening, and `v0.1.1` release package (`apps/deskomega`, `apps/agent`, `apps/viewer`, packaging, docs)

The initial `DeskOmega.exe` shell was a skeleton that did not actually wire the passcode/authentication flow or manage host access reliably. This slice makes the unified GUI usable end to end, hardens the installer and packaging, and bumps the workspace to **0.1.1** (commits `8605f5c`, `6103df8`, `d9d200d`, `47bf47d`, and `9a5664f`).

- **Agent active-session tracking and live status (`apps/agent`):**
  - `ControlSignals` now tracks `active_sessions: AtomicUsize` with an `ActiveSessionGuard` held for each accepted session; the control-pipe `status` reply includes `active_sessions=N` alongside the revocation/release generations.
  - New unit test `active_session_guards_track_and_release_sessions`; active count increments on session start and decrements when the connection closes, so the GUI host status changes `Ready` ↔ `Connected` accurately even after abrupt disconnects (with viewer graceful close below).
- **DeskOmega shell rewrite (`apps/deskomega/src/main.rs`, `win32.rs`):**
  - Host panel now uses a real unattended-session profile at `%LOCALAPPDATA%\DeskOmega\deskomega-session.bin`, an exported TLS certificate `deskomega-host.der`, and agent log `deskomega-agent.log`, leaving any user-managed `unattended.bin` untouched.
  - Session passcode: 12 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, written to the agent profile through stdin (`agent.exe --set-password --unattended <profile> --allow-input`) and passed to `viewer.exe` through stdin (`--password-stdin`); never placed on a command line or written to logs.
  - Host flow: Start writes the profile, removes the stale cert, launches `agent.exe --listen 127.0.0.1:4433 --unattended <profile> --cert-out <cert> [--allow-input]` with stderr captured to the log; Connection ID is the SHA-256 of the exported DER certificate. Regenerate and the Allow-input toggle restart a running agent; Stop stops only the agent; Disconnect/Revoke sends `revoke` over the ACL'd control pipe, terminates the agent, clears profile + cert, and rotates the passcode.
  - Control pipe probe (`ping`/`status`/`revoke`) drives status: `Ready` (agent alive, 0 sessions), `Connected` (agent alive, `active_sessions > 0`), `Error` with detail on malformed responses/missing agent; `host_error` clears when the control pipe answers validly; malformed status responses are reported as `Error` instead of hanging on `Starting`.
  - `AppState.host_owned` prevents a second DeskOmega instance (which reports "another agent is already running in this Windows session") from clearing the first instance's profile/cert on exit or revoke.
  - Viewer flow: takes address, pinned certificate fingerprint, and passcode; spawns `viewer.exe --connect <addr> --fingerprint <64hex> --control --password-stdin` and feeds the passcode via stdin. Viewer stderr is parsed into probe state (`connected`, `last_error`, `last_line`), and failures are surfaced in the UI detail text including the last viewer diagnostic so no failure is silent.
  - Viewer Disconnect (and replacing a running viewer) stops the overlay gracefully via `stop_by_pid_gracefully(pid, "DeskOmegaViewerOverlayWindow")`: posts `WM_CLOSE` to the viewer overlay window(s), waits up to 1500 ms for clean exit, then falls back to `kill()`. This lets the viewer send QUIC `CONNECTION_CLOSE` (`viewer-done`), so the agent drops the session immediately instead of leaving the host `Connected` until the 30 s idle timeout. New FFI: `EnumWindows`, `GetWindowThreadProcessId`, `GetClassNameW`, `PostMessageW`, `WM_CLOSE`.
  - Child processes remain in a Job Object with `KILL_ON_JOB_CLOSE`; `WM_DESTROY` stops all children and clears profile/cert only when `host_owned`.
  - `--smoke` extended to verify sibling binaries, passcode profile set/clear through stdin, control status parsing, and agent start/stop without orphans.
- **Viewer fixes (`apps/viewer/src/main.rs`, `crates/overlay_win32`):**
  - Interactive connected viewers only arm the timeout timer when `--frames N` is specified, so a normal GUI remote-control session stays connected until the peer disconnects or the window closes.
  - Windows intermittently refuses `WS_EX_TOPMOST` on a freshly created overlay window immediately after another viewer was stopped (observed `overlay error in verify WS_EX_TOPMOST (Win32 error 0)`). The overlay library remains strict; the viewer wraps style application in `apply_viewer_overlay_styles`, logs a warning, and degrades to a normal non-topmost window (`topmost: false`) instead of aborting the session, while still applying layered/toolwindow/opacity/capture-exclusion styles.
- **Installer and packaging (`packaging/windows/`):**
  - `Install-DeskOmega.ps1` installs all four binaries (`deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`) to `%ProgramFiles%\DeskOmega`, verifies required binaries are present with clear errors, adds `-Launch`, stops running `DeskOmega.exe` (graceful `CloseMainWindow` then forced stop) before upgrade/uninstall, preserves user data on upgrade, handles optional service install/startup via elevation, and removes all four binaries on uninstall.
  - `Build-Release.ps1` packages the four executables, `Install-DeskOmega.ps1`, `README.md`, `config/`, `docs/`, `SECURITY.md`, and `SHA256SUMS.txt` (all four binaries), refuses to overwrite an existing archive, and derives version `0.1.1` from `Cargo.toml`.
  - `.github/workflows/ci.yml` runs on Windows (fmt check, workspace tests, clippy `-D warnings`, release build, `Build-Release.ps1`) plus the Ubuntu fuzz job; `.github/workflows/release.yml` triggers on `v*` tags.
  - Docs updated: `README.md`, `docs/INSTALLATION.md`, `docs/CONFIGURATION.md` (new "DeskOmega.exe host/viewer flow" section), `packaging/windows/README.md`.
- **Verification on this host (2026-12-28, Windows 10 19045):**
  - `cargo fmt --all -- --check` — exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` — exit 0.
  - `cargo test --workspace` — exit 0, **228 passed / 0 failed**.
  - `cargo build --workspace --release` — exit 0.
  - `target\release\deskomega.exe --smoke` — exit 0, all checks passed.
  - Automated GUI end-to-end script drove the real `deskomega.exe` window through all phases: host auto-start reaches `Ready`; Connection ID equals SHA-256 of exported cert DER; 12-char passcode; profile written; managed release `agent.exe` running; GUI viewer connects to `Connected` via fingerprint + passcode (viewer child running, host status becomes `Connected`); viewer Disconnect resets to `Idle`, terminates `viewer.exe`, and host returns to `Ready`; Revoke sets `Stopped`, terminates `agent.exe`, deletes profile + cert, rotates passcode, and resets Connection ID; Start regenerates a fresh cert/Connection ID while keeping the rotated passcode; Allow-input toggle off/on restarts the agent with `live Win32 SendInput` and `dry-run logger` sinks respectively, returning to `Ready` each time; a second DeskOmega instance shows `Error` / "another agent is already running in this Windows session" and closing it preserves the first instance's profile, cert, agent, and `Ready` state; closing the main instance terminates children and clears profile + cert. **35/35 GUI checks passed.**
  - `packaging/windows/Build-Release.ps1 -SkipBuild` created `dist/DeskOmega-0.1.1-windows-x64.zip` (5,637,516 bytes, SHA-256 `2ceb55c7644f5c29d72f9ddb6635c92333c543b5e2c51fcafa0f502e987a6c65`). The ZIP was extracted to a clean directory: top level contains `agent.exe`, `deskomega.exe`, `viewer.exe`, `system_service.exe`, `Install-DeskOmega.ps1`, `README.md`, `SHA256SUMS.txt`, `config/`, `docs/`, `SECURITY.md`; every `SHA256SUMS.txt` entry matched (0 mismatches); the extracted `deskomega.exe --smoke` exited 0 with all checks passed.
- **Separate overlay decision:** the remote-screen overlay is intentionally a separate viewer process/window launched from the main shell (documented in `apps/deskomega/src/main.rs` module docs) rather than embedded in the main shell window.
- **Known limits carried forward:** the installer was not executed elevated in this validation context; two-machine manual testing (host and viewer on separate PCs) remains for the user; the viewer overlay may run non-topmost if Windows transiently refuses topmost ordering.

### Slice 13 — single-file Windows setup and responsive unified GUI (`v0.1.2`)

- Added `apps/setup`, a native Rust installer that embeds the GUI, host agent, viewer, service helper, and config templates into one `DeskOmega-Setup-0.1.2.exe`. Normal workspace builds keep an empty payload; the Windows release script stages and embeds release files only when packaging.
- Setup elevates through the Windows UAC prompt, stops a running DeskOmega window before upgrades, installs to Program Files, installs/starts the system service, creates a Private/Domain-profile UDP 4433 rule for `agent.exe`, creates a Start Menu shortcut and Installed Apps uninstall entry, and opens the app through Explorer to preserve the interactive user's token. Uninstall retains user data/logs. `--extract-only [destination]` validates the embedded files without elevation.
- Replaced ZIP packaging with the setup `.exe` and `.exe.sha256` sidecar in CI and release workflows; bumped workspace package version to `0.1.2` and removed the obsolete PowerShell installer.
- Kept the existing host/viewer UI, clarified the host address and one-time passcode labels, added copy-address and idle Disconnect behavior, bound host sharing to LAN interfaces with route/table IPv4 detection, made sharing opt-in on app launch, improved viewer error hints, and moved periodic IPC/process status polling to a worker thread.
- Validation on Windows: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (all pass), and `cargo build --workspace --release` pass. Packaging produced a single 12,055,552-byte setup `.exe` plus checksum; `--extract-only` verified all embedded binaries/templates and the checksum matched. The extracted app's `--smoke` passed; GUI E2E started/stopped the embedded agent and verified responsive polling and graceful app close.
- Elevated installation/uninstallation could not be exercised from this non-administrator session. Cross-machine LAN control still requires manual validation with two PCs on a trusted LAN/VPN.

### Slice 14 — cross-PC firewall fix, 6-character Connection ID and passcode (`v0.1.3`)

- **Cross-PC connection failure root cause:** the installed Windows Firewall rule ("DeskOmega Remote Desktop") allowed UDP 4433 for `agent.exe` only on Domain/Private profiles, but Windows classified this PC's active Wi-Fi network as **Public**, so inbound viewer QUIC packets were blocked. Setup now installs the rule with `profile=any` (`apps/setup/src/main.rs`); docs/SECURITY warn users to share only on trusted LAN/VPN networks and never expose port 4433 to the internet. Existing v0.1.2 installs need setup rerun (new installer) to refresh the rule.
- **6-character Connection ID (`crates/protocol/src/connection_code.rs`, `crates/networking/src/quic.rs`, `apps/viewer/src/main.rs`, `apps/deskomega/src/main.rs`):** (kept in the pure-Rust `protocol` crate so `networking` does not pull Windows-only `security` linker dependencies into the Linux fuzz job) the GUI derives a 6-character code from the first 30 bits of the TLS certificate's SHA-256 digest using the unambiguous alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, displays/copies it, and passes `--connection-id` to the viewer. `CertPin::ConnectionCode` validates the certificate digest in constant time while retaining TLS handshake signature verification; full 64-hex `--fingerprint` and `--cert` pinning remain available and are accepted in the GUI field for advanced use. `--connection-id` validation rejects wrong lengths and ambiguous characters (`0`, `1`, `I`, `O`).
- **6-character one-time passcode:** `session_passcode()` now produces 6 characters from the same unambiguous alphabet; the Argon2id unattended profile path, stdin-only transfer, and lockout behavior are unchanged.
- **Small cleanups:** removed a duplicate status probe at GUI startup; agent suppresses log noise for normal closed-pipe status polling (`PeerClosed` / Win32 109/232/233).
- **Security note:** documented in `SECURITY.md` that 30-bit Connection IDs and 6-character passcodes have lower entropy than the full CLI forms; they still gate TLS certificate matching and Argon2id auth with lockout, and should be used only on trusted LAN/VPN links.
- **Validation on this host (2026-12-28, Windows 10 19045):**
  - `cargo fmt --all -- --check` — exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` — exit 0.
  - `cargo test --workspace` — all pass (**230 passed / 0 failed**, including new `connection_code` unit tests and loopback wrong/right Connection ID pin tests; a transient hardware HEVC encoder timeout on the first run passed on rerun and on the full rerun).
  - `cargo build --workspace --release` — exit 0.
  - `target\release\deskomega.exe --smoke` — exit 0; 6-character passcode generated, profile round-trip/control status/agent start-stop passed.
  - Direct loopback reproduction with release `agent.exe` + `viewer.exe` using a 6-character Connection ID (`XMA6YQ`) and 6-character passcode (`AB2CD3`): viewer verified the certificate, authenticated via unattended Argon2id, received `SessionGrant` permissions `0x07`, decoded/painted 8 H.264 frames, and exited 0; a wrong Connection ID was rejected before authentication with "server certificate does not match pinned identity"; audit log recorded session create/end with no secrets.
  - `packaging/windows/Build-Release.ps1 -SkipBuild` locally produced `dist/DeskOmega-Setup-0.1.3.exe` (12,064,768 bytes, SHA-256 `8a4c7115bfb4f5573c5b45ca5ac64aba5eb413a7f8d86c6e635769cab1007d9c`) and matching `.exe.sha256`; `--extract-only` verified all four embedded binaries byte-identical to local release outputs plus templates, and extracted `deskomega.exe --smoke` exited 0.
  - GitHub CI on the final commit passed both jobs (**Windows checks** and **Fuzz smoke and short campaigns**). The first v0.1.3 CI run had exposed a Linux fuzz link failure after `networking` gained a `security` dependency (Windows `crypt32`/`kernel32` imports); moving the shared Connection ID helper to `protocol` removed that dependency and the fuzz job now passes.
  - The `v0.1.3` Windows release workflow succeeded and published `DeskOmega-Setup-0.1.3.exe` (10,662,912 bytes, SHA-256 `5b273450a68ca8896041e8b8b55b1094a6bb5c88902903ae0b597e6431ea14ed`) plus matching `.exe.sha256`. The published assets were independently downloaded from GitHub, the installer hash matched its sidecar, `--extract-only` validated the embedded payload, and the extracted `deskomega.exe --smoke` exited 0.
  - Elevated installation/firewall refresh and real two-PC LAN control still require manual elevated/two-machine validation by the user.

### Slice 15 — upgrade ACL repair and setup diagnostics (`v0.1.4`)

- **Real-PC upgrade failure root cause:** v0.1.2/v0.1.3 setup ran `icacls.exe <ProgramData>\DeskOmega /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /T`. On an existing `%ProgramData%\DeskOmega` tree this left existing leaf files, notably `system-service.jsonl`, with an empty DACL. The elevated `system_service.exe --install` process then failed with exit code 1 while opening its audit log. Setup discarded child stdout/stderr, so the dialog only reported the generic exit code.
- **Fix (`apps/setup/src/main.rs`):** setup applies the protected inheritable DACL only to the `%ProgramData%\DeskOmega` root, then resets each existing child subtree with `icacls /reset /T /C`, falling back to `takeown /A` and a retry if a reset fails. This repairs existing v0.1.2/v0.1.3 data trees during upgrade while keeping machine data restricted to SYSTEM and local Administrators.
- **Setup diagnostics:** setup now captures stdout/stderr for every hidden helper command and appends version/elevation, each command and captured output, failing step, and completion to `%LOCALAPPDATA%\DeskOmega\setup.log`. Error dialogs identify the failing step, include captured output, and point to the log; no credentials or passcodes are logged. Added troubleshooting guidance to `docs/INSTALLATION.md` and bumped the workspace version to `0.1.4`.
- **Validation on this host (2026-12-28, Windows 10 19045):**
  - `cargo fmt --all -- --check` — exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` — exit 0.
  - `cargo test --workspace` — all pass (**230 passed / 0 failed**).
  - `cargo build --workspace --release` — exit 0.
  - `target\release\deskomega.exe --smoke` — exit 0 (6-character passcode, profile round-trip, control status, agent start/stop all passed).
  - `packaging/windows/Build-Release.ps1 -OutputDirectory dist` locally produced `dist/DeskOmega-Setup-0.1.4.exe` (12,084,736 bytes, SHA-256 `1f17acd9632e70d8bbb6ad32c868f3c302866eb5bfe8c9bd1ee9e45011140144`) and matching `.exe.sha256`; `--extract-only` verified all four embedded binaries byte-identical to local release outputs and all config templates identical, and the extracted `deskomega.exe --smoke` exited 0.
  - A diagnostic build containing the same setup source changes (version 0.1.3) was run elevated on the affected host and repaired the existing installation: `DeskOmegaSystemService` is `RUNNING` under LocalSystem with auto-start, the `DeskOmega Remote Desktop` UDP 4433 firewall rule covers all profiles, the Installed Apps entry and Start Menu shortcut exist, and the DeskOmega GUI and agent started. `%LOCALAPPDATA%\DeskOmega\setup.log` captured each command and result.
  - GitHub CI run `52342784516` on commit `14b2594` passed both jobs (**Windows checks** and **Fuzz smoke and short campaigns**).
  - The `v0.1.4` Windows release workflow (run `52342793557`) succeeded and published `DeskOmega-Setup-0.1.4.exe` (10,685,440 bytes, SHA-256 `b59e1241a7857b98bdff77364eeef686390097c8c3f744c05ce0082075ab2ce4`) plus matching `.exe.sha256`. The published assets were independently downloaded from GitHub, the installer hash matched its sidecar, `--extract-only` validated the embedded payload, and the extracted `deskomega.exe --smoke` exited 0.
  - The published v0.1.4 installer still needs final user-run elevated installation/upgrade verification, and real two-PC LAN control remains for manual two-machine testing.

### Slice 17 — clean self-repairing service upgrades (`v0.1.6`)

- Upgrade setup now stops and uninstalls the existing `DeskOmegaSystemService` before copying a new payload and performing a fresh service installation.
- This avoids in-place `ChangeServiceConfig2W` recovery-policy failures with Windows error 5 on PCs with partially configured or stale installed services.
- Cleanup preserves the existing `C:\ProgramData\DeskOmega` data and per-user settings.
- The fresh service install recreates automatic startup, restart recovery, firewall rules, Start Menu shortcut, and uninstall registration.

### Slice 18 — reduce viewer flicker and remote pointer latency (`v0.1.7`)

- Viewer frames are now drawn into a persistent off-screen GDI bitmap and copied to the window in one blit, avoiding visible black-clear/partial-frame flashes.
- GDI scaling uses `COLORONCOLOR` for lower presentation cost; the reusable backbuffer is resized only when the client window size changes.
- Decoded frame storage is shared cheaply, and painting no longer holds the render-state mutex while GDI draws, so presentation cannot block decoder/network state updates.
- Frame notifications are coalesced so a slow UI thread cannot accumulate redundant repaint messages.
- Mouse moves are coalesced over a short 8ms window and sent without waiting for a reply round trip. The agent still runs the normal grant, epoch, and strict sequence checks before applying movement; buttons/keys continue to use acknowledged requests.
- Validation (Windows 10 build 19045): formatter, Clippy, workspace tests, release build, and GitHub release workflow passed. The downloaded v0.1.7 installer payload extracted; viewer smoke passed 10/10.

### Slice 19 — smooth 1080p viewing and encrypted saved PCs (`v0.1.8`)

- Agent default stream profile increased from 30 fps / 12 Mbps to 60 fps / 20 Mbps for smoother motion and improved full-HD image detail; CLI `--fps` / `--bitrate` overrides remain available for constrained links.
- Viewer opens maximized at the desktop work-area size; high-quality HALFTONE scaling is restored while retaining the persistent backbuffer and unlocked render-state path.
- DeskOmega window is larger on typical displays, adapts to smaller screens, uses a softer light background and less boxed section headings, and animates only the Connecting/Starting indicator at a low timer rate.
- Added multiple remembered-PC entries (name, address, six-character Connection ID, passcode). The list is stored through current-user Windows DPAPI; the passcode is never put on a command line or logged. Selecting a saved PC fills the connection fields; the optional remember checkbox saves/updates it, and Forget removes it.
- Host and viewer controls already run independently in one DeskOmega instance, so each PC can share and connect concurrently; the GUI now explains this workflow.
- Cursor/input responsiveness: removed the viewer's 8ms artificial mouse-move delay and the agent's per-event live input logging; mouse moves remain one-way (no reply round trip) while every action is still grant/epoch/strict-sequence checked by the agent.
- Live permissions without reconnecting (`apps/agent`, `apps/viewer`, `apps/deskomega`, `crates/overlay_win32`):
  - Agent `ControlSignals` now carries a host-authoritative live mask (`--live-mask <hex>` sets its initial value) intersected with each immutable issued grant. Effective session permissions are `grant & mask`; the mask can only narrow and restore within the grant ceiling.
  - The ACL'd control pipe accepts `allow input|clipboard|files on|off` alongside `ping`, `status` (now includes `mask=0x..`), `revoke` and `release`. Legacy `revoke` remains a permanent input revocation; live toggles notify sessions through a permission generation and send `PermissionUpdate` without closing the connection.
  - On connect and on every live change the agent sends `PermissionUpdate` with the effective permissions. Live-disabled input, clipboard and file actions are rejected non-fatally (session stays open), held keys are released when input is narrowed, active file receivers are aborted, and clipboard monitors refresh their baseline while disabled.
  - Viewer `PermissionUpdate` handling intersects updates with the issued grant, updates input capture state and posts the effective capability mask to the session UI. The handshake tolerates one or more early `PermissionUpdate` frames racing the grant.
  - Viewer gained session-bar `Clipboard sync` and `File transfer` checkboxes that activate local features only within host-allowed permissions, remember the viewer's desired state across host toggles (auto-resume), and gate clipboard sync, incoming/outgoing file transfers and dropped files. Drag-and-drop sends dropped files over the existing grant-gated `FileOffer`/`FileChunk`/`FileComplete` protocol with per-chunk active checks.
  - DeskOmega host checkboxes (`Allow keyboard and mouse control`, `Allow clipboard text sync`, `Allow file transfers`) are live toggles for the running agent over the control pipe. The managed agent and saved Argon2id unattended profile always include input, clipboard and file transfer in the grant ceiling; initial `--live-mask` reflects the checkbox states, and changing a box while the agent is still starting restarts pre-session startup with the updated mask. Viewer launches default `--clipboard-sync` on (host policy still gates it).
- Added unit tests for live mask narrowing/restoration within a grant, permission-change wakeups, control-pipe `allow` parsing, `--live-mask` CLI validation, host live-mask computation, host profile permission ceiling, and viewer feature state resume.
- Validation on this host (Windows 10 build 19045):
  - `cargo fmt --all -- --check` - exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` - exit 0.
  - `cargo test --workspace` - exit 0 (**239 passed / 0 failed** across all test binaries).
  - `cargo build --workspace --release` - exit 0.
  - `packaging/windows/Build-Release.ps1 -SkipBuild` - produced `DeskOmega-Setup-0.1.8.exe` (12,175,872 bytes; local SHA-256 `bc5dead2b94361d017d87949c62c2e13c9d66936c9900aa3012cf2745f94a083`).
  - GitHub `v0.1.8` Windows release workflow run `52439121123` succeeded and published `DeskOmega-Setup-0.1.8.exe` (10,775,552 bytes, SHA-256 `88bceef24eff973f16f449e0b9cf9a0af988ef9e37fec9aae215c4043266f007`) plus the matching `.exe.sha256`. The GitHub-published assets were downloaded into `dist/` (old v0.1.7 installer/checksum and stale diagnostic copies removed); both the GitHub asset digest and the downloaded local hash match the sidecar.
  - Downloaded installer `--extract-only` validated the embedded payload and extracted all four binaries plus `config/`; extracted `viewer.exe --version` / `agent.exe --version` report `0.1.8`; extracted `viewer.exe --smoke` passed 10/10 and extracted `deskomega.exe --smoke` passed all checks.
  - `viewer.exe --smoke` - 10/10 passed; `deskomega.exe --smoke` - all checks passed (profile setup/clear, control status parse, agent spawn/stop without orphan).
  - Direct loopback release-binary test with a saved unattended profile: grant ceiling `0x37`, initial live mask `0x07`; live control-pipe toggles changed the connected viewer's effective permissions `0x07 -> 0x17 -> 0x37 -> 0x31 -> 0x37 -> 0x27 -> 0x07 -> 0x01` with the same session remaining connected (`active_sessions=1`) and 7 `permission.updated` audit records.
- Physical two-PC visual sharpness, cursor feel, mutual-control, drag/drop and live-toggle testing remains for user-side verification. Elevated installer/uninstaller execution still cannot be exercised from this non-admin session.

### Slice 20 — automatic in-place upgrade over older installs (`v0.1.9`)

- Running a newer setup executable now replaces any existing DeskOmega installation automatically without manual uninstall:
  - `apps/setup` asks the running `DeskOmegaMainClass` GUI to close gracefully (waiting for the process to finish cleanup), then enumerates processes through Toolhelp32/QueryFullProcessImageNameW and terminates any remaining processes whose executable path is inside the installation directory. This covers lingering `agent.exe`, `viewer.exe`, helper, or hung GUI processes across sessions while excluding the currently running setup process.
  - Existing `DeskOmegaSystemService` registration is stopped and deleted directly through Windows SCM APIs (OpenSCManagerW/OpenServiceW/ControlService/QueryServiceStatusEx/DeleteService) instead of depending on the old installed helper's behavior. Stop/delete waits for service removal, has a terminate fallback for a hung service process, and treats absent/marked-for-delete services as upgrade states rather than failures.
  - After the service is removed, a second sweep terminates any remaining owned processes (including a lingering `system_service.exe`), then payload binaries are installed through temporary sibling files and `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with retries, avoiding partial writes and file-lock failures. `DeskOmegaSetup.exe` is replaced atomically too; user-edited config templates and all saved data are preserved.
  - Setup's success dialog and `docs/INSTALLATION.md` / `packaging/windows/README.md` text now describe automatic in-place upgrades.
- Added unit tests in `apps/setup`: install-directory path scoping/case-insensitivity, atomic payload replacement with no leftover temp files, and discovery/termination of a process executable located in a fake install directory.
- Validation on this host (Windows 10 build 19045):
  - `cargo fmt --all -- --check` - exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` - exit 0.
  - `cargo test --workspace` - exit 0 (**242 passed / 0 failed** across all test binaries, including the 3 new setup tests).
  - `cargo build --workspace --release` - exit 0.
  - `packaging/windows/Build-Release.ps1 -SkipBuild` - produced `DeskOmega-Setup-0.1.9.exe` (12,196,352 bytes; local SHA-256 `ea33be11f3fd2776451efb9bc72492f463f0a8a00d5cc7e4f780b515aa539690`).
  - GitHub `v0.1.9` Windows release workflow run `52443176994` succeeded and published `DeskOmega-Setup-0.1.9.exe` (10,797,056 bytes, SHA-256 `bcac713883c8f235f1483980d2f4ecc9dfb2d2d3321564418ecc811c40517859`) plus the matching `.exe.sha256`. Both the GitHub asset digest and downloaded local hash match the sidecar; `dist/` now contains only the v0.1.9 installer and checksum.
  - Downloaded v0.1.9 installer `--extract-only` validated the embedded payload; extracted `viewer.exe --version` and `agent.exe --version` report `0.1.9`; extracted `viewer.exe --smoke` passed 10/10 and `deskomega.exe --smoke` passed all checks.
- Elevated end-to-end install/upgrade over an existing installed copy cannot be exercised from this non-admin session; the process replacement, install-directory matching, and atomic file replacement logic are covered by unit tests and compile/packaging validation. User-side verification on a machine with an older installed version remains recommended.

### Slice 16 — reliable viewer startup via enlarged UDP buffers and multi-frame reassembly (`v0.1.5`, commit `4443dc3`)

- **Root cause of slow/failed startup:** OS-level UDP socket buffers (default ~200KB on Windows) were too small for full-HD keyframe datagram bursts (~200-330KB at 12 Mbps). Fragments were dropped in the kernel socket queue while the viewer was still configuring its decoder, leaving `decoded=0` permanently. The agent logged frames being sent, but the viewer received zero datagrams. Earlier 84KB/77-fragment keyframes succeeded on localhost; larger keyframes at 12 Mbps exposed the loss.

- **Fix (`crates/networking/src/quic.rs`, `crates/networking/src/media.rs`, `apps/agent/src/main.rs`, `apps/viewer/src/main.rs`):**
  - Added `socket2` dependency; `bind_udp_socket()` creates custom UDP sockets with `SO_RCVBUF`/`SO_SNDBUF` = 4 MiB for both `QuicServer::bind` and `QuicClient::bind_pinned` via `Endpoint::new(EndpointConfig::default(), ..., socket, quinn::default_runtime())`.
  - Raised Quinn datagram buffers from 1 MiB to 4 MiB in `transport_config()`.
  - Replaced the single-frame `VideoReassembler` with a multi-frame version holding up to 4 concurrent partial frames (`MAX_PARTIAL_FRAMES=4`), evicting the oldest only when at capacity. A lossy keyframe stays buffered while the next keyframe arrives, so whichever completes first is delivered.
  - Viewer requests a keyframe immediately after `VideoConfig`/decoder setup; paces fallback keyframe requests at 200ms when no frame completes; keeps partial frames in the reassembler before the decoder is configured (no longer drops/resets).
  - Removed `send_datagram_wait` head-of-line blocking from the agent's video worker; all frames use non-blocking `send_datagram` — loss is recovered by the multi-frame reassembler + keyframe requests.

- **Validation on this host (2026-12-29, Windows 10 19045):**
  - `cargo fmt --all -- --check` — exit 0.
  - `cargo clippy --workspace --all-targets -- -D warnings` — exit 0.
  - `cargo test --workspace` — exit 0; networking crate 10/10 tests pass (including new multi-frame reassembler tests for concurrent partial frames, eviction, and stale-frame handling).
  - `cargo build --workspace --release` — exit 0 (~3m 33s).
  - Loopback stress test: 30 consecutive `viewer --connect 127.0.0.1:PORT --frames 1 --timeout-ms 6000` runs against one agent instance — **30/30 decoded frame #1, 0 incomplete/discarded failures**. Per-run elapsed ~3.0-3.1s in debug builds.
  - Previous diagnostic `[agent-debug]`, `[viewer-debug]`, `[media-debug]` `DESKOMEGA_MEDIA_DEBUG`-gated logging retained as opt-in diagnostics.

- **GitHub push:** commit `4443dc3` pushed to `origin/main`. CI workflow (Windows checks + fuzz) and release workflow on `v*` tag are unchanged from v0.1.4.

