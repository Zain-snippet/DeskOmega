# Configuration and command-line examples

DeskOmega's interactive applications use **command-line arguments**, not automatically parsed config files. The released `config/` directory contains reference templates only. The installer places templates under `%ProgramData%\DeskOmega\config` once per version and never overwrites local edits.

## Application binaries

- `agent.exe` — QUIC endpoint that accepts viewer connections, enforces pairing/password and capability grants, and hosts the session control pipe.
- `viewer.exe` — Win32 overlay host and remote-control client. Runs the stealth overlay (`--connect`) or hosts global hotkeys alone.
- `system_service.exe` — Machine-level SCM service skeleton for agent registration and control-pipe coordination. Installed by the single-file Windows setup executable.
- `deskomega.exe` — Unified single-app shell (Host + Viewer panels) that runs and supervises `agent.exe`, `viewer.exe`, and `system_service.exe` as managed child processes. See [DeskOmega.exe host/viewer flow](#deskomegaexe-hostviewer-flow) below.

Each app supports `--help` and `--version`.

## Agent arguments

```
agent [--listen <ip:port>] [--allow-input] [--dry-run-input] [--no-control-pipe]
      [--no-video] [--codec auto|h264|hevc] [--fps <1-120>] [--bitrate <bps>]
      [--cert-out <pinned-cert.der>] [--grant-ttl-sec <s>]
      [--allow-audio] [--allow-clipboard] [--allow-file-transfer] [--allow-tunnel]
      [--allow-chat] [--send-chat <text>]... [--clipboard-sync]
      [--send-file <path>]... [--receive-dir <dir>]
      [--identity <file>] [--pairings <file>] [--audit-log <file>]
      [--unattended [<profile-file>]] [--allow-unpaired]

agent --probe                            Print hardware/runtime probes and exit
agent --pair <64-hex viewer public key>  Pair a viewer
agent --unpair <64-hex viewer public key>
agent --list-paired
agent --set-password [--unattended <profile-file>] [--allow-input] ...
agent --clear-password [--unattended <profile-file>]
agent --unattended-status [--unattended <profile-file>]
agent --verify-update <manifest> --artifact-dir <dir> --publisher <64-hex key>
```

- The GUI host listens on `0.0.0.0:4433` only after **Start** so another LAN/VPN-connected PC can reach it. The GUI displays the active LAN IPv4 address, 6-character Connection ID, and 6-character passcode. Setup permits inbound UDP 4433 for `agent.exe` on all Windows firewall profiles so home Wi-Fi marked Public works; do not expose this port to untrusted networks or the internet.
- Live video captures the primary display at its native resolution (for example 1920x1080) and defaults to 30 fps at 12 Mbps CBR for HD desktop clarity; override with `--fps` / `--bitrate`. The connected viewer is a normal resizable/minimizable window rendered at physical pixels (DPI-aware) with smooth halftone scaling.
- Input injection: disabled by default. `--allow-input` routes authorized keyboard/mouse input through Win32 `SendInput`, gated by a live `SessionGrant`. `--dry-run-input` keeps the logger while still granting permission.
- Capabilities (`--allow-audio`, `--allow-clipboard`, `--allow-file-transfer`, `--allow-tunnel`, `--allow-chat`) are opt-in and never implied by `--allow-input`.
- Pairing: print the viewer identity with `viewer.exe --show-identity`, then add its public key with `agent.exe --pair <64-hex>`. Pairing keys are public and stored in `pairings.txt`.
- Unattended access: `agent.exe --set-password` reads one line from stdin, derives an Argon2id verifier, and stores it DPAPI-protected under `%LOCALAPPDATA%\DeskOmega`. The verifier is never transmitted. Profile permissions are intersected with the current agent policy and failure-locked after repeated attempts.
- Identity, pairing, and audit state live under `%LOCALAPPDATA%\DeskOmega` by default; service logs and templates live under `%ProgramData%\DeskOmega`.

## Viewer arguments

```
viewer --smoke                      Automated overlay self-test, exit
viewer --show-identity              Print device_id + Ed25519 public key
viewer --connect <ip:port> (--connection-id <6-char> | --cert <der-file> | --fingerprint <sha256hex>)
       [--server-key <ed25519-pubkey-hex>] [--frames <N>] [--bmp <path>]
       [--timeout-ms <ms>] [--control] [--input-demo]
       [--identity <file>] [--password-stdin]
       [--send-clipboard <text>] [--send-clipboard-local] [--send-file <path>]...
       [--chat <text>]... [--chat-stdin] [--audio-mic] [--no-audio]
       [--tunnel-listen <ip:port> --tunnel-target <host:port>] [--tunnel-remote]
       [--printer-dir <dir>] [--clipboard-sync] [--receive-dir <dir>]
```

- `--connect` starts connected mode and verifies the agent TLS certificate using `--connection-id` (6-character code shown by the GUI), `--cert` (raw DER file), or `--fingerprint` (64 hex SHA-256 characters). The 6-character code is the first 30 bits of the certificate SHA-256 digest encoded without ambiguous characters; full `--fingerprint`/`--cert` pinning is stronger for advanced/manual use. Obtain these from the running agent out of band (agent logs its fingerprint at startup; `agent.exe --cert-out <path>` writes the DER).
- `--server-key` additionally pins the agent's Ed25519 public key and performs mutual authentication during the Ed25519 challenge-response.
- `--password-stdin` reads one unattended password line from stdin when the agent presents a `PasswordChallenge`.
- Optional capabilities on the viewer require the corresponding agent grant: `--control` (input), `--audio-mic` (audio), `--clipboard-sync`, `--send-file`/`--receive-dir` (file transfer), `--chat` (chat), `--tunnel-listen`/`--tunnel-target`/`--tunnel-remote` (TCP tunnel), `--printer-dir` (spool redirection).
- Hotkeys while the viewer overlay is interactive: `Ctrl+Alt+Up/Down` opacity ±15, `Ctrl+Alt+O` preset toggle, `Ctrl+Alt+T` click-through toggle, `Ctrl+Alt+H` hide/show.

## DeskOmega.exe host/viewer flow

`deskomega.exe` is the user-facing GUI. It never bypasses the security crates; it orchestrates the same binaries and pipes documented above:

- **Host panel (Allow Remote Access):** pressing **Start** generates (or reuses) a 6-character session passcode, writes it to the agent's Argon2id/DPAPI profile (`%LOCALAPPDATA%\DeskOmega\deskomega-session.bin`) by running `agent.exe --set-password --unattended <profile> --allow-input` with the passcode on stdin, and starts `agent.exe --listen 0.0.0.0:4433 --unattended <profile> --cert-out %LOCALAPPDATA%\DeskOmega\deskomega-host.der [--allow-input]`.
- **Connection ID:** a 6-character code derived from the SHA-256 fingerprint of the exported TLS certificate (`deskomega-host.der`). Copy it together with the Session passcode and endpoint to the remote viewer. The certificate is regenerated every time the agent starts, so the Connection ID changes after Start/Regenerate.
- **Host status:** `Stopped` (no agent), `Starting` (agent process alive, control pipe not yet answering), `Ready` (control pipe answers `status` with zero active sessions), `Connected` (at least one authenticated session), `Error` (with details shown below the buttons). The agent's control pipe (`ping`/`status`/`revoke`) is plain text over the ACL'd session pipe, not the service wire protocol.
- **Allow live input:** restarts a running agent with or without `--allow-input`. The agent only grants keyboard/mouse capabilities when this is on, and the viewer only sends input when the agent-issued `SessionGrant` permits it.
- **Disconnect / Revoke:** sends `revoke` over the control pipe, stops the agent, deletes the passcode profile and exported certificate, and rotates the displayed passcode. The old passcode is no longer usable. Closing DeskOmega.exe also stops all children (Job Object `KILL_ON_JOB_CLOSE`) and clears these session files.
- **Viewer panel (Control Remote PC):** **Connect** spawns `viewer.exe --connect <addr> --connection-id <6-char> --control [--password-stdin]`, writing the passcode to the viewer's stdin (never the command line or logs). A full 64-hex fingerprint or certificate path entered in the Connection ID field is also accepted for manual/advanced use. The remote screen is shown in the viewer's own overlay window, which also handles the opacity/click-through/hide hotkeys; it is intentionally separate from the DeskOmega shell window. Connection state is derived from the viewer process and its log stream: `Connecting` until the agent issues a `SessionGrant`, then `Connected`; failures and unexpected exits are shown as `Disconnected` with the viewer's error message.
- **Errors:** missing sibling executables, passcode setup failures, an already-running agent, and unexpected child exits are displayed in the status and detail boxes instead of failing silently.

## service-policy example

```
# SCM configuration installed by DeskOmega Setup:
#   --startup-type auto|demand|disabled
#   --recovery restart|none
# Defaults: auto start; restart after failures at 5s, 15s, and 60s (reset 24h).
# Change policy from an elevated shell with:
#   system_service.exe --configure --startup-type demand --recovery restart
```

## Example single-machine evaluation

This manual example runs both programs on one Windows desktop using loopback. The GUI host instead listens on LAN interfaces for a second PC.

1. Start the agent:
   ```powershell
   .\agent.exe --listen 127.0.0.1:4433
   ```
   Record the QUIC fingerprint and Ed25519 public key printed at startup.

2. Pair this viewer:
   ```powershell
   .\viewer.exe --show-identity
   .\agent.exe --pair <viewer-public-key>
   ```

3. Connect the viewer to the local agent:
   ```powershell
   .\viewer.exe --connect 127.0.0.1:4433 --cert <agent-certificate.der>
   --server-key <agent-public-key>
   ```

4. For unattended password login instead of pairing, see `agent.exe --set-password --help`; connect with `viewer.exe --connect ... --password-stdin`.

The virtual-printer feature spools verified `PrintJob` redirections to a directory (`--printer-dir`); it is not a Windows printer driver.

## Release packaging notes

The release download is a single `DeskOmega-Setup-<version>.exe` plus its `.exe.sha256` sidecar. The setup embeds the release binaries and configuration reference templates; it does not embed private identity keys, pairing state, unattended verifier material, passwords, or environment-specific certificates.
