# Configuration and command-line examples

DeskOmega's interactive applications use **command-line arguments**, not automatically parsed config files. The released `config/` directory contains reference templates only. The installer places templates under `%ProgramData%\DeskOmega\config` once per version and never overwrites local edits.

## Application binaries

- `agent.exe` — QUIC endpoint that accepts viewer connections, enforces pairing/password and capability grants, and hosts the session control pipe.
- `viewer.exe` — Win32 overlay host and remote-control client. Runs the stealth overlay (`--connect`) or hosts global hotkeys alone.
- `system_service.exe` — Machine-level SCM service skeleton for agent registration and control-pipe coordination. Installed with `Install-DeskOmega.ps1 --install`.
- `DeskOmega.exe` (if built) — Unified single-app shell that manages `agent.exe`, `viewer.exe`, and `system_service.exe` internally (see the package README or the DeskOmega release notes).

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

- Default listener: `127.0.0.1:4433` (loopback only). Do not change unless you have reviewed exposure and firewall rules.
- Input injection: disabled by default. `--allow-input` routes authorized keyboard/mouse input through Win32 `SendInput`, gated by a live `SessionGrant`. `--dry-run-input` keeps the logger while still granting permission.
- Capabilities (`--allow-audio`, `--allow-clipboard`, `--allow-file-transfer`, `--allow-tunnel`, `--allow-chat`) are opt-in and never implied by `--allow-input`.
- Pairing: print the viewer identity with `viewer.exe --show-identity`, then add its public key with `agent.exe --pair <64-hex>`. Pairing keys are public and stored in `pairings.txt`.
- Unattended access: `agent.exe --set-password` reads one line from stdin, derives an Argon2id verifier, and stores it DPAPI-protected under `%LOCALAPPDATA%\DeskOmega`. The verifier is never transmitted. Profile permissions are intersected with the current agent policy and failure-locked after repeated attempts.
- Identity, pairing, and audit state live under `%LOCALAPPDATA%\DeskOmega` by default; service logs and templates live under `%ProgramData%\DeskOmega`.

## Viewer arguments

```
viewer --smoke                      Automated overlay self-test, exit
viewer --show-identity              Print device_id + Ed25519 public key
viewer --connect <ip:port> (--cert <der-file> | --fingerprint <sha256hex>)
       [--server-key <ed25519-pubkey-hex>] [--frames <N>] [--bmp <path>]
       [--timeout-ms <ms>] [--control] [--input-demo]
       [--identity <file>] [--password-stdin]
       [--send-clipboard <text>] [--send-clipboard-local] [--send-file <path>]...
       [--chat <text>]... [--chat-stdin] [--audio-mic] [--no-audio]
       [--tunnel-listen <ip:port> --tunnel-target <host:port>] [--tunnel-remote]
       [--printer-dir <dir>] [--clipboard-sync] [--receive-dir <dir>]
```

- `--connect` starts connected mode and pins the agent TLS certificate using `--cert` (raw DER file) or `--fingerprint` (64 hex SHA-256 characters). Obtain these from the running agent out of band (agent logs its fingerprint at startup; `agent.exe --cert-out <path>` writes the DER).
- `--server-key` additionally pins the agent's Ed25519 public key and performs mutual authentication during the Ed25519 challenge-response.
- `--password-stdin` reads one unattended password line from stdin when the agent presents a `PasswordChallenge`.
- Optional capabilities on the viewer require the corresponding agent grant: `--control` (input), `--audio-mic` (audio), `--clipboard-sync`, `--send-file`/`--receive-dir` (file transfer), `--chat` (chat), `--tunnel-listen`/`--tunnel-target`/`--tunnel-remote` (TCP tunnel), `--printer-dir` (spool redirection).
- Hotkeys while the viewer overlay is interactive: `Ctrl+Alt+Up/Down` opacity ±15, `Ctrl+Alt+O` preset toggle, `Ctrl+Alt+T` click-through toggle, `Ctrl+Alt+H` hide/show.

## service-policy example

```
# SCM configuration managed by Install-DeskOmega.ps1:
#   --startup-type auto|demand|disabled
#   --recovery restart|none
# Defaults: auto start; restart after failures at 5s, 15s, and 60s (reset 24h).
# Change policy from an elevated shell with:
#   system_service.exe --configure --startup-type demand --recovery restart
```

## Example single-machine evaluation

All commands run on the same Windows desktop; loopback addresses make them reachable only locally.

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

The release ZIP ships:
- `agent.exe`, `viewer.exe`, `system_service.exe` built in release mode
- `Install-DeskOmega.ps1` with `-Action Install | Uninstall` and `-PurgeData`
- `config/*.example.txt` reference templates
- `SHA256SUMS.txt` binary checksum manifest
- `README.md`, `docs/INSTALLATION.md`, `docs/CONFIGURATION.md`, `docs/SECURITY.md`
- `.zip.sha256` archive digest sidecar

Do not distribute private identity keys, pairing state, unattended verifier material, passwords, or environment-specific certificates with the release ZIP.
