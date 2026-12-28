# DeskOmega

**DeskOmega is an experimental Windows remote-desktop prototype, not a production-ready remote-access product.** Versioned builds are provided for evaluation and development. Review the limitations and security guidance before running it.

DeskOmega is an independent Rust implementation; it is not affiliated with or compatible with AnyDesk.

## What’s in this repository

- A Windows x64 agent and viewer using QUIC, certificate pinning, Ed25519 device identities, pairing or optional unattended-password authentication, and capability-scoped session grants.
- A Windows service component for machine-level agent registration and control-pipe coordination.
- `DeskOmega.exe` — one unified host/viewer GUI that lets a user share their PC or connect to another PC from the same installation.
- A self-contained Windows setup executable embeds the GUI, host agent, viewer, service helper, and reference templates. Users download one `.exe`; setup installs the helper binaries inside `%ProgramFiles%\DeskOmega`.
- Protocol, IPC, capture/codec, input, audio, clipboard, file-transfer, chat, tunnel, relay, and printer-spool components, with unit/integration tests and fuzz targets.

The current build is **Windows x64 only**. The one-file setup installs DeskOmega and its helper components; the GUI runs in the interactive user's session and provides both host and viewer workflows. The remote screen is displayed in the viewer's own overlay window. See [Installation](docs/INSTALLATION.md) and [Configuration](docs/CONFIGURATION.md).

## Important limitations

- This is an early-stage prototype. It has not had an independent security audit, code signing, or broad hardware/network deployment testing. Do not use it for unattended production access or expose it to untrusted networks.
- When the user explicitly starts sharing, the GUI host listens on UDP port 4433 and reports its LAN IPv4 address, a 6-character Connection ID, and a 6-character one-time passcode. The installer allows `agent.exe` UDP 4433 through Windows Firewall on all network profiles because Windows commonly marks home Wi-Fi as Public; use sharing only on trusted LAN/VPN networks. Direct connections across the public internet/NAT are not provided.
- The agent requires a paired viewer or configured unattended-password profile by default. Input injection is off by default; the input sink is a dry-run logger unless explicitly enabled. Optional capabilities (audio, clipboard, file transfer, tunnel, and chat) are opt-in.
- The GUI's 6-character Connection ID is derived from the agent's ephemeral TLS certificate and is shorter than a full SHA-256 fingerprint. The CLI still supports full DER/SHA-256 pinning and an agent Ed25519 key; use those where available. A checksum downloaded beside the installer is not a digital signature.
- Two-machine, cross-network/NAT, and production service-recovery behavior have not been validated. The virtual-printer feature is spool-file redirection, not a Windows printer driver.

Read [Security](SECURITY.md) before enabling input, unattended access, or optional capabilities.

## Get the release

For the versioned Windows installer, use the [GitHub Releases](https://github.com/Zain-snippet/DeskOmega/releases) page. Download the single `DeskOmega-Setup-<version>.exe` and optionally verify it against its `.exe.sha256` sidecar. The sidecar detects accidental corruption; it does not authenticate the publisher independently of GitHub. Setup requests administrator approval for machine-wide installation; see [Installation](docs/INSTALLATION.md).

## Build and test from source

Requirements: Windows x64, Rust stable, and the Rust components `rustfmt` and `clippy`. From the repository root in PowerShell:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

The Windows package can be assembled with:

```powershell
./packaging/windows/Build-Release.ps1 -OutputDirectory "$PWD\dist"
```

A tag `vX.Y.Z` triggers the Windows release workflow. The tag must match the workspace version in `Cargo.toml` (currently `0.1.4`). The workflow publishes one self-contained setup `.exe` and its SHA-256 sidecar.

## Documentation

- [Installation and upgrade/uninstall](docs/INSTALLATION.md)
- [Configuration and command-line examples](docs/CONFIGURATION.md)
- [Security policy and vulnerability reporting](SECURITY.md)
- [Windows package notes](packaging/windows/README.md)
- [Configuration template notes](packaging/windows/config/README.md)

## License

Cargo package metadata declares `MIT OR Apache-2.0`. See the package metadata in `Cargo.toml` and the license terms applicable to your use.
