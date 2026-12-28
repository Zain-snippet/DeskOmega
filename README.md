# DeskOmega

**DeskOmega is an experimental Windows remote-desktop prototype, not a production-ready remote-access product.** Versioned builds are provided for evaluation and development. Review the limitations and security guidance before running it.

DeskOmega is an independent Rust implementation; it is not affiliated with or compatible with AnyDesk.

## What’s in this repository

- A Windows x64 agent and viewer using QUIC, certificate pinning, Ed25519 device identities, pairing or optional unattended-password authentication, and capability-scoped session grants.
- A Windows service component for machine-level agent registration and control-pipe coordination.
- `DeskOmega.exe` — a unified Windows shell with Host (Allow Remote Access) and Viewer (Control Remote PC) panels that runs and supervises `agent.exe`, `viewer.exe`, and `system_service.exe` as child processes.
- Protocol, IPC, capture/codec, input, audio, clipboard, file-transfer, chat, tunnel, relay, and printer-spool components, with unit/integration tests and fuzz targets.
- A Windows release ZIP containing `deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`, the installer, reference configuration templates, checksums, and the installation/configuration/security guides.

The current release is **Windows x64 only**. The viewer/agent applications run in the interactive user session; installing the service does not itself launch an agent in that session. Launch the installed `DeskOmega.exe` (or run `agent.exe` and `viewer.exe` directly) in the intended logged-in user's session. The remote screen is displayed in the viewer's own overlay window, not embedded in the DeskOmega shell. See [Installation](docs/INSTALLATION.md) and [Configuration](docs/CONFIGURATION.md).

## Important limitations

- This is an early-stage prototype. It has not had an independent security audit, code signing, or broad hardware/network deployment testing. Do not use it for unattended production access or expose it to untrusted networks.
- The default agent listener is loopback-only (`127.0.0.1:4433`). Binding to another interface requires a deliberate firewall and network review.
- The agent requires a paired viewer or configured unattended-password profile by default. Input injection is off by default; the input sink is a dry-run logger unless explicitly enabled. Optional capabilities (audio, clipboard, file transfer, tunnel, and chat) are opt-in.
- TLS certificate pinning and an agent Ed25519 key provide peer authentication only when the expected certificate/fingerprint and key are obtained over a trusted, independent channel. A checksum downloaded beside an archive is not a digital signature.
- Two-machine, cross-network/NAT, and production service-recovery behavior have not been validated. The virtual-printer feature is spool-file redirection, not a Windows printer driver.

Read [Security](SECURITY.md) before enabling input, unattended access, or optional capabilities.

## Get the release

For the versioned Windows package, use the [GitHub Releases](https://github.com/Zain-snippet/DeskOmega/releases) page. Verify the downloaded ZIP against its `.sha256` sidecar before extracting. The sidecar detects accidental corruption; it does not authenticate the publisher independently of GitHub. Installation is an administrator-level operation; see [Installation](docs/INSTALLATION.md).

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

A tag `vX.Y.Z` triggers the Windows release workflow. The tag must match the workspace version in `Cargo.toml` (currently `0.1.1`).

## Documentation

- [Installation and upgrade/uninstall](docs/INSTALLATION.md)
- [Configuration and command-line examples](docs/CONFIGURATION.md)
- [Security policy and vulnerability reporting](SECURITY.md)
- [Windows package notes](packaging/windows/README.md)
- [Configuration template notes](packaging/windows/config/README.md)

## License

Cargo package metadata declares `MIT OR Apache-2.0`. See the package metadata in `Cargo.toml` and the license terms applicable to your use.
