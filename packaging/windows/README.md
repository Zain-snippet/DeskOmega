# Windows setup package

`Build-Release.ps1` produces one user-facing download: `DeskOmega-Setup-<version>.exe`, plus a SHA-256 sidecar. The native Rust setup embeds `deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`, and reference configuration templates. On install, the helper executables are placed under `%ProgramFiles%\DeskOmega`; the user downloads and runs only the setup executable.

## Build and validate

From the repository root on Windows:

```powershell
cargo build --release -p agent -p viewer -p system_service -p deskomega
./packaging/windows/Build-Release.ps1 -OutputDirectory "$PWD\dist"
```

The build script stages the four release binaries and templates, builds `deskomega_setup` with the `embedded-payload` feature, and emits the installer plus `.sha256`. The embedded feature is only used by packaging; regular workspace builds do not need a payload directory.

Run `DeskOmega-Setup-<version>.exe --extract-only [destination]` to validate/extract its embedded payload to a temporary directory (or an optional destination) without elevation or installation. A normal double-click requests elevation, installs or upgrades in place (closing/terminating older DeskOmega processes, removing the existing service, and atomically replacing application files without requiring manual uninstall), configures the UDP 4433 firewall rule for `agent.exe` on all network profiles, creates a Start Menu shortcut/uninstall entry, and launches the GUI through Explorer so the application runs in the interactive user's context. Existing saved settings and user-edited templates are preserved.

The app's existing GUI supports both hosting and viewing in one installation. It displays the host LAN address, 6-character Connection ID, and 6-character one-time passcode; the viewer accepts another PC's address, 6-character ID, and passcode. Cross-network/public Internet routing is not provided automatically; use sharing only on trusted LAN/VPN networks.

## Security and operations

- The setup doesn't embed credentials, identity keys, pairing secrets, or per-user data.
- The service audit log and reference templates are stored under `%ProgramData%\DeskOmega`; user session material remains under `%LOCALAPPDATA%\DeskOmega`.
- Uninstall is registered in Windows Installed Apps and preserves user settings/logs. It removes the service, firewall rule, application files and Start Menu shortcut.
- The setup has no silent install mode; it requests UAC consent for machine-wide changes.
- The checksum sidecar detects accidental corruption but is not a code signature.
