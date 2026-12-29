# Windows installation

DeskOmega is distributed as a single **Windows x64 setup executable**. The download contains the GUI, host agent, viewer, service helper, and reference configuration templates. During setup, helper executables are unpacked under `%ProgramFiles%\DeskOmega`; they are not separate downloads and are managed by the DeskOmega GUI. The app provides both **sharing this PC** and **connecting to another PC** from the same installation.

DeskOmega remains an experimental prototype. Review the [README](../README.md) and [Security policy](../SECURITY.md) before installation. Windows 10 version 2004 / build 19041 or newer is required for capture-exclusion behavior.

## Install

1. Download `DeskOmega-Setup-<version>.exe` and the matching `.exe.sha256` sidecar from [GitHub Releases](https://github.com/Zain-snippet/DeskOmega/releases).
2. Optionally verify the SHA-256 digest in PowerShell:

   ```powershell
   $installer = (Resolve-Path '.\DeskOmega-Setup-0.1.9.exe').Path
   $expected = ((Get-Content -Raw "$installer.sha256").Trim() -split '\s+')[0].ToLowerInvariant()
   $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLowerInvariant()
   if ($actual -ne $expected) { throw 'SHA-256 mismatch; do not run this installer.' }
   ```

   Replace `0.1.9` with the downloaded version. A sidecar is an integrity check, not a publisher signature.
3. Double-click the setup executable and approve the Windows administrator prompt. Setup installs or upgrades in place: if an older DeskOmega is already installed (even if it is still running), setup closes or terminates the old app processes, removes and recreates the DeskOmega service, replaces all application files, adds the host firewall rule, refreshes the Start Menu shortcut/uninstall entry, and opens DeskOmega. No manual uninstall, archive extraction, or separate downloads are needed.

The native setup is self-contained. For developer/package validation only, `DeskOmega-Setup-<version>.exe --extract-only [destination]` validates and extracts the embedded payload under the current user's temporary directory (or the optional destination) without installing anything.

## Use the app

The main window contains both workflows:

- **Allow someone to control this PC:** Start sharing, then provide the other person this PC's address, 6-character Connection ID, and 6-character one-time passcode. The address uses this PC's active LAN IPv4 route and UDP port 4433. Enable **Allow live input** only when keyboard and mouse control are intended. **Disconnect / Revoke** ends sharing and invalidates the session passcode.
- **Control another PC:** enter that PC's address, 6-character Connection ID, and passcode, then select **Connect**. The remote screen opens in a separate viewer window. Use **Disconnect** to end the connection.

Both machines need to be reachable over the same LAN or a configured VPN. Direct connections across the public internet/NAT are not provided automatically; do not expose the port to untrusted networks. The agent verifies the certificate, and the passcode is sent to its viewer child over stdin—not on a command line or in logs.

The Windows service is for machine-level registration/control coordination; it does not launch an interactive host by itself. Start the GUI in the signed-in user's session. The GUI manages its host and viewer child processes, and closing the app ends those sessions.

## Upgrade and uninstall

Run a newer setup executable and approve elevation to upgrade. Older DeskOmega versions are replaced automatically; you do not need to uninstall first. Setup closes the running app gracefully, terminates any remaining DeskOmega processes from the install folder, stops/removes the existing service through Windows SCM, atomically replaces the binaries, and recreates the service, firewall rule, shortcut, and uninstall entry. Existing reference templates, saved PCs, per-user settings, and shared machine data are preserved.

To uninstall, open **Settings → Apps → Installed apps → DeskOmega → Uninstall**. The uninstaller stops and removes the service and firewall rule, removes the application files and Start Menu shortcut, and preserves per-user identity/settings and machine service data/logs. Per-user session profiles and certificates are invalidated when DeskOmega exits cleanly; do not delete data manually unless you have backed up anything you need.

## Troubleshooting

- **Windows asks for administrator approval:** the setup installs a machine-wide app and Windows service. Approve the prompt only if the installer came from the expected DeskOmega release.
- **The other PC cannot connect:** confirm the displayed address, port 4433, the current 6-character Connection ID and passcode, and that both computers are reachable on the same LAN/VPN. Setup adds a Windows Firewall rule for `agent.exe` UDP 4433 on all network profiles, including home Wi-Fi marked Public; if an older installation still fails, run the newer setup again to refresh the rule. Also check third-party firewalls, VPN routing, and Wi-Fi client isolation. Do not forward port 4433 from the internet.
- **Setup fails or reports a service error:** read the failing step and command output in the error dialog. Setup also appends full details, including command output, to `%LOCALAPPDATA%\DeskOmega\setup.log` (it records no credentials or passcodes). Upgrades from older builds repair restrictive permissions on `%ProgramData%\DeskOmega` automatically; rerun the current setup executable if an earlier upgrade failed during service startup.
- **Connection ID changed:** the agent uses a fresh ephemeral certificate when it starts. Share the currently displayed Connection ID each time a new sharing session starts.
- **Wrong passcode or Connection ID:** re-enter the host's current 6-character one-time passcode and 6-character Connection ID. Both change when the host restarts sharing. Never bypass certificate verification.
- **Viewer shows Disconnected:** read the status detail in the GUI; it reports the connection error and suggests checking reachability, authentication, and current host details.

## Build the installer from source

On Windows with Rust stable, run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
./packaging/windows/Build-Release.ps1 -OutputDirectory "$PWD\dist"
```

The packaging script produces only `DeskOmega-Setup-<version>.exe` and its `.sha256` sidecar in `dist/`.
