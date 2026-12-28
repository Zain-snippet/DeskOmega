# Windows installation

DeskOmega's published package is for **Windows x64**. The overlay's capture-exclusion behavior requires Windows 10 version 2004 / build 19041 or later. This is an experimental prototype; review the root [README](../README.md) and [Security policy](../SECURITY.md) before installation.

## Download and verify

1. Download `DeskOmega-<version>-windows-x64.zip` and its matching `.zip.sha256` file from the [GitHub Releases](https://github.com/Zain-snippet/DeskOmega/releases) page.
2. In PowerShell, change to the download directory and compare the archive hash with the sidecar:

   ```powershell
   $archive = (Resolve-Path '.\DeskOmega-0.1.1-windows-x64.zip').Path
   $sidecar = "$archive.sha256"
   $expected = ((Get-Content -Raw $sidecar).Trim() -split '\s+')[0].ToLowerInvariant()
   $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
   if ($actual -ne $expected) { throw 'SHA-256 mismatch; do not use this archive.' }
   "SHA-256 verified: $actual"
   ```

   Replace `0.1.1` with the version you downloaded. A matching hash checks file integrity against the sidecar, but is not a publisher signature: if the archive and sidecar are both replaced, this check alone cannot detect it.
3. Extract the ZIP to a stable directory. The archive includes `deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`, `Install-DeskOmega.ps1`, reference templates, and the Markdown guides.

## Install or upgrade the service

Installing or removing the machine service requires an elevated PowerShell window. From the extracted package directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-DeskOmega.ps1 -Action Install
```

The defaults configure `DeskOmegaSystemService` for automatic startup and restart recovery. To customize them:

```powershell
.\Install-DeskOmega.ps1 -Action Install -StartupType demand -Recovery none
```

The installer copies the four executables (`deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`) to `%ProgramFiles%\DeskOmega`, and configuration reference templates and service audit output to `%ProgramData%\DeskOmega`. It restricts the ProgramData tree to SYSTEM and Administrators, preserves existing templates during upgrades, stops/restarts an already running service around binary replacement, and closes a running `DeskOmega.exe` before replacing its binaries. Pass `-Launch` to start `DeskOmega.exe` from the installed location after installation.

**The service is not the interactive agent.** It provides machine-level registration/control coordination. For normal use, start the installed app in the intended logged-in user's session:

```powershell
& "$env:ProgramFiles\DeskOmega\deskomega.exe"
```

DeskOmega.exe is the user-facing host/viewer window. It runs and supervises `agent.exe`, `viewer.exe`, and `system_service.exe` as managed child processes (all children are terminated when DeskOmega.exe exits):

- **Host panel** — press Start to launch `agent.exe` with a fresh per-session passcode (stored as an Argon2id/DPAPI profile under `%LOCALAPPDATA%\DeskOmega\deskomega-session.bin`) and a pinned TLS certificate exported to `%LOCALAPPDATA%\DeskOmega\deskomega-host.der`. The panel shows the Connection ID (certificate SHA-256 fingerprint), endpoint, and Session passcode to share with the remote viewer, plus an `Allow live input` toggle. `Disconnect / Revoke` ends the session, stops the agent, and deletes the passcode profile and certificate.
- **Viewer panel** — enter the remote address, the host's certificate file or fingerprint, and its session passcode, then press Connect. DeskOmega starts `viewer.exe --connect ... --control --password-stdin` (the passcode goes over stdin, never the command line) and shows the remote screen in the viewer's separate overlay window.

You can also run `agent.exe` and `viewer.exe` directly from a terminal, following [Configuration](CONFIGURATION.md). The sample templates are documentation only; the applications do not parse them automatically.

To perform an upgrade, extract the new package and run its installer against the existing installation. The installer stops a running DeskOmega.exe first (which also terminates its child agent/viewer); configuration templates and per-user identity/pairing data are preserved. Back up identity and pairing data before replacing a machine or Windows user profile.

## Uninstall

In an elevated PowerShell window, from the extracted package directory:

```powershell
.\Install-DeskOmega.ps1 -Action Uninstall
```

This stops/removes the service, closes a running `DeskOmega.exe`, and removes the four installed executables. By default, it retains `%ProgramData%\DeskOmega` configuration and logs and does not remove per-user identity/pairing state under `%LOCALAPPDATA%\DeskOmega`.

To permanently delete the ProgramData configuration and service logs too, explicitly request the destructive purge:

```powershell
.\Install-DeskOmega.ps1 -Action Uninstall -PurgeData
```

Review and back up anything needed before using `-PurgeData`. Per-user data is still retained and must be removed separately if desired.

## Run without installing the service

For local development or evaluation, extract the ZIP and run the agent and viewer directly. The service is optional for standalone agent operation (`--no-service`); no administrator installation is necessary just to run those binaries. Keep the default loopback listener unless you have reviewed the exposure and firewall consequences.

```powershell
.\deskomega.exe --smoke    # verify the package's sibling binaries and passcode/process plumbing
.\deskomega.exe            # GUI: host + viewer panels
.\agent.exe --help
.\viewer.exe --help
.\system_service.exe --help
```

Follow the paired loopback walkthrough in [Configuration](CONFIGURATION.md). Do not use `--allow-unpaired` outside isolated development tests.

## Troubleshooting

- **Installer says Administrator is required:** open PowerShell using **Run as administrator**. Running the interactive agent/viewer/DeskOmega normally does not require elevation.
- **DeskOmega reports `sibling binary not found: agent.exe` (or `viewer.exe`):** all four executables must sit in the same directory. Copy the complete extracted package or reinstall; running a lone `deskomega.exe` from elsewhere cannot find its children.
- **DeskOmega reports "another agent is already running in this Windows session":** an `agent.exe` is already listening in this logon session (for example started manually). Stop it before pressing Start in DeskOmega.
- **DeskOmega viewer says `Disconnected: ...`:** the detail box shows the viewer's own error (for example certificate pin mismatch, wrong passcode, or connection refused). The agent generates a new TLS certificate each time it starts, so copy the current Connection ID (or re-copy the exported `.der` file) after every Start/Regenerate.
- **Viewer certificate mismatch:** confirm you are using the DER certificate or fingerprint from the currently running agent. The agent creates a new ephemeral TLS certificate on each start; re-export and distribute the new pin after restarting it. Never bypass pin verification.
- **Viewer rejected as unpaired:** print the viewer identity with `viewer.exe --show-identity` and add that public key using `agent.exe --pair <64-hex-public-key>`. Check that both commands run as the same Windows account that will run the agent.
- **Connection fails:** confirm the agent is running and listening on the address/port used by the viewer. The default is loopback only, so it is not reachable from another machine. For other interfaces, review Windows Firewall and network access explicitly.
- **Service reports running but no agent is listed:** start the agent in the logged-in user's session. The service does not spawn it at user logon.
- **Do not find the config file in use:** the installed `.example.txt` files are reference templates, not automatically loaded runtime configuration.
