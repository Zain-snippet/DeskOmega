# Windows release package

The release ZIP contains `deskomega.exe`, `agent.exe`, `viewer.exe`, `system_service.exe`, `Install-DeskOmega.ps1`, configuration reference templates, and documentation under `docs/` (`INSTALLATION.md`, `CONFIGURATION.md`, plus the root `README.md` and `SECURITY.md`).

`deskomega.exe` is the user-facing application. It provides Host (Allow Remote Access) and Viewer (Control Remote PC) panels and manages the other three executables as child processes. All four files must stay together in the same directory.

## Install or upgrade

1. Extract the ZIP to a stable location.
2. Open PowerShell as Administrator and run:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\Install-DeskOmega.ps1 -Action Install
   ```

The installer places the four application binaries under `%ProgramFiles%\DeskOmega`, installs or updates `DeskOmegaSystemService`, and stores reference templates plus service audit logs under `%ProgramData%\DeskOmega`. It preserves existing templates and runtime data during upgrades. The installer configures automatic startup and failure recovery by default. Choose `-StartupType demand` or `-StartupType disabled` to override startup; `-Recovery none` disables recovery actions.

Run the installer again from a newer extracted package to upgrade. A running `DeskOmega.exe` is asked to close before its binaries are replaced (its child agent/viewer processes are terminated with it; the passcode profile is cleared on clean exit). If the service was running before an upgrade, it is stopped before the binaries are replaced and restarted afterward (unless startup is disabled).

Start the installed app from the Start menu / Run dialog or with:

```powershell
& "$env:ProgramFiles\DeskOmega\deskomega.exe"
```

Pass `-Launch` to the installer to start it automatically after installation. Verify an installation without opening the GUI by running `& "$env:ProgramFiles\DeskOmega\deskomega.exe" --smoke`.

## Using DeskOmega

- **Host panel:** press **Start**. The agent starts on loopback (`127.0.0.1:4433`) with a fresh session passcode and pinned TLS certificate. Copy the **Connection ID** (certificate SHA-256 fingerprint; also in `%LOCALAPPDATA%\DeskOmega\deskomega-host.der`) and **Session passcode** for the remote viewer. `Allow live input` restarts the agent with keyboard/mouse injection enabled; `Disconnect / Revoke` ends the session, stops the agent, deletes the passcode profile/certificate, and rotates the passcode.
- **Viewer panel:** enter the remote address, the host's `.der` certificate path or 64-hex fingerprint, and the session passcode, then press **Connect**. The remote screen opens in the viewer's separate overlay window (hotkeys: `Ctrl+Alt+O` opacity, `Ctrl+Alt+T` click-through, `Ctrl+Alt+H` hide/show). The passcode is passed to `viewer.exe` over stdin, never on the command line.
- Status boxes report missing executables, an already-running agent, unexpected agent exits, and viewer connection errors. Both the host and viewer listen/connect over loopback by default; two-machine use requires deliberate network exposure review.

## Uninstall

From the extracted package, in an elevated PowerShell session:

```powershell
.\Install-DeskOmega.ps1 -Action Uninstall
```

This stops/removes the service, closes a running `DeskOmega.exe`, and removes the four installed application binaries. Configuration and service logs are retained. To also remove all `%ProgramData%\DeskOmega` contents, explicitly add `-PurgeData`; this permanently deletes templates and logs. Per-user identity and pairing data under `%LOCALAPPDATA%\DeskOmega` is not removed by the installer (the app's own `deskomega-session.bin` / `deskomega-host.der` session files are deleted when DeskOmega exits cleanly).

## Notes

- This package does not install a printer driver; the viewer's printer feature redirects verified print jobs to a spool directory.
- Configuration files are documented command-line examples, not automatically loaded application config files.
- Do not distribute private identity keys, pairing state, passwords, or environment-specific certificates with the release ZIP.
- SCM lifecycle and permissions require an elevated shell. Verify service operation on a test system before production rollout.
