# Windows release package

The release ZIP contains `agent.exe`, `viewer.exe`, `system_service.exe`, `Install-DeskOmega.ps1`, configuration reference templates, and documentation under `docs/` (`INSTALLATION.md`, `CONFIGURATION.md`, plus the root `README.md` and `SECURITY.md`).

## Install or upgrade

1. Extract the ZIP to a stable location.
2. Open PowerShell as Administrator and run:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\Install-DeskOmega.ps1 -Action Install
   ```

The installer places application binaries under `%ProgramFiles%\DeskOmega`, installs or updates `DeskOmegaSystemService`, and stores reference templates plus service audit logs under `%ProgramData%\DeskOmega`. It preserves existing templates and runtime data during upgrades. The installer configures automatic startup and failure recovery by default. Choose `-StartupType demand` or `-StartupType disabled` to override startup; `-Recovery none` disables recovery actions.

Run the installer again from a newer extracted package to upgrade. If the service was running before an upgrade, it is stopped before the binaries are replaced and restarted afterward (unless startup is disabled).

## Uninstall

From the extracted package, in an elevated PowerShell session:

```powershell
.\Install-DeskOmega.ps1 -Action Uninstall
```

This stops/removes the service and removes the three installed application binaries. Configuration and service logs are retained. To also remove all `%ProgramData%\DeskOmega` contents, explicitly add `-PurgeData`; this permanently deletes templates and logs. Per-user identity and pairing data under `%LOCALAPPDATA%\DeskOmega` is not removed by the installer.

## Notes

- This package does not install a printer driver; the viewer's printer feature redirects verified print jobs to a spool directory.
- Configuration files are documented command-line examples, not automatically loaded application config files.
- Do not distribute private identity keys, pairing state, passwords, or environment-specific certificates with the release ZIP.
- SCM lifecycle and permissions require an elevated shell. Verify service operation on a test system before production rollout.
