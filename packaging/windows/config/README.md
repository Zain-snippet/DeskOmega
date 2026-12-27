# Configuration and runtime state

DeskOmega currently uses command-line options rather than a parsed TOML/JSON application configuration. These files are reference templates, not files that the applications automatically load. Copy options into your own shortcut or launch script and adjust them for your environment.

The installer places these templates in `%ProgramData%\DeskOmega\config` only if a file with that name is not already present. Upgrades never overwrite local edits.

- `agent-arguments.example.txt` shows a loopback-only agent launch and optional state paths.
- `viewer-connect.example.txt` shows the pinning options required for a viewer connection. Replace the placeholders with values obtained through a trusted channel; do not disable certificate or key pinning.
- `service-policy.example.txt` documents the SCM startup and recovery options used by the installer.

Device identity and pairing state are sensitive local data. By default, the agent and viewer store them under the interactive user's `%LOCALAPPDATA%\DeskOmega`; service audit output and the installer-managed templates live under `%ProgramData%\DeskOmega`. The installer restricts ProgramData writes to SYSTEM and Administrators. Back up identity files securely if continuity is required; do not copy private identity material into a release package.
