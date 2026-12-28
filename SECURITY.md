# Security policy and vulnerability reporting

DeskOmega is an experimental prototype. It has **not** had an independent security audit, code-signing review, or broad deployment testing. Treat every release as pre-alpha software and do not rely on it for unattended production access.

## Design commitments

- **No hidden access:** There is no Everyone/anonymous/null DACL on the session control pipe. Pipes are session-scoped, message-mode, bounded-message, and reject remote clients (`PIPE_REJECT_REMOTE_CLIENTS`). Live DACL readback is exercised by tests using actual ACE SID enumeration.
- **Fail-closed pairing:** By default, agents reject unpaired viewers unless an unattended password profile is configured or `--allow-unpaired` is explicitly passed. Malformed pairing stores fail closed.
- **Certificate pinning:** QUIC clients pin the agent TLS certificate by raw DER, its 64-hex SHA-256 fingerprint, or the GUI's 6-character Connection ID. The short Connection ID carries 30 bits derived from the certificate digest and still verifies the TLS handshake signature, so it is weaker than a full fingerprint pin; use DER/SHA-256 pinning for higher-assurance deployments. The default client verifier rejects non-matching certificates; skip-verification exists only behind a non-default development feature.
- **Capability grants:** SessionGrant enforcement validates expiry, epoch, permissions, and sequence numbers on every input action. Missing permission, expired grant, wrong epoch, and replayed sequence numbers are rejected before touching the input sink.
- **Input is off by default:** `--allow-input` must be passed explicitly, and even then every injected keystroke/mouse action is grant-gated.
- **Secrets protected at rest:** Device identity, pairing state, and unattended password verifiers are DPAPI-protected per user. Passwords are never stored or transmitted; the unattended exchange uses Argon2id challenge-response.
- **Bounded parsing:** Protocol frames, relay packets, clipboard payloads, file-transfer chunks, and audio packets all have bounded lengths and are validated before allocation.

## Trust boundaries and warnings

- **TLS certificate is ephemeral per agent start:** The agent generates a fresh self-signed certificate each time it starts. Re-export and redistribute the new Connection ID/fingerprint/DER after every restart. Pinning an old certificate will fail.
- **Short GUI credentials:** The GUI displays a 6-character Connection ID and 6-character one-time passcode for usability. The passcode is still checked through an Argon2id challenge-response with a lockout after five failures, and the Connection ID still gates the TLS certificate, but both shorter values have less entropy than the full CLI forms. Enable sharing only on trusted networks.
- **Checksums are not signatures:** The setup `.exe.sha256` sidecar detects accidental corruption. It does not authenticate the publisher independently of GitHub. If both installer and sidecar are replaced, a hash match proves nothing about provenance.
- **`--allow-unpaired` is insecure:** It accepts any viewer without password authentication. Use only for isolated development loops, never on networks you do not trust.
- **Input injection changes the desktop:** `--allow-input` combined with a live grant routes keyboard/mouse input through Win32 `SendInput`. Do not enable it unless an authenticated, paired viewer is deliberately granted control.
- **No printer driver:** The virtual-printer feature spools verified PrintJob redirections to a directory. It is not a Windows printer driver and does not install spooler components.
- **No unattended remote deployment:** The service installation path requires Administrator and mutates SCM state; it must not be scripted blindly across machines.

## Recommended safe use

1. Download the single setup `.exe` from the [GitHub Releases](https://github.com/Zain-snippet/DeskOmega/releases) page and verify its `.exe.sha256` sidecar.
2. Review and approve the Windows administrator prompt only for a trusted release; setup installs a machine-wide app and service.
3. Keep active sharing restricted to trusted LAN/VPN peers. While sharing is on, the GUI listener binds UDP 4433 on available interfaces. The installer adds a firewall rule for `agent.exe` UDP 4433 on all network profiles so home Wi-Fi marked Public works; do not forward this port from the internet or use sharing on untrusted networks.
4. Share the current 6-character Connection ID and one-time passcode through a trusted channel. The certificate is ephemeral and both change after the agent restarts.
5. Enable keyboard/mouse input only when the remote person is expected to control the desktop. Input remains capability-grant gated.
6. Never use `--allow-unpaired` outside isolated development.
7. Back up `%LOCALAPPDATA%\DeskOmega` identity/pairing state if session continuity matters. Uninstall intentionally preserves per-user and machine service data.

## Vulnerability reporting

There is no dedicated security contact or bounty program for this prototype. Report concerns by opening an issue in this repository (or, for sensitive material, contacting the repository owner through GitHub) with steps to reproduce. Do not post exploit code, live credentials, or session secrets in public issues.

## Known out-of-scope items

- Independent security audit and formal threat model
- Code signing / Authenticode signatures for released binaries
- Hardened SCM service lifecycle and reboot behavior
- Two-machine/NAT/cross-network penetration validation
- Production key rotation and certificate distribution
