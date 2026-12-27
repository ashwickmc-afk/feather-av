# Replacing Windows Defender: what it actually takes

This document records what Feather AV would have to build, sign, and be
accepted for in order to replace Microsoft Defender Antivirus on Windows 11,
and why the current app stays in shadow mode instead of trying to disable
Defender or register itself early.

## Current status (v0.1)

- `feather.exe` (CLI) and the tray app's **Quick scan** / **Scan path** buttons
  are **user-mode on-demand scanners**. They hash files against a SHA-256
  signature list and report detections; on-demand scans never quarantine or
  delete.
- `feather-app.exe` also runs a **user-mode, post-write real-time watcher** in
  shadow mode. It watches the existing folders among Desktop, Downloads, and
  Documents under the user's profile (`%USERPROFILE%`), hashes new or changed
  files up to 256 MiB against `hashes.txt` (reloaded for each batch), and moves
  signature matches into `%LOCALAPPDATA%\FeatherAV\quarantine` with a metadata
  sidecar. It logs to `live-log.txt` and shows a tray balloon. Nothing is
  deleted (across volumes the copy is verified by SHA-256 before the original
  is removed); locked files fail with an alert and stay in place.
- What exists is **after-the-write quarantine only**. Nothing blocks a write or
  an execution before it happens, nothing intercepts file, process, registry,
  or network activity, and nothing in the tray app touches Defender, Windows
  Security Center (WSC), AMSI, or the registry keys that control Defender. The
  database and vault are ordinary user-writable files under `%LOCALAPPDATA%`;
  the vault is not encrypted or tamper-protected. A separate console helper
  (`feather-wsc`, see README) exists only for test-VM experiments with WSC
  provider registration: it is never called by the app, requires UAC and a
  typed confirmation, and is not a production registration path.
- Windows Defender stays enabled and registered as the system's anti-malware
  provider. The tray app says so in its header and status line.

This is deliberate. Disabling Defender while the only real-time component is
an unsigned user-mode watcher that cannot block anything would leave the
machine with less protection than before Feather AV was installed.

## Why we do not disable Defender manually

- On current Windows 11 builds, Tamper Protection causes supported Defender
  settings (e.g. `DisableAntiSpyware`) to be ignored, and the setting is not a
  supported integration surface anyway.
- Editing WSC or Defender state directly through undocumented interfaces is
  unsupported, breaks across updates, and can leave Windows Security showing
  stale or contradictory status, the opposite of what an anti-malware product
  should do.
- Stopping `MsMpEng` or uninstalling Defender removes services (network
  inspection, cloud protection, PUA blocking, attack surface reduction) that
  Feather AV does not replace.

The only supported way for Defender to step aside is for a **real** anti-malware
provider to register with Windows Security Center and report healthy status.
Microsoft then disables Defender's real-time protection automatically. That
path has prerequisites Feather AV does not meet yet.

## Components a Defender replacement needs

| Capability | Windows mechanism | Requirements / blockers |
|---|---|---|
| On-access blocking (pre-execution) | Kernel minifilter driver (`FltRegisterFilter`) plus process, image, and registry callbacks | Kernel driver signed for Windows 11; EV certificate and Microsoft attestation signing; separate x64/ARM64 builds; crash and deadlock safety. Not built; the user-mode watcher only quarantines after the write |
| Early boot protection | ELAM driver using `IoRegisterBootDriverCallback` | ELAM-signed through Microsoft's partner process; must follow strict load-time limits |
| Tamper resistance | Protected Process Light (PPL) anti-malware signing for the service and its binaries | Microsoft-issued anti-malware certificate (MVI); without it admin-level malware can stop the service |
| Script / in-memory scanning | AMSI provider: COM in-proc server implementing `IAntimalwareProvider` (and the `IAntimalware` server) registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers` | Machine-wide install (admin), in-proc DLL loaded into arbitrary host processes, must never block or crash the host, robust against hostile callers |
| Windows Security status | Register with Windows Security Center (WSC) as an anti-virus provider and report enabled/up-to-date state | Partner onboarding; WSC registration is what makes Defender go passive. Unsupported for hobby projects. A separate test-only helper (`feather-wsc`, see README) writes one provider record after UAC and a typed confirmation in a disposable VM; its `STATE` is static and the tray app never calls it |
| Signature updates | Signed update channel; verify signatures before loading | Signing key management, rollback protection, update server or offline package |
| Quarantine | Encrypted, access-controlled vault with restore | The tray app has an unencrypted user-mode vault that any process running as the user can alter; production needs a privileged service and PPL-like protection so malware cannot tamper with it |
| Notifications | Toast/tray notifications and a Security UI | Already partly present in the tray app (balloon + log) |
| Behavior monitoring / cloud | Process behavior rules, reputation, sample submission | Large scope; separate architecture work |

Ordering matters: the update and quarantine pieces can be built in user mode
first. The real-time pipeline and AMSI cannot ship responsibly without the
signing and partner prerequisites, because unsigned or unprotected components
would either not load on a default Windows 11 machine or be trivially disabled
by malware.

## What is realistic next for this repository

1. **Stay in shadow mode** while the user-mode engine grows: YARA-style rules
   and PE header heuristics are built; next are archive recursion (Phase 2),
   an encrypted quarantine vault (Phase 3), and signed signature updates
   (Phase 4).
2. **User-mode watcher and service** (Phase 5): the tray app now has a
   per-user watcher that quarantines matches after they change. Next is a
   Windows service that reacts to volume mount and file-change notifications,
   so coverage does not depend on the tray app and reaches more locations.
   Limits: still no pre-execution blocking, no self-protection.
3. **AMSI provider** (Phase 6) only if it can be built and tested with a real
   signed build; until then, do not register anything under the AMSI key.
4. **Driver research** is documented in `docs/driver-design.md`; build it only
   after signing and validation infrastructure exists.
5. **WSC registration** (Phase 8) is the *last* step, not the first: it is the
   switch that makes Defender step aside and should only be flipped when
   Feather AV has on-access blocking (a signed kernel minifilter), a protected
   service, and an update channel that actually work. The current user-mode
   post-write watcher does not meet those criteria.

## What the tray app does today

- On-demand scans of Desktop/Downloads/Temp (quick scan) or an operator-typed
  file/folder. These are report-only: nothing is quarantined, removed, or
  modified.
- Refuses to scan with a missing, malformed, or empty signature database unless
  rules are loaded from the `rules` directory or the operator explicitly allows
  it; in that case the log and status say the scan cannot detect malware.
- Runs optional YARA-subset rules and PE header heuristics from
  `%LOCALAPPDATA%\FeatherAV\rules` when that directory exists, during the same
  streaming read as the hash. A malformed rule file fails the scan, and a
  missing directory means no rules and no PE heuristics.
- Writes a full on-demand log to `%LOCALAPPDATA%\FeatherAV\last-scan.txt`;
  detections produce a tray balloon.
- Runs user-mode real-time protection (on by default): watches the existing
  folders among Desktop, Downloads, and Documents under `%USERPROFILE%`, hashes
  new or changed files up to 256 MiB after a 600 ms debounce, and checks them
  against `hashes.txt` and the optional `rules` directory, both reloaded for
  each batch. Signature, rule, and PE heuristic matches are moved into
  `%LOCALAPPDATA%\FeatherAV\quarantine` with a `.quarantine.txt` sidecar
  naming the original path, SHA-256, label, and time. Never deletes; across
  volumes the copy is verified by SHA-256 before the original is removed.
  Locked files fail with an alert and stay where they are.
- Appends `QUARANTINED` / `DETECTED` (quarantine failed) lines to
  `%LOCALAPPDATA%\FeatherAV\live-log.txt` and reports the same events in the
  window log and a tray balloon. The local log records the original and vault
  paths.
- Optional per-user autostart via `HKCU\...\Run` (no admin rights required).
- Runs single-instance; closing the window keeps it in the tray so a scan in
  progress is not interrupted.
- Limits: post-write only (no blocking of writes or execution), user-writable
  database and rules, no archive recursion, unencrypted vault, no
  self-protection, no WSC/AMSI/Defender changes in the tray app (the separate,
  opt-in `feather-wsc` test helper is documented in the README and is for
  disposable VMs only).

## Verification checklist before claiming "replaces Defender"

- [ ] Real-time scan blocks a test sample before execution on a clean Windows 11 VM.
- [ ] Service survives kill attempts by an admin-level test process (PPL).
- [ ] ELAM driver loads and passes Microsoft's boot-time checks.
- [ ] AMSI provider tested inside PowerShell, JScript, VBScript, and Office host processes.
- [ ] WSC shows Feather AV as enabled and up to date, and Defender's RTP turns off automatically.
- [ ] Uninstall restores Defender's active state cleanly.
- [ ] Every binary and update is signed and verified at load time.

The current user-mode watcher does not tick the first box: it can quarantine a
sample after it is written but cannot prevent its execution. WSC registration
and the remaining boxes are future work.
