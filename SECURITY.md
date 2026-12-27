# Security Policy

Feather AV is experimental, pre-1.0 software that runs in shadow mode alongside Microsoft Defender. See [`docs/threat-model.md`](docs/threat-model.md) for the threat model and documented gaps.

## Reporting a vulnerability

Use GitHub private vulnerability reporting:

https://github.com/ashwickmc-afk/feather-av/security/advisories/new

Do not open a public issue, pull request, or discussion for a vulnerability. Include the affected version or commit, the component (binary or crate), reproduction steps (a minimal proof of concept if possible), and the impact. Do not attach live malware samples or personal data; share hashes or a non-malicious proof of concept in the advisory.

## Supported versions

Fixes go to these lines only:

- `0.1.x`: supported; only the latest release gets fixes.
- `main`: supported for development; fixes land here first.
- Forks, older local builds, and anything else: not supported.

There is no LTS branch and no backport policy before 1.0.

## Before you test

The tray app and CLI never disable or modify Microsoft Defender, tamper protection, or Windows Security Center (WSC); Defender stays the system's anti-malware provider unless you opt into the VM-only `feather-wsc` helper described below. Everything is user-mode, and the live watcher reacts after a file is written (`ReadDirectoryChangesW`), so it cannot block a write or an execution first.

`feather-wsc` is for disposable test VMs only: `register` and `unregister` write one WSC provider record under `HKLM` after UAC and a typed confirmation, and a healthy record can make Windows put Defender into passive mode.

The quarantine vault is not encrypted and is user-writable. `hashes.txt` and `%LOCALAPPDATA%\FeatherAV\quarantine` are ordinary files under the user profile; any process running as the user can read, alter, or delete them. There is no privileged service and no tamper protection yet.

## In scope

- Memory-safety, FFI, or binding bugs in `apps/fgui/src/win32.rs` or any other `unsafe` code (for example in `quarantine.rs`, `live.rs`, or `wsc.rs`).
- Parser or signature-database bugs in `fcore`, `fsig`, or `fengine`, such as a malformed `hashes.txt` being partly accepted or crashing a scan.
- Path traversal, TOCTOU, reparse-point, or junction escapes in the quarantine vault or live watcher, including moving, reading, or overwriting a file outside the intended target or vault root.
- Privilege escalation or bypassing the UAC elevation or typed confirmation in `feather-wsc`.
- DLL search-order or DLL loading issues, such as a library loaded from a user-writable directory instead of `System32`.
- Denial of service via malformed inputs (database lines, file names, change buffers, registry values).
- Ways the tray app writes outside `HKCU` or changes Defender, WSC, or tamper-protection state on its own.

## Out of scope

- Runtime limitations documented in [`README.md`](README.md), [`docs/threat-model.md`](docs/threat-model.md), and [`docs/defender-replacement.md`](docs/defender-replacement.md): post-write-only protection, no pre-execution blocking, locked files failing to quarantine, and report-only on-demand scans.
- Unencrypted, user-writable vault and database, and incomplete scans on reparse points or `--max-depth`, as documented.
- Defender, firewall, SmartScreen, or WSC policy configuration, including the fact that `feather-wsc register` can put Defender into passive mode.
- Missing signed kernel minifilter, ELAM, PPL protection, AMSI provider, or signed update channel; these are researched or planned, not built.
- Findings that require prior local administrator rights, physical access, a malicious local admin, or a machine where `feather-wsc register` was run.
- Hardening the threat model already lists as future work.

## Rules for researchers

- Test only on systems you own or are explicitly authorized to test.
- Use a disposable virtual machine for anything involving `feather-wsc`.
- Never attach live malware samples, credentials, or personal data to a public issue; share hashes or a non-malicious proof of concept through the advisory.
- Give the project a reasonable window to fix and release before public disclosure, and coordinate the timeline through the advisory.
- Do not access, modify, or delete data that is not yours.

## Response

No SLA is promised; this is a small pre-1.0 project. Accepted reports are fixed on `main` and the advisory is updated.
