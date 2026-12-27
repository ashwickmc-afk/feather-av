# Threat model

Security software is a privileged, attractive target. An anti-malware product
that can be subverted is worse than none, because it runs with high privilege
and is trusted by the operating system.

Scope: the user-mode product described in the README. The kernel driver is not
built, see `driver-design.md`.

## Assets

| Asset | Why it matters |
| --- | --- |
| Service process (`fsvc`) running as LocalSystem | Full machine control if hijacked |
| Named pipe command interface | Execution surface reachable by any local user |
| Quarantine vault | Holds live malware; a write primitive here is dangerous |
| Signature-update channel | Compromise means the scanner trusts attacker rules |
| File parsers | Untrusted input, runs with high privilege |
| AMSI provider | Loaded *inside* PowerShell, VBScript, Office and other hosts |

## Threats

### Spoofing: unauthorised pipe clients

Any local process can connect to a named pipe. The service must:

- Set an explicit DACL on the pipe (no `Everyone` write).
- Read the client's process token and reject callers lacking the intended
  privilege for privileged operations (scan, quarantine restore, config).
- Never accept a command that names a path the caller could not already access.

### Tampering: quarantine vault

**Current state:** the tray app's vault is an ordinary directory under
`%LOCALAPPDATA%\FeatherAV\quarantine`; files are moved there unencrypted and
any process running as the user can read, alter, or delete them (and edit the
signature database). The production-vault controls below are only partly met
in user mode (path containment checks, reparse-point-safe opening of the
source, and a separate sidecar): there is no encryption or DPAPI keying, no
privileged service or tamper protection, and no restore flow yet.

- Canonicalise every path and reject results outside the vault root.
- Open with `FILE_FLAG_OPEN_REPARSE_POINT` so a junction or symlink cannot
  redirect the write.
- Store metadata and blob separately, and treat the metadata as untrusted on
  read.
- Encrypt blobs with AES-GCM; key material via DPAPI machine scope, never on
  disk in plaintext.
- Restore writes to a user-chosen path and never overwrites silently.

### Repudiation: audit trail

Every scan verdict, quarantine, restore and config change is appended to an
append-only log with a monotonic sequence number. Logs used for telemetry or
sent off the machine redact full paths unless the user opts in; the local
operator logs needed for recovery are the documented exception below.

### Information disclosure

- Default telemetry is hashes and verdicts only. No file content, no paths.
- Error messages shown to users are generic; detail goes to the service log.
- Logs must never contain file content or secrets. Telemetry and any log sent
  off the machine must also redact paths inside the quarantine vault and full
  local paths unless the user opts in.
- **Local-path exception:** on the local machine, the tray app's
  `%LOCALAPPDATA%\FeatherAV\live-log.txt`, `last-scan.txt`, and each
  quarantine `.quarantine.txt` sidecar record file paths
  (original, scanned, and/or vault destination) so a detection can be
  recovered by hand. They stay in the local user profile and must not be
  copied into telemetry. The current app sends no telemetry.

### Denial of service: the scan itself

The scanner runs at high privilege over attacker-influenced input:

- **Zip bombs**: cap decompression ratio, total extracted bytes, entry count and
  recursion depth. Refuse nested archives past the depth limit.
- **Huge files**: hash streaming, never load a whole file into memory. Content
  analysis buffers only a bounded PE prefix and the longest-pattern
  look-behind.
- **Deep trees**: cap walk depth; do not follow reparse points.
- **Named pipes / device paths**: only scan regular files; skip `\\.\` paths.
- **CPU starvation**: bounded worker pool, background I/O priority, and a
  per-scan time budget.

### Elevation of privilege: parser bugs

File parsing is the highest-risk code in the product.

- `fparse` uses `goblin` and `#![forbid(unsafe_code)]`.
- `fdetect` is safe Rust (`#![forbid(unsafe_code)]`), caps rule files at 1 MiB,
  and analyzes file content as a bounded stream. Malformed rule sets are
  rejected atomically, never partially applied.
- Every parser entry point is fuzzed. A parser panic must be a clean error, not
  a crash of the service.
- Archive extraction happens in a scratch directory with quotas, not in memory
  without limits.

### The AMSI provider: special case

The AMSI provider DLL is loaded into third-party processes that are often
already handling hostile input.

- **It must never panic.** A panic unwinding across the FFI boundary, or an
  abort, terminates the host application. The `famsi` crate must therefore be
  built with `panic = "unwind"` and wrap every entry point in `catch_unwind`,
  even though the workspace release profile uses `abort` for the binaries.
  This is a required profile override when `famsi` is added.
- It must not block on I/O longer than the AMSI timeout allows, or the host
  process hangs.
- It must tolerate a dead service: return `AMSI_RESULT_NOT_DETECTED` rather than
  stalling the host.

### Supply chain: signature updates

- Updates are signed with Ed25519; the public key is compiled into the binary.
- A manifest must be monotonic in version. A validly signed older manifest is
  still refused, so an attacker with a historic signing key cannot roll back to
  a known-blind rule set.
- Download over TLS *and* verify the signature. TLS alone is not authenticity.
- Rule files are parsed as data. A malformed rule set is rejected, never
  partially applied.

## Out of scope

- Kernel-mode rootkits and bootkits. Without a driver and ELAM the product
  cannot see them, and claiming otherwise would be dishonest.
- Hardware implants, firmware.
- A malicious administrator. LocalSystem is by definition trusted.

## Assumptions

- The OS is patched. Windows 10 22H2 is out of support, so Windows 11 is the
  primary target.
- The user has not disabled Secure Boot or test signing.
- Defender remains active until shadow-mode evaluation passes.
