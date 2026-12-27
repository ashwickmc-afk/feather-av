# Minifilter driver design: researched, not built

Status: research only. No driver code exists in this repository.

This document records what a kernel component would require so the decision can
be made with full information. Everything below is unimplemented.

## Why user mode cannot cover this

User-mode code cannot intercept a file open before the object manager hands the
handle to the caller. Practically that means:

| Capability | User mode | Minifilter |
| --- | --- | --- |
| Detect a file after it is written | Yes, milliseconds later | Yes |
| Block a script before execution | Yes, via AMSI | Yes |
| Block a native EXE on first execution | No | Yes |
| Survive a rename-then-execute race | No | Yes |
| Protect its own binaries from tampering | No | Yes |
| Load before boot drivers (ELAM) | No | Yes |

This is the single unavoidable gap in the user-mode design: the first execution
of a brand-new native binary is not blocked, only detected afterward.

## Architecture

```
User mode                                Kernel
┌──────────────────────┐                ┌───────────────────────────┐
│ fsvc (LocalSystem)   │◄──port────────►│ featherflt.sys (KMDF)     │
│  engine, verdicts    │  FltSendMessage│  IRP_MJ_CREATE callback   │
└──────────────────────┘                │  name cache                │
                                        │  quarantine gate           │
                                        └───────────────────────────┘
```

- **Altitude** `320000`-`329999` (`FsFilter Anti-Virus`). Above encryption and
  compression layers, below the file-system stack. Microsoft assigns altitudes;
  a chosen value must be registered.
- **Pre-operation** on `IRP_MJ_CREATE` with `FLT_PREOP_SYNCHRONIZE` so the
  verdict can block the open. Evaluate `DesiredAccess` and `FileInformationClass`
  to avoid scanning directories, metadata-only opens, and paging I/O.
- **Post-operation** on `IRP_MJ_CLEANUP` to enqueue a scan of files written
  after the handle closes, which catches writes to an already-open handle.
- **Communication** via `FltCreateCommunicationPort`. The user-mode service
  receives `(volume_id, file_id)`, resolves the path from the volume, scans,
  and replies.
- **Cache** inside the driver: `file_id` plus a generation counter so a modified
  file is re-scanned. Round-trip to user mode is too slow for every open.

## Verdict policy

The hard question is what the driver does when the service is dead.

| Policy | Behaviour | Risk |
| --- | --- | --- |
| Fail-open | Allow the open, log the gap | Malware runs while the service is down |
| Fail-closed | Block all opens | The machine stops booting |

Production AV fails open for reads and fails closed only for executable images
that the service explicitly refused. A boot-critical allowlist is mandatory
before any fail-closed behaviour, plus a watchdog so a crashed service does not
wedge the disk.

## Signing

This is the part that decides whether the project can ship a driver at all.

1. **EV code-signing certificate**: required for WSC registration, and the
   baseline for any kernel submission.
2. **Microsoft attestation signing** via Partner Center for the `.sys`: the
   driver is signed by Microsoft, not by you alone.
3. **ELAM** needs a separate Microsoft-issued ELAM certificate and review. It is
   not something a self-signed build can do.
4. **Test signing** during development (`bcdedit /set testsigning on`) requires
   Secure Boot to be off. That is acceptable in a VM and unacceptable on a real
   machine.

## Rust or C++

`windows-drivers-rs` exists but is explicitly experimental. A minifilter
callback that deadlocks or faults bugchecks the machine, and the tooling for
that in Rust is thin.

Recommended split if this is ever built:

- Driver in **C++** using the WDK sample `miniFilter` as the starting point.
  Small, auditable, ~2-3 kLOC.
- Verdict logic in **Rust**, compiled as a `staticlib` and linked in. All the
  interesting code stays in Rust and stays testable outside the kernel.
- The driver never parses file content. It passes identifiers and waits.

## Testing requirements

- Hyper-V VM per Windows build under test, snapshot before every load.
- WinDbg attached over a named pipe for kernel debugging.
- `verifier /standard /driver featherflt.sys` enabled on every test run.
- Boot-loop recovery rehearsed before the first load, not after.
- A dedicated machine or VM for every driver iteration. Never the daily driver.

## Risk register

| Risk | Severity | Mitigation |
| --- | --- | --- |
| Bugcheck on customer hardware | Critical | Driver Verifier, VM matrix, staged rollout |
| Deadlock in the create path | Critical | No blocking I/O in callbacks; bounded timeouts |
| Service crash wedges the OS | High | Fail-open + boot allowlist + watchdog |
| Signing unavailable | Blocking | Cert procurement precedes any driver work |
| Antivirus vendor impersonation | Legal | Do not claim certification we do not hold |

## Decision

Deferred. The user-mode engine, AMSI provider and WSC registration deliver most
of the practical value. A driver is revisited only if the product ships, has an
EV certificate, and has a staging programme that can survive a bad rollout.
