# 0002: Put the toolchain's `dlltool.exe` on `PATH`

Date: 2026-12-15
Status: superseded by 0003

## Context

The first workspace build failed with:

```
error: error calling dlltool 'dlltool.exe': program not found
error: could not compile `windows-sys` (lib)
```

`windows-sys` 0.61 emits `#[link(kind = "raw-dylib")]` on the Windows targets.
For `windows-gnu`, rustc implements `raw-dylib` by invoking `dlltool` to
synthesise import libraries at compile time. rustc resolves `dlltool` through
`PATH`.

The GNU toolchain does bundle the binary:

```
%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-gnu\
  lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained\dlltool.exe
```

but that directory is not on `PATH`. `ld.exe`, from the same directory, *is*
found because rustc locates the self-contained linker internally; `dlltool`
has no equivalent lookup.

## Decision

Append the toolchain's `self-contained` directory to the **user** `PATH`
(additive, no elevation). Applied once on the development machine.

## Alternatives rejected

| Option | Why not |
| --- | --- |
| Switch to the MSVC toolchain | Requires ~2 GB Build Tools + SDK; the download also failed on this network |
| Disable `raw-dylib` | Not a supported user-facing switch in `windows-sys` 0.61 |
| Project-local wrapper script | Works, but every editor, test runner and CI job would have to remember to use it |
| Vendor `dlltool` into the repo | Committing a 2 MB binary for an environment problem |

## Consequences

- A fresh clone on a new machine needs the one-line `PATH` change; documented in
  the README and surfaced as a named failure mode rather than a mystery.
- The user `PATH` is modified. Reversible by removing the entry.
- `rustup` toolchain updates keep the same path, so the entry survives upgrades.
