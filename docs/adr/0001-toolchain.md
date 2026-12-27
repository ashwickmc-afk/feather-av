# 0001: Build with the GNU toolchain, no Visual Studio

Date: 2026-12-15
Status: accepted

## Context

The project needs to build on a Windows 10 22H2 machine with:

- Rust 1.100.1, default host `x86_64-pc-windows-gnu`
- No Visual Studio, no Visual Studio Build Tools, no Windows SDK, no WDK
- No `winget`
- A slow crates.io link (~50 KB/s observed; the `windows` crate took 529 s)

The conventional choice for Windows Rust is the MSVC toolchain, which normally
requires the Build Tools C++ workload plus the Windows SDK: roughly 2 GB and an
elevated installer that itself could not be downloaded (rustup's MSVC toolchain
fetch timed out).

## Decision

Build the user-mode product with the existing `x86_64-pc-windows-gnu` toolchain,
pinned in `rust-toolchain.toml`.

This was verified empirically before committing to it: a `cdylib` depending on
the `windows` crate (0.58, `Win32_Foundation`, `Win32_System_Threading`)
compiles and links, producing a working DLL.

## Consequences

Positive:

- No 2 GB download, no elevated install, no admin rights needed.
- The GNU toolchain ships a self-contained MinGW linker, so `cargo build`
  works out of the box.
- COM and Win32 work through the `windows` crate, which supports GNU targets.

Negative:

- **No kernel driver support.** The WDK requires MSVC. The minifilter is
  research-only anyway (see `docs/driver-design.md`), but this decision
  forecloses building it without reinstalling a toolchain.
- MSVC produces somewhat smaller, faster binaries and links the UCRT directly.
  MinGW links the msvcrt/UCRT shim.
- Some crates with C dependencies expect MSVC and vendor their own bug. Nothing
  in the current dependency set does; this is a risk for future additions such
  as `ring` or `aws-lc-rs`.
- Binary compatibility edge cases exist with exception handling across DLL
  boundaries. The AMSI provider is a COM component built entirely in Rust, so
  unwinding stays inside Rust frames, but the provider must use `panic =
  "unwind"` with `catch_unwind` at the FFI boundary regardless.

## Revisit when

- A kernel driver is actually scheduled, or
- A dependency requires MSVC, or
- Distribution targets require MSVC-built binaries for signing consistency.

Switching later is contained: `rust-toolchain.toml` and CI change, source does
not.
