# Contributing to Feather AV

Feather AV is a small, pre-1.0 user-mode anti-malware scanner for Windows that runs in shadow mode alongside Microsoft Defender. Read [`SECURITY.md`](SECURITY.md) and [`docs/threat-model.md`](docs/threat-model.md) before changing security-relevant code.

## Prerequisites

- Windows 11 is the primary target. Windows 10 22H2 is best effort.
- [rustup](https://rustup.rs/) on `PATH`. [`rust-toolchain.toml`](rust-toolchain.toml) pins `stable-x86_64-pc-windows-gnu` with the `minimal` profile and lists `rustfmt` and `clippy`, so rustup fetches them on the first cargo command and `cargo` picks the toolchain automatically.
- No Visual Studio Build Tools and no Windows SDK are needed for user-mode work. The GNU toolchain ships its own linker.
- `cargo tree -i windows-sys` must find no matching package. `windows-sys` pulls in `raw-dylib` imports that fail on `windows-gnu` without binutils; see [`docs/adr/0003-drop-walkdir.md`](docs/adr/0003-drop-walkdir.md).

If the pinned toolchain is missing, install it by hand:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal --component rustfmt,clippy
```

## Checks

Run these before opening a pull request, in this order. CI runs the same four commands:

```powershell
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked -p fgui
```

`cargo tree -i windows-sys` must list no packages. When `windows-sys` is absent, cargo prints `package ID specification 'windows-sys' did not match any packages` and exits `101`; that error is the passing result. This is a local guard, not a CI step.

To build and try the binaries locally, see the "Install and use" section of [`README.md`](README.md#install-and-use).

## Workspace layout

| Path | Purpose | Output |
| --- | --- | --- |
| `crates/fcore` | Shared verdicts, results, errors, hex encoding; no Windows dependencies | library |
| `crates/fsig` | Line-delimited SHA-256 signature database parser | library |
| `crates/fdetect` | YARA-subset rule engine and PE header heuristics; no Windows dependencies | library |
| `crates/fengine` | Directory walker, file hashing, content analysis, scan reports | library |
| `apps/fcli` | Command-line scanner | `feather.exe` |
| `apps/fgui` | Win32 tray app and the opt-in WSC test helper | `feather-app.exe`, `feather-wsc.exe` |

## Ground rules

- Shadow mode by default. Never auto-disable Defender or tamper protection, never silently register with Windows Security Center, never write under `HKLM` from the tray app, and add no kernel driver.
- No silent deletion. On-demand scans report only and never remove or quarantine. The user-mode live watcher moves matches into the recoverable quarantine vault and never deletes; across volumes the copy is verified against its SHA-256 before the original is removed.
- `unsafe` is confined. `fcore`, `fsig`, `fdetect`, `fengine`, and `fcli` forbid `unsafe` (see their `Cargo.toml` lints). Raw FFI lives only in `apps/fgui` (primarily `src/win32.rs`). New `unsafe` needs a `// SAFETY:` comment that explains why it is sound.
- No panics in GUI production code. Release builds use `panic = "abort"`. Avoid `unwrap`, `expect`, panicking indexing, and unchecked arithmetic in `apps/fgui` code paths that run outside tests; return errors or handle the case explicitly.
- No console output in the GUI binary. Do not add `print!` or `println!` to the `feather-app` modules (the ones declared in `apps/fgui/src/main.rs`); `feather-app.exe` is a Windows-subsystem binary with no console. `feather-wsc` (`apps/fgui/src/wsc.rs`) is the only console binary and writes through `write!`/`writeln!`.
- Dependency budget. Do not add a crate without discussing it in an issue first, and never reintroduce `windows-sys`.
- Tests for behavior changes. Add or update tests next to the code (or in [`apps/fcli/tests/cli.rs`](apps/fcli/tests/cli.rs)) for every bug fix and behavior change. A file that was not examined must never be reported as clean.
- UI copy matches the code. `Unknown` is never rendered as `On`, and copy must reflect what the code actually does (see [`docs/ui/design-brief.md`](docs/ui/design-brief.md) and [`docs/ui/layout.md`](docs/ui/layout.md)).

## Commits and pull requests

`main` is protected: pull requests and passing CI are required, and direct pushes are off.

- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`, with an optional scope such as `fix(fgui): ...`.
- Keep diffs focused: one concern per pull request, no unrelated formatting or drive-by refactors.
- Explain why in the commit body and the pull request description, not just what changed. Mention which checks you ran.
- Update `README.md` or `docs/` when behavior, flags, exit codes, paths, or safety properties change.
- If your change touches the tray icon or balloons, custom chrome visuals, or high-DPI scaling, note the manual checks you ran in the pull request description. Those are not covered by automated tests.

## Security reports

Do not report vulnerabilities in public issues or pull requests. Follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability reporting.

## License

By contributing, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE) (Copyright (c) 2026 Priyesh).
