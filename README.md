# Feather AV

Feather AV is a small Windows anti-malware scanner and tray app written in Rust. It runs in shadow mode alongside Microsoft Defender, which stays the system's anti-malware provider.

It is early, user-mode software and cannot block a file before it runs. Keep Defender enabled. `feather-wsc.exe` is for disposable test VMs only.

## Status

Phase 1: signature scanner, CLI, and a tray app with user-mode real-time quarantine. A YARA-style rule subset and PE header heuristics run alongside the signature database when rules are enabled; archive recursion is not built yet. Replacing Defender requires signed real-time components; see [`docs/defender-replacement.md`](docs/defender-replacement.md).

Feather AV is pre-1.0; flags, paths, and on-disk formats may still change.

## Install and use

There are no prebuilt releases or installers yet; you build from source.

Prerequisites: Windows 11 x64, git, and rustup from https://rustup.rs/. Visual Studio Build Tools and the Windows SDK are not needed; the pinned `x86_64-pc-windows-gnu` toolchain ships its own linker.

```powershell
git clone https://github.com/ashwickmc-afk/feather-av.git
cd feather-av
cargo build --release --locked
```

The first build downloads the pinned toolchain and crates. It produces three binaries under `target\release\`:

| Binary | Purpose |
|---|---|
| `feather.exe` | Command-line scanner |
| `feather-app.exe` | Tray app |
| `feather-wsc.exe` | Test-VM helper, not needed for normal use |

There is no installer. To keep the binaries somewhere permanent, copy them to a folder such as `%LOCALAPPDATA%\Programs\FeatherAV` and run them from there. **Start with Windows** records the current executable path, so move `feather-app.exe` before enabling it.

Keep Microsoft Defender enabled. Feather AV runs in shadow mode and is not a Defender replacement. `feather-wsc.exe` is for disposable test VMs only; normal use never needs it (see [WSC helper](#wsc-helper-test-vms-only)).

### CLI quick start

```powershell
.\target\release\feather.exe version
.\target\release\feather.exe scan <path> --db rules\hashes.txt
```

The repository ships `rules\hashes.txt` empty, so add SHA-256 entries to it or to your own file first (one digest per line, optional label after whitespace, lines starting with `#` ignored). Exit codes are `0` clean, `1` detections, `2` failed or incomplete. Pass `--rules <path>` to add the built-in PE header heuristics and YARA-style rules; `rules\example.yar` is a harmless demo rule. `--allow-empty-db` permits a blind coverage test only. See [CLI](#cli) for the full flag table, [Signature database](#signature-database) for the hash file format, and [Detection rules](#detection-rules) for rules and PE checks.

### Tray app quick start

```powershell
.\target\release\feather-app.exe
```

First launch creates `%LOCALAPPDATA%\FeatherAV`. The signature database is `%LOCALAPPDATA%\FeatherAV\hashes.txt`; copy `rules\hashes.txt` there and add hashes. To add YARA-style rules and PE header heuristics, create `%LOCALAPPDATA%\FeatherAV\rules` and put `.yar` or `.yara` files in it. A missing or empty database refuses scans until it has entries, unless rules are loaded or **Allow scans with an empty signature database (blind coverage test)** is enabled; real-time protection stays idle until `hashes.txt` has entries or at least one rule is loaded.

**Quick scan** covers Desktop, Downloads, and `%TEMP%`. **Scan path** scans the file or folder typed in the target box. On-demand scans only report and remove nothing. Closing the window hides the app to the tray; right-click the tray icon to open it, start a quick scan, or exit.

The **Settings** page has **Start with Windows**, **Real-time protection (Desktop, Downloads, Documents)**, and the empty-database option. Settings live in `HKCU\Software\FeatherAV`; no admin rights are needed. See [Tray app](#tray-app) for what real-time protection does with a match.

### Uninstall

Exit the tray app from the tray icon menu, turn off **Start with Windows**, delete the binaries you copied, and delete `%LOCALAPPDATA%\FeatherAV` (this includes the quarantine vault and logs). Optionally remove `HKCU\Software\FeatherAV`. No Windows service or installer is registered.

## Design constraints

- User-mode only. No kernel driver is built or planned for this milestone; [`docs/driver-design.md`](docs/driver-design.md) covers the researched but unbuilt design.
- Never auto-delete. On-demand scans only report detections. Real-time protection moves matches into a recoverable quarantine vault and never deletes files.
- Parser crates forbid `unsafe`.
- Windows 11 is the target. Windows 10 22H2 is best effort; it left support in October 2025, so it cannot be the primary target.

## Build

Feather AV uses the `x86_64-pc-windows-gnu` Rust toolchain, which bundles its own linker. Visual Studio Build Tools and the Windows SDK are not required for any crate in this workspace.

[`rust-toolchain.toml`](rust-toolchain.toml) pins `stable-x86_64-pc-windows-gnu` with the `minimal` profile and lists `rustfmt` and `clippy`, so rustup fetches them on the first cargo command. To install the toolchain by hand:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal --component rustfmt,clippy
```

Then build and test:

```powershell
cargo build
cargo test
```

CI and local checks run `cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked`, and `cargo build --release --locked -p fgui`. [`CONTRIBUTING.md`](CONTRIBUTING.md) has the full list.

### No Visual Studio, no binutils

The dependency set avoids `windows-sys`, which emits `raw-dylib` imports. On `windows-gnu` those need `dlltool` and the GNU assembler `as`, and the rustup toolchain does not ship a working combination of the two. The build then fails inside import-library generation, not in our code.

`cargo tree -i windows-sys` must find no matching package; when `windows-sys` is absent, cargo exits `101` with `did not match any packages`. [`docs/adr/0003-drop-walkdir.md`](docs/adr/0003-drop-walkdir.md) covers how `walkdir` pulled it in and why it was replaced with a `std` walker.

If a future dependency reintroduces `windows-sys >= 0.59`, the options are installing mingw binutils or switching to the MSVC toolchain with Build Tools.

## CLI

```powershell
cargo run -p fcli -- version
cargo run -p fcli -- scan C:\Windows\Temp --db rules\hashes.txt
cargo run -p fcli -- scan C:\Windows\Temp --db rules\hashes.txt --rules rules\example.yar
cargo run -p fcli -- scan C:\Windows\Temp --db rules\hashes.txt --json
```

| Flag | Meaning |
|---|---|
| `--db <FILE>` | Signature database. Required unless `--rules` loads rules or `--allow-empty-db` is passed. |
| `--rules <PATH>` | Rule file or directory of `.yar`/`.yara` files. Also enables the built-in PE header heuristics, even when the file or directory contains no rules. |
| `--json` | Emit newline-delimited JSON: one `result`, `skipped`, `truncated`, or `error` record per line, then a `summary`. |
| `--quiet` | Print detections only. |
| `--max-depth <N>` | Directory levels below the root to descend (default 64). |
| `--allow-empty-db` | Proceed with no signatures and no rules. Without it, an empty or missing database is refused unless rules are loaded. |

Exit codes: `0` clean, `1` detections found, `2` the scan could not run or was incomplete with no detections. A detection outranks everything, so a scan that finds malware and also hits an unreadable file exits `1`. Incomplete covers any read error, any file the scanner skipped, any subtree beyond `--max-depth`, and any record that could not be serialised. A file that was not examined is never reported as clean.

## Tray app

`feather-app.exe` is a zero-dependency Win32 tray app around the same scanner. It links directly against the system DLLs and adds no external crates.

```powershell
cargo build --release -p fgui
.\target\release\feather-app.exe
```

Data lives in `%LOCALAPPDATA%\FeatherAV` and is created on first launch. **Open data folder** opens it. The signature database is `hashes.txt` there, one SHA-256 hash per line in the same format as `rules\hashes.txt`. Detection rules live in `%LOCALAPPDATA%\FeatherAV\rules`, a directory of `.yar`/`.yara` files in the same format as `rules\example.yar`; when that directory exists, scans and real-time protection also run the PE header heuristics and the rules in it.

**Quick scan** covers Desktop, Downloads, and `%TEMP%`. **Scan path** scans the file or folder typed in the target box. Results, including skipped and truncated entries, appear in the window and in full in `%LOCALAPPDATA%\FeatherAV\last-scan.txt`. Scans are report-only: nothing is removed or quarantined, and a tray balloon appears when a scan finds something.

A missing, malformed, or empty database refuses to scan unless rules are loaded from the `rules` directory. The **Allow scans with an empty signature database** checkbox (persisted as `AllowEmptyDb` in `HKCU\Software\FeatherAV`) permits a coverage test with a missing or empty database; the log and status then say the scan cannot detect malware. A malformed database is still rejected, and a malformed rule file in the `rules` directory fails the scan instead of being skipped.

Real-time protection is on by default and toggled by **Real-time protection** on **Settings**, persisted as `LiveEnabled` in `HKCU\Software\FeatherAV`. A background thread watches whichever of Desktop, Downloads, and Documents exist under `%USERPROFILE%`. New or changed files up to 256 MiB are hashed after a 600 ms debounce and checked against `hashes.txt` and the optional `rules` directory, both reloaded for each batch. It stays idle until `hashes.txt` has entries or at least one rule is loaded.

A signature, rule, or PE heuristic match is moved into `%LOCALAPPDATA%\FeatherAV\quarantine` as `<name>.<digest12>-<stamp>[-<n>].quarantine`, with a matching `<name>.<digest12>-<stamp>[-<n>].quarantine.txt` sidecar recording the original path, SHA-256, label, and quarantine time. Nothing is deleted: across volumes the copy is verified against the SHA-256 before the original is removed. A file that is locked or cannot be moved raises an alert and stays in place.

`%LOCALAPPDATA%\FeatherAV\live-log.txt` gets one timestamped line per match:

```text
<timestamp>  QUARANTINED  <original>  <label>  [<digest>] -> <vault>
<timestamp>  DETECTED  <original>  <label>  [<digest>]  quarantine failed: <error>
```

The window log (`LIVE QUARANTINED` / `LIVE FAILED`) and a tray balloon show the same events.

To restore a file, do it by hand: read the sidecar for the original path, copy the `.quarantine` file back to that path, and remove it from the vault.

Closing the window hides the app to the tray so a scan is not interrupted. Right-click the tray icon to open it, start a quick scan, or exit. Launching a second copy brings the first window forward and exits. **Start with Windows** writes `"<exe path>"` to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\FeatherAV`; no admin rights are needed and no settings are written under `HKLM`.

Manual checks not covered by automated tests: tray icon and balloon appearance, custom window title bar visuals, and DPI scaling on a high-DPI display.

## WSC helper (test VMs only)

`feather-wsc.exe` is a separate console helper for experimenting with Windows Security Center (WSC) provider registration in a disposable virtual machine. `feather-app.exe` never calls it, and shadow mode remains the default.

```powershell
.\target\release\feather-wsc.exe status       # read-only; no elevation
.\target\release\feather-wsc.exe register     # UAC, warning, typed confirmation
.\target\release\feather-wsc.exe unregister   # UAC, warning, typed confirmation
```

- `status` is read-only and never elevates. It reads WSC antivirus health (`wscapi.dll`, loaded on demand from System32 only via `LOAD_LIBRARY_SEARCH_SYSTEM32`), the Defender real-time protection registry setting (tamper protection may block registry reads), and the Feather and Defender provider records. Health is reported only when the WSC call returns `S_OK`; `S_FALSE` (WSC service not running) or a failed call shows as `Unavailable`.
- `register` and `unregister` relaunch themselves elevated through UAC (`ShellExecuteW("runas")`). The elevated copy prints a warning and requires typing `REGISTER WSC` or `UNREGISTER WSC` before touching the provider record. They write only the provider key and any missing parent keys along `SOFTWARE\Microsoft\Security Center\Provider\Av`: `HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av\{CD172D2A-03C7-4B81-9827-55703C1E20EE}`. The record mirrors the Defender layout (`GUID`, `DISPLAYNAME`, `PRODUCTEXE`, `REPORTINGEXE`, `STATE = 0x61100`). `PRODUCTEXE` and `REPORTINGEXE` get the absolute path of the sibling `feather-app.exe` when it is present. If it is not found beside the helper, they fall back to the helper's own absolute path and the registration summary warns that "Open app" and reporting will not work as intended. Existing keys are never deleted on rollback; a partial write to an existing key or a failed rollback is reported with a hint to run `feather-wsc status`.
- `status` marks an existing record as a `TEST RECORD` and, when WSC health is `Good`, warns that the value reflects the static record and does not prove Defender is active.
- Without elevation, `register` and `unregister` only launch the elevated copy and exit `3`. The warning and confirmation happen in the elevated window, and the parent process changes nothing.
- Risk: a healthy third-party antivirus record can make Windows put Microsoft Defender Antivirus into passive mode. Feather AV is user-mode, post-write only, and `STATE` is static; nothing updates it when the app starts or stops. Run this only in a VM you can restore, and run `unregister` to remove the record.

| Exit code | Meaning |
|---|---|
| 0 | Success: `help` or `status` printed, or `register`/`unregister` completed when elevated |
| 1 | Failed: UAC request failed, registration or unregistration failed, or the helper could not locate its own executable |
| 2 | Confirmation missing, declined, or did not match, or bad arguments |
| 3 | Elevated helper launched through UAC; awaiting confirmation in the elevated window; the parent process changed nothing |

## Signature database

One SHA-256 digest per line, 64 hex characters (lowercase or uppercase), with an optional label after whitespace. Blank lines and lines starting with `#` are ignored:

```text
# rules/hashes.txt
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  eicar-test
```

Parsing is atomic: a malformed line rejects the whole database instead of loading a prefix, and the load count is printed to stderr. A UTF-8 BOM is tolerated, so a file saved by Notepad still loads. A scan with no usable database and no rules loaded is refused (`2`) instead of reporting every file clean, because "no signatures loaded" and "nothing found" look identical at the exit-code boundary. `--allow-empty-db` opts out explicitly and says so on stderr. Loading rules with `--rules` (or having rules in `%LOCALAPPDATA%\FeatherAV\rules` for the tray app) also lifts the refusal. The repository ships `rules\hashes.txt` empty, so a fresh checkout refuses to scan until it has entries, rules are passed, or `--allow-empty-db` is passed.

Files that were not examined are reported separately and never counted as clean: junctions and symlinks are `reparse_point`, cloud placeholders are `offline`, special files such as devices or pipes are `opaque`, files locked against reading are `in_use`, and files that vanished mid-scan are `vanished`. Directories skipped by `--max-depth` are counted as truncated.

Text mode prints one `SKIPPED  <path>  <reason>` line per skipped entry and up to 16 `TRUNCATED  <path>` examples (the summary carries the true total). `--json` emits `{"type":"skipped"}` and `{"type":"truncated"}` records. `--quiet` prints a single stderr note instead. Read errors are errors, not clean verdicts.

## Detection rules

`fdetect` is a safe-Rust rule engine and PE header analyzer that runs in the same streaming read as the SHA-256 hash, so memory stays bounded regardless of file size. Rules are opt-in:

- CLI: pass `--rules <path>`, where `<path>` is one `.yar`/`.yara` file or a directory of them (non-recursive, sorted by filename). Passing `--rules` always enables the built-in PE header heuristics, even when the file or directory contains no rules. A malformed rule file exits `2` before scanning.
- Tray app: create `%LOCALAPPDATA%\FeatherAV\rules` and put `.yar`/`.yara` files in it. When that directory exists, on-demand scans and real-time protection load the rules (and enable the PE heuristics) for every scan or watcher batch. A missing directory means no rules and no PE heuristics.

`rules\example.yar` is a harmless demo rule that matches the literal text `FEATHER-DEMO-SAMPLE`.

### Rule format

The engine understands a small YARA-style subset. Parsing is atomic: one malformed file or duplicate rule name rejects the whole set and the error names the file. Rule files are UTF-8 (an optional BOM is accepted) and may contain `//` and `/* */` comments.

```text
rule Example_Marker {
  meta:
    severity = "malicious"
  strings:
    $a = "sample text" ascii nocase
    $b = { 4D 5A ?? 00 }
  condition:
    $a or ($b and filesize < 1048576)
}
```

- `meta:` is optional. Only `severity` is interpreted: `"malicious"` gives a malicious verdict, while `"suspicious"` or an absent severity gives a suspicious verdict. Any other severity string is rejected.
- `strings:` is optional. Text patterns accept `ascii`, `wide`, `nocase`, and `fullword`; hex patterns accept `??`, `A?`, and `?F` nibble wildcards. There are no regular expressions, jumps, alternations, or YARA modules.
- `condition:` is required. It supports `or`, `and`, `not`, parentheses, `true`, `false`, `$id`, `any of them`, `all of them`, `<N> of them` (at least `N` patterns), and `filesize <op> <integer>` with `==`, `!=`, `<`, `<=`, `>`, and `>=`.
- Limits: rule files up to 1 MiB, at most 4096 rules, 128 patterns per rule, 512 decoded pattern bytes per pattern, and 128 levels of condition nesting.

### PE header heuristics

When rules are enabled, every file that starts with `MZ` and has a valid `PE\0\0` header at a sane `e_lfanew` offset is checked for these conditions, even with an empty rule set: `pe_invalid_headers`, `pe_headers_out_of_range`, `pe_no_sections`, `pe_too_many_sections`, `pe_packer_section`, `pe_wx_section`, `pe_invalid_section_name`, `pe_section_out_of_bounds`, `pe_overlapping_sections`, `pe_entry_outside_sections`, `pe_entry_outside_code`, and `pe_entry_in_unbacked_section`. They are header heuristics only and always emit a suspicious verdict, never malicious.

### Verdict precedence

A signature database match always wins and is reported as a hash detection. Otherwise PE heuristic and rule matches are detections: the highest severity wins (`malicious` over `suspicious`), and ties keep the first match in output order, which is the fixed PE heuristic order listed above followed by rule declaration order. Rule detections print the same `DETECTED` line and exit `1` as hash matches; in JSON they have `"kind":"rule"` and `"name":"<label>"`.

## Docs

- [`docs/defender-replacement.md`](docs/defender-replacement.md): why Feather AV stays in shadow mode and what replacing Defender would require.
- [`docs/threat-model.md`](docs/threat-model.md): assets, threats, and out-of-scope areas.
- [`docs/driver-design.md`](docs/driver-design.md): researched, unbuilt kernel minifilter design.
- [`docs/ui/design-brief.md`](docs/ui/design-brief.md): desktop UI design brief and copy rules.
- [`docs/ui/layout.md`](docs/ui/layout.md): window geometry, control IDs, and layout invariants.
- [`docs/adr/`](docs/adr/): architecture decision records (toolchain, dlltool, dropping `walkdir`).

## Known limitations

- Real-time protection is post-write. The watcher reacts after a file is written, so the file can be written and even executed before it is quarantined. It cannot block writes or execution; that needs a signed kernel minifilter, researched in [`docs/driver-design.md`](docs/driver-design.md) but not built.
- Data and vault are user-writable. `hashes.txt`, the `rules` directory, and the quarantine vault are ordinary files under `%LOCALAPPDATA%\FeatherAV`. Any process running as the user can change the database or rules, or read, alter, or delete vault entries. There is no privileged service, access control, or tamper protection yet.
- Archives are not unpacked. Archive files are scanned as raw bytes, so a file stored inside a ZIP or other container is not examined by its contents and no archive is recursed into yet.
- Rules are a subset of YARA. The engine supports only the syntax above (no regular expressions, modules, or math), and a suspicious rule or PE heuristic match triggers the same quarantine in real-time protection as a hash match. Tune rules in `%LOCALAPPDATA%\FeatherAV\rules` carefully before leaving real-time protection on.
- PE checks inspect headers only. They parse the first 2 MiB of the file to validate the DOS, COFF, optional, and section headers plus entry point placement. They do not disassemble code, compute entropy, or detect runtime behavior.
- Quarantine is not encrypted. Files are moved, not encrypted, and remain launchable if run from the vault.
- Locked files fail to quarantine. A match held open without delete sharing (or otherwise immovable) raises an alert and stays in its original place. A failed file is only re-examined when the watcher sees another change to it.
- On-demand scans are report-only. They never quarantine or delete, even on a signature match; only the real-time watcher moves matches into the vault.
- Volume-root scans report incomplete (`2`). Almost every Windows tree contains junctions such as `C:\Users\All Users`, and they are skipped rather than followed. The per-entry `SKIPPED` lines list them. `--allow-incomplete` is not implemented yet, so prefer narrower targets, or read the report instead of the exit code alone.
- Files another process holds open without read sharing are skipped as `in_use`, and a scan with any skip is incomplete. Scanning a live tree often ends in `2`. That is expected, not a bug.
- Files on Data-Deduplication volumes carry the reparse-point attribute and are skipped as `reparse_point`. `std` does not expose the reparse tag, so they cannot yet be told apart from links.
- No verdict cache yet, so every scan re-hashes everything. Per-file overhead dominates on many-small-files trees (about 15 ms per file observed with Defender real-time protection active).

## Roadmap

| Phase | Scope |
|---|---|
| 1 | Signature scan, CLI, JSON output |
| 2 | YARA-style rules and PE heuristics done; archive recursion pending |
| 3 | Encrypted quarantine vault (the tray app has an unencrypted move-to-vault quarantine) |
| 4 | Signed signature updates |
| 5 | Service, verdict cache, kernel file blocking (user-mode folder watcher done) |
| 6 | AMSI provider for script protection |
| 7 | Tray UI and shadow mode vs Defender (tray UI with shadow mode done) |
| 8 | Windows Security Center registration (see [`docs/defender-replacement.md`](docs/defender-replacement.md)) |

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for prerequisites, local checks, ground rules, and commit conventions.

## Security

Do not report vulnerabilities in public issues. Use [GitHub private vulnerability reporting](https://github.com/ashwickmc-afk/feather-av/security/advisories/new), or see [`SECURITY.md`](SECURITY.md) for supported versions, scope, and rules.

## License

[MIT](LICENSE). Copyright (c) 2026 Priyesh.
