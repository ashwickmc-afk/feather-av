# 0003: Replace `walkdir` with a std walker

Date: 2026-12-15
Status: accepted
Supersedes: 0002

## Context

The build failed generating import libraries:

```
error: dlltool could not create import library with ...dlltool.exe ...
error: could not compile `windows-sys` (lib)
```

`cargo tree -i windows-sys` showed the whole chain:

```
windows-sys v0.61.2
└── winapi-util v0.1.11
    ├── same-file v1.0.6
    │   └── walkdir v2.5.1
    │       └── fengine
    └── walkdir v2.5.1
```

`walkdir` was the **only** consumer of `windows-sys` in the workspace. clap,
serde, sha2 and thiserror are all clean on `windows-gnu` without it.

`windows-sys` 0.61 emits `raw-dylib` link attributes. On `windows-gnu`, rustc
generates the import libraries itself by invoking `dlltool`, which in turn
invokes the GNU assembler `as`. The rustup GNU toolchain ships `dlltool.exe` but
**not** `as.exe`, so the generation cannot complete. Fixing that means fetching
binutils, which is a large download on a ~50 KB/s link.

## Decision

Remove `walkdir` and write a small directory walker on `std::fs::read_dir` in
`fengine`.

## Why this is better than patching the toolchain

- Removes four dependencies (`walkdir`, `winapi-util`, `same-file`,
  `windows-sys`), so the project's dependency budget goes down, not up.
- Removes the `dlltool`/`as` requirement entirely, so no binutils download and no
  `PATH` dependency. ADR 0002 becomes unnecessary.
- The walker needs custom behaviour anyway: depth cap, reparse-point skip, error
  collection, and non-recursive traversal. `walkdir` would have needed
  configuring to match.

## Implementation notes

- Iterative with an explicit stack, not recursion.
- `DirEntry::metadata()` is used because it does **not** follow links, and the
  `FILE_ATTRIBUTE_REPARSE_POINT` bit is checked directly. `file_type()` was the
  first choice, but it only classifies symlinks: cloud placeholders, dedup
  files, and provider reparse points are reparse points that `file_type()`
  reports as ordinary files or directories. Opening those can hydrate remote
  data or re-enter the tree.
- Reparse points are reported as skipped, both when met during a walk and when
  named directly as the scan root. "Scan this" never silently becomes "scan
  whatever this points at".
- Offline and recall-on-open attributes are also skipped, so a scan does not
  pull cloud content down over a metered link.
- `std::fs::read_dir` errors are reported per directory and the walk continues;
  one unreadable folder does not abort a scan.
- The depth limit produces an explicit truncation event that is counted and
  reported, not an error: hitting the cap means coverage is incomplete, not
  that something failed.
- Files are opened with `FILE_SHARE_READ` only, so a concurrent writer cannot
  change bytes under the hasher. A file that changes anyway is retried once and
  then reported as unstable rather than given a verdict.

## Consequences

- We lose `walkdir`'s parallel walker. When scanning needs parallel fan-out in a
  later phase, that becomes a small producer/consumer queue around our own
  walker, where a bounded queue was needed regardless.
- Windows junction handling is now ours to maintain. Covered by
  `junction_is_reported_as_skipped_and_never_followed` in `fengine`, which
  builds a real junction with `mklink /J` and asserts the payload is scanned
  once, the junction is reported as skipped, and naming the junction directly is
  refused.
- The `PATH` entry added under ADR 0002 is now redundant. It is harmless and can
  be removed; nothing depends on it.
- Future crates that pull `windows-sys >= 0.59` will reintroduce the problem.
  Check `cargo tree -i windows-sys` before adding one, or install binutils then.
