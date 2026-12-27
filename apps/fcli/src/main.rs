//! `feather` command line interface.

use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fdetect::RuleSet;
use fengine::{ScanReport, Scanner, WalkOptions};
use fsig::SignatureDb;
use serde::Serialize;

/// Exit code when the scan completed with no detections and no errors.
const EXIT_CLEAN: u8 = 0;
/// Exit code when at least one detection was found.
///
/// Detections outrank errors: a scan that found malware and also hit an
/// unreadable file exits 1, so automation cannot mistake it for a failed scan
/// and suppress the detection.
const EXIT_DETECTIONS: u8 = 1;
/// Exit code when the scan could not run, or found nothing but was incomplete.
const EXIT_FAILURE: u8 = 2;

#[derive(Parser)]
#[command(
    name = "feather",
    version,
    about = "Feather AV - lightweight Windows anti-malware scanner",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a file or directory tree.
    Scan {
        /// File or directory to scan.
        path: PathBuf,

        /// Signature database of newline-delimited SHA-256 digests.
        ///
        /// Optional when --rules is given: the scan then relies on the rules
        /// and the built-in PE header heuristics.
        #[arg(long, value_name = "FILE")]
        db: Option<PathBuf>,

        /// Rule file or directory of .yar/.yara files. Also enables the built-in PE header heuristics.
        #[arg(long, value_name = "PATH")]
        rules: Option<PathBuf>,

        /// Emit newline-delimited JSON on stdout.
        #[arg(long)]
        json: bool,

        /// Print detections only.
        #[arg(long)]
        quiet: bool,

        /// Maximum directory levels below the root to descend.
        #[arg(long, value_name = "N", default_value_t = fengine::DEFAULT_MAX_DEPTH)]
        max_depth: usize,

        /// Allow scanning with no signatures loaded.
        ///
        /// Without this flag a scan with no usable database and no rules is
        /// refused, because reporting every file clean is not the same as
        /// finding nothing.
        #[arg(long)]
        allow_empty_db: bool,
    },

    /// Print version information.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let outcome = match cli.command {
        Command::Version => print_version(),
        Command::Scan {
            path,
            db,
            rules,
            json,
            quiet,
            max_depth,
            allow_empty_db,
        } => run_scan(
            &path,
            db.as_deref(),
            rules.as_deref(),
            json,
            quiet,
            max_depth,
            allow_empty_db,
        ),
    };

    match outcome {
        Ok(code) => code,
        // Only `version` can still reach this: `run_scan` handles its own write
        // failures and never reports an undelivered report as clean. Losing the
        // version banner to a closed pipe is harmless, so it is not an error.
        // `panic = "abort"` would turn a failed `println!` into a hard abort,
        // which is why writes are handled explicitly throughout.
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::from(EXIT_CLEAN),
        Err(err) => {
            warn(format_args!("cannot write output: {err}"));
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn print_version() -> io::Result<ExitCode> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    writeln!(out, "feather {}", env!("CARGO_PKG_VERSION"))?;
    writeln!(
        out,
        "target: {}-{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )?;
    out.flush()?;
    Ok(ExitCode::from(EXIT_CLEAN))
}

fn run_scan(
    path: &Path,
    db_path: Option<&Path>,
    rules_path: Option<&Path>,
    json: bool,
    quiet: bool,
    max_depth: usize,
    allow_empty_db: bool,
) -> io::Result<ExitCode> {
    let rules = match load_rules(rules_path) {
        Ok(rules) => rules,
        Err(()) => return Ok(ExitCode::from(EXIT_FAILURE)),
    };
    let rules_active = rules.is_some();
    let rule_count = rules.as_ref().map_or(0, |set| set.len());
    let db = match load_db(db_path, allow_empty_db, rule_count, rules_active) {
        Some(db) => db,
        None => return Ok(ExitCode::from(EXIT_FAILURE)),
    };

    let mut scanner = Scanner::new(db);
    if let Some(rules) = rules {
        scanner = scanner.with_rules(rules);
    }
    let report = scanner.scan_path_with(path, &WalkOptions { max_depth });

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let written = if json {
        emit_json(&mut out, &report)
    } else {
        emit_text(&mut out, &report, quiet).map(|()| 0)
    };
    let serialization_failures = match written.and_then(|failures| out.flush().map(|()| failures)) {
        Ok(failures) => failures,
        Err(err) => {
            // The report never reached the caller. Returning a clean code here
            // would assert a verdict nobody received, so an undelivered
            // detection still counts as a detection.
            if err.kind() != io::ErrorKind::BrokenPipe {
                warn(format_args!("cannot write output: {err}"));
            }
            let code = if report.detections() > 0 {
                EXIT_DETECTIONS
            } else {
                EXIT_FAILURE
            };
            return Ok(ExitCode::from(code));
        }
    };

    if quiet && (report.skipped_count() > 0 || report.truncated_count() > 0) {
        warn(format_args!(
            "{} file(s) skipped and {} directory(ies) truncated; \
             run without --quiet for detail",
            report.skipped_count(),
            report.truncated_count()
        ));
    }

    for err in &report.errors {
        warn(format_args!("{err}"));
    }

    Ok(ExitCode::from(exit_code(&report, serialization_failures)))
}

/// Load the optional rule file or rules directory.
///
/// A malformed rule file refuses the scan (`Err(())`) before anything is
/// printed on stdout. A directory with no rule files is still a valid, empty
/// rule set: attaching it enables the built-in PE header heuristics.
fn load_rules(rules_path: Option<&Path>) -> Result<Option<Arc<RuleSet>>, ()> {
    let Some(path) = rules_path else {
        return Ok(None);
    };

    match RuleSet::load_from_path(path) {
        Ok(rules) => {
            warn(format_args!(
                "loaded {} rule(s) from {}",
                rules.len(),
                path.display()
            ));
            Ok(Some(Arc::new(rules)))
        }
        Err(err) => {
            warn(format_args!("cannot load detection rules: {err}"));
            Err(())
        }
    }
}

/// Explain that the scan continues with rules and PE checks only.
fn warn_rules_only(context: &str, rule_count: usize) {
    warn(format_args!(
        "{context}; scanning with {rule_count} rule(s) and PE checks only"
    ));
}

/// Load and vet the signature database.
///
/// Returns `None` when the scan must be refused. A database with no entries is
/// rejected unless the operator explicitly accepts a blind scan or rules are
/// loaded: `Ok(empty)` is indistinguishable from "everything is clean" at the
/// exit-code boundary. When rules are loaded, a missing database path is not an
/// error either: the rules and PE heuristics still scan every file.
fn load_db(
    db_path: Option<&Path>,
    allow_empty_db: bool,
    rule_count: usize,
    rules_active: bool,
) -> Option<SignatureDb> {
    let Some(path) = db_path else {
        return load_without_path(allow_empty_db, rule_count, rules_active);
    };

    if rule_count > 0 && !path.exists() {
        warn_rules_only(
            &format!("signature database {} does not exist", path.display()),
            rule_count,
        );
        return Some(SignatureDb::new());
    }

    let db = match SignatureDb::load_from_path(path) {
        Ok(db) => db,
        Err(err) => {
            warn(format_args!("cannot load signature database: {err}"));
            return None;
        }
    };

    warn(format_args!(
        "loaded {} signatures from {}",
        db.len(),
        path.display()
    ));

    if db.duplicates() > 0 {
        warn(format_args!(
            "database contained {} duplicate digest(s); the last label wins",
            db.duplicates()
        ));
    }

    check_empty_db(db, allow_empty_db, rule_count)
}

fn load_without_path(
    allow_empty_db: bool,
    rule_count: usize,
    rules_active: bool,
) -> Option<SignatureDb> {
    if rule_count > 0 {
        warn_rules_only("no --db given", rule_count);
        return Some(SignatureDb::new());
    }
    if allow_empty_db {
        if rules_active {
            warn("no --db given and --allow-empty-db set; scanning with PE checks only");
        } else {
            warn("no --db given and --allow-empty-db set; every file will be reported clean");
        }
        return Some(SignatureDb::new());
    }
    warn("no --db given; refusing to report clean (pass --allow-empty-db to override)");
    None
}

fn check_empty_db(db: SignatureDb, allow_empty_db: bool, rule_count: usize) -> Option<SignatureDb> {
    if !db.is_empty() {
        return Some(db);
    }
    if rule_count > 0 {
        warn_rules_only("database contains no entries", rule_count);
        return Some(db);
    }
    if allow_empty_db {
        warn("database contains no entries; every file will be reported clean");
        return Some(db);
    }
    warn(
        "database contains no entries; refusing to report clean \
         (pass --allow-empty-db to override)",
    );
    None
}

/// Map a completed report to an exit code.
///
/// Detections outrank everything. After that, any incompleteness is a failure:
/// an unreadable file, an entry that was deliberately not examined, a subtree
/// beyond the depth cap, or a result that could not be serialised. Reporting
/// "clean" for a scan that did not cover its input is the one thing this
/// tool must never do.
fn exit_code(report: &ScanReport, serialization_failures: usize) -> u8 {
    if report.detections() > 0 {
        return EXIT_DETECTIONS;
    }
    if !report.errors.is_empty()
        || serialization_failures > 0
        || report.skipped_count() > 0
        || report.truncated_count() > 0
    {
        return EXIT_FAILURE;
    }
    EXIT_CLEAN
}

fn emit_text<W: Write>(out: &mut W, report: &ScanReport, quiet: bool) -> io::Result<()> {
    for result in &report.results {
        if !result.verdict.is_detection() {
            if quiet {
                continue;
            }
            writeln!(out, "{}  {}", result.verdict, result.path.display())?;
            continue;
        }

        let label = result
            .detection
            .as_ref()
            .map(|detection| detection.label())
            .unwrap_or("unknown");
        writeln!(
            out,
            "DETECTED  {}  {}  [{}]",
            result.path.display(),
            label,
            result.sha256_hex()
        )?;
    }

    if !quiet {
        // Name each entry that was deliberately not examined. A bare count in
        // the summary is not enough to act on, and these paths never appear in
        // a normal listing.
        for skipped in &report.skipped {
            writeln!(
                out,
                "SKIPPED  {}  {}",
                skipped.path.display(),
                skipped.reason
            )?;
        }
        for path in report.truncated_examples() {
            writeln!(out, "TRUNCATED  {}", path.display())?;
        }

        writeln!(out)?;
        writeln!(
            out,
            "{} files, {}, {} detection(s), {} failed, {} skipped, {} truncated",
            report.files_scanned(),
            format_bytes(report.bytes_scanned()),
            report.detections(),
            report.errors.len(),
            report.skipped_count(),
            report.truncated_count()
        )?;
    }

    Ok(())
}

#[derive(Serialize)]
struct ResultLine<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(flatten)]
    result: &'a fcore::ScanResult,
}

/// Emit newline-delimited JSON. Returns the number of records that could not be
/// serialised, which the caller folds into the exit code.
fn emit_json<W: Write>(out: &mut W, report: &ScanReport) -> io::Result<usize> {
    let mut failures = 0usize;

    for result in &report.results {
        let line = ResultLine {
            kind: "result",
            result,
        };
        match serde_json::to_string(&line) {
            Ok(text) => writeln!(out, "{text}")?,
            Err(err) => {
                failures += 1;
                let record = serde_json::json!({
                    "type": "error",
                    "path": result.path.to_string_lossy(),
                    "message": format!("cannot serialise result: {err}"),
                });
                writeln!(out, "{record}")?;
            }
        }
    }

    for skipped in &report.skipped {
        let record = serde_json::json!({
            "type": "skipped",
            "path": skipped.path.to_string_lossy(),
            "reason": skipped.reason.as_str(),
        });
        writeln!(out, "{record}")?;
    }

    for path in report.truncated_examples() {
        let record = serde_json::json!({
            "type": "truncated",
            "path": path.to_string_lossy(),
        });
        writeln!(out, "{record}")?;
    }

    for err in &report.errors {
        let record = serde_json::json!({
            "type": "error",
            "path": err.path(),
            "message": err.to_string(),
        });
        writeln!(out, "{record}")?;
    }

    let summary = serde_json::json!({
        "type": "summary",
        "files": report.files_scanned(),
        "detections": report.detections(),
        "errors": report.errors.len(),
        "skipped": report.skipped_count(),
        "truncated": report.truncated_count(),
        "bytes": report.bytes_scanned(),
    });
    writeln!(out, "{summary}")?;

    Ok(failures)
}

fn warn(message: impl std::fmt::Display) {
    let _ = writeln!(io::stderr().lock(), "feather: {message}");
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcore::{Detection, Error, ScanResult, Verdict};

    fn detection_result() -> ScanResult {
        ScanResult {
            path: PathBuf::from("bad.bin"),
            size: 3,
            sha256: [0u8; fcore::SHA256_LEN],
            verdict: Verdict::Malicious,
            detection: Some(Detection::Hash {
                label: "test".into(),
            }),
        }
    }

    #[test]
    fn formats_byte_counts() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1024 * 1024 * 3), "3.0 MiB");
        assert_eq!(format_bytes(1024_u64.pow(4) * 2), "2.0 TiB");
    }

    #[test]
    fn detections_outrank_errors() {
        let mut report = ScanReport::default();
        report.results.push(detection_result());
        report
            .errors
            .push(Error::config("one unreadable directory"));

        assert_eq!(exit_code(&report, 0), EXIT_DETECTIONS);
    }

    #[test]
    fn errors_without_detections_are_a_failure() {
        let mut report = ScanReport::default();
        report.errors.push(Error::config("unreadable directory"));

        assert_eq!(exit_code(&report, 0), EXIT_FAILURE);
    }

    #[test]
    fn serialization_failures_are_a_failure() {
        let report = ScanReport::default();
        assert_eq!(exit_code(&report, 1), EXIT_FAILURE);
    }

    #[test]
    fn clean_scan_exits_zero() {
        assert_eq!(exit_code(&ScanReport::default(), 0), EXIT_CLEAN);
    }

    #[test]
    fn a_skipped_file_is_not_a_clean_result() {
        use fengine::{SkipReason, Skipped};

        let mut report = ScanReport::default();
        report.skipped.push(Skipped {
            path: PathBuf::from("locked.bin"),
            reason: SkipReason::InUse,
        });

        assert_eq!(exit_code(&report, 0), EXIT_FAILURE);
    }
}
