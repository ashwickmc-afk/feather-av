//! Scan jobs for the desktop app.
//!
//! The worker runs on its own thread and returns one [`Outcome`]. The UI never
//! blocks on a scan, and the engine's fail-closed rules are preserved: a
//! missing or empty database refuses the scan unless the operator explicitly
//! allowed a blind shadow scan or detection rules were loaded from the data
//! folder's `rules` directory. When that directory exists, its rules and the
//! built-in PE header heuristics run during every scan.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fdetect::RuleSet;
use fengine::{ScanReport, Scanner, WalkOptions};
use fsig::SignatureDb;

use crate::settings;

/// Lines kept in the window. The full report always goes to `last-scan.txt`.
pub const MAX_UI_LINES: usize = 400;

#[derive(Debug, Clone)]
pub struct Target {
    pub label: String,
    pub path: PathBuf,
    pub max_depth: usize,
}

#[derive(Debug)]
pub struct Job {
    pub targets: Vec<Target>,
    pub db_path: PathBuf,
    pub allow_empty: bool,
    pub data_dir: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub files: usize,
    pub bytes: u64,
    pub detections: usize,
    pub errors: usize,
    pub skipped: usize,
    pub truncated: usize,
    pub signatures: usize,
    pub rules: Option<usize>,
    pub duration: Duration,
}

#[derive(Debug)]
pub enum Outcome {
    Finished {
        lines: Vec<String>,
        summary: Summary,
        log_path: Option<PathBuf>,
    },
    Failed(String),
}

pub fn run(job: Job) -> Outcome {
    let started = Instant::now();
    let rules_path = settings::rules_dir(&job.data_dir);
    let rules_present = rules_path.exists();

    // A broken rule file is always an error, like a broken database: silently
    // scanning without the rules would hide detections the operator expects.
    let rules = if rules_present {
        match RuleSet::load_from_path(&rules_path) {
            Ok(rules) => Some(rules),
            Err(err) => {
                return Outcome::Failed(format!(
                    "Cannot load detection rules at {}.\n\n{err}\n\n\
                     Fix or remove the rules folder to scan without rules.",
                    rules_path.display()
                ));
            }
        }
    } else {
        None
    };
    let rule_count = rules.as_ref().map_or(0, |set| set.len());
    let rules_summary = rules.as_ref().map(|set| set.len());

    // A missing database is only an error unless the operator explicitly opted
    // into a blind scan or rules were loaded, in which case the scan still has
    // a detector. A database that exists but cannot be parsed is always an
    // error: a prefix of the ruleset must never be treated as the whole
    // ruleset.
    let db = if !job.db_path.exists() && (job.allow_empty || rule_count > 0) {
        SignatureDb::new()
    } else {
        match SignatureDb::load_from_path(&job.db_path) {
            Ok(db) => db,
            Err(err) => {
                return Outcome::Failed(format!(
                    "Cannot load the signature database at {}.\n\n{err}\n\n\
                     Add SHA-256 hashes (one per line, optional label) to that file, \
                     or enable \"Allow scans with an empty signature database\" to run \
                     a blind coverage test. A blind scan cannot detect malware.",
                    job.db_path.display()
                ));
            }
        }
    };

    if db.is_empty() && !job.allow_empty && rule_count == 0 {
        return Outcome::Failed(format!(
            "The signature database at {} is empty.\n\n\
             Add SHA-256 hashes (one per line, optional label), or enable \
             \"Allow scans with an empty signature database\" to run a blind \
             coverage test. A blind scan cannot detect malware.",
            job.db_path.display()
        ));
    }

    let signatures = db.len();
    let mut scanner = Scanner::new(db);
    if let Some(rules) = rules {
        scanner = scanner.with_rules(Arc::new(rules));
    }
    let mut summary = Summary {
        signatures,
        rules: rules_summary,
        ..Summary::default()
    };
    let mut lines = Vec::new();

    lines.push(format!(
        "Feather AV {} — shadow mode",
        env!("CARGO_PKG_VERSION")
    ));
    lines.push(format!("Started: {}", format_timestamp(SystemTime::now())));
    lines.push(format!(
        "Database: {} ({} signature(s))",
        job.db_path.display(),
        signatures
    ));
    if rules_present {
        lines.push(format!(
            "Rules: {} ({} rule(s))",
            rules_path.display(),
            rule_count
        ));
    } else {
        lines.push("Rules: none".to_string());
    }
    if signatures == 0 {
        if rules_summary.is_some() {
            lines.push(
                "WARNING: the database is empty; only rule and PE checks can detect malware."
                    .to_string(),
            );
        } else {
            lines.push(
                "WARNING: the database is empty; this scan cannot detect malware.".to_string(),
            );
        }
    }
    lines.push(String::new());

    for target in &job.targets {
        lines.push(format!("== {}: {} ==", target.label, target.path.display()));

        let report = scanner.scan_path_with(
            &target.path,
            &WalkOptions {
                max_depth: target.max_depth,
            },
        );

        summary.files += report.files_scanned();
        summary.bytes += report.bytes_scanned();
        summary.detections += report.detections();
        summary.errors += report.errors.len();
        summary.skipped += report.skipped_count();
        summary.truncated += report.truncated_count();

        append_report_lines(&mut lines, &report);
        lines.push(format!(
            "  {} file(s), {}, {} detection(s), {} error(s), {} skipped, {} truncated",
            format_count(report.files_scanned() as u64),
            format_bytes(report.bytes_scanned()),
            report.detections(),
            report.errors.len(),
            report.skipped_count(),
            report.truncated_count()
        ));
        lines.push(String::new());
    }

    summary.duration = started.elapsed();
    lines.push(summary_line(&summary));
    lines.push("Nothing was removed. Detections are reported only.".to_string());

    let log_path = write_log(&job.data_dir, &lines);
    match &log_path {
        Some(path) => lines.push(format!("Full log: {}", path.display())),
        None => lines.push("WARNING: could not write the full log to the data folder.".to_string()),
    }

    let ui_lines = ui_lines(&lines, log_path.as_deref());
    Outcome::Finished {
        lines: ui_lines,
        summary,
        log_path,
    }
}

fn append_report_lines(lines: &mut Vec<String>, report: &ScanReport) {
    for result in &report.results {
        if !result.verdict.is_detection() {
            continue;
        }
        let label = result
            .detection
            .as_ref()
            .map(|detection| detection.label())
            .unwrap_or("unknown");
        lines.push(format!(
            "DETECTED  {}  {}  [{}]",
            result.path.display(),
            label,
            result.sha256_hex()
        ));
    }

    for err in &report.errors {
        lines.push(format!("ERROR  {err}"));
    }

    for skipped in &report.skipped {
        lines.push(format!(
            "SKIPPED  {}  {}",
            skipped.path.display(),
            skipped.reason
        ));
    }

    for path in report.truncated_examples() {
        lines.push(format!("TRUNCATED  {}", path.display()));
    }
    let extra = report
        .truncated_count()
        .saturating_sub(report.truncated_examples().len());
    if extra > 0 {
        lines.push(format!("TRUNCATED  … and {extra} more director(ies)"));
    }
}

fn write_log(data_dir: &Path, lines: &[String]) -> Option<PathBuf> {
    std::fs::create_dir_all(data_dir).ok()?;
    let path = data_dir.join("last-scan.txt");
    let mut text = lines.join("\r\n");
    text.push_str("\r\n");
    std::fs::write(&path, text).ok()?;
    Some(path)
}

fn ui_lines(full: &[String], log_path: Option<&Path>) -> Vec<String> {
    if full.len() <= MAX_UI_LINES {
        return full.to_vec();
    }

    let tail = 3.min(full.len());
    let head = MAX_UI_LINES.saturating_sub(tail + 1);
    let mut lines = full[..head].to_vec();
    let omitted = full.len() - head - tail;
    lines.push(format!(
        "… {omitted} line(s) omitted in this window; see the full log."
    ));
    lines.extend_from_slice(&full[full.len() - tail..]);

    if let Some(path) = log_path {
        let has_path = lines.iter().any(|line| line.contains("Full log:"));
        if !has_path {
            lines.push(format!("Full log: {}", path.display()));
        }
    }

    lines
}

pub fn quick_targets() -> Vec<Target> {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let temp = std::env::var_os("TEMP")
        .or_else(|| std::env::var_os("TMP"))
        .map(PathBuf::from);
    quick_targets_from(home.as_deref(), temp.as_deref())
}

fn quick_targets_from(home: Option<&Path>, temp: Option<&Path>) -> Vec<Target> {
    let mut targets = Vec::new();

    if let Some(home) = home {
        for (label, folder) in [
            ("Quick scan — Desktop", "Desktop"),
            ("Quick scan — Downloads", "Downloads"),
        ] {
            let path = home.join(folder);
            if path.is_dir() {
                targets.push(Target {
                    label: label.to_string(),
                    path,
                    max_depth: 6,
                });
            }
        }
    }

    if let Some(temp) = temp {
        if temp.is_dir() {
            targets.push(Target {
                label: "Quick scan — Temp".to_string(),
                path: temp.to_path_buf(),
                max_depth: 4,
            });
        }
    }

    if targets.is_empty() {
        if let Some(home) = home {
            if home.is_dir() {
                targets.push(Target {
                    label: "Quick scan — user profile".to_string(),
                    path: home.to_path_buf(),
                    max_depth: 4,
                });
            }
        }
    }

    targets
}

pub fn summary_line(summary: &Summary) -> String {
    let duration = format_duration(summary.duration);

    if summary.signatures == 0 && summary.rules.is_none() {
        // A blind scan has no signatures to match, so "no threats found" would
        // be a claim the scan cannot make. Say what actually happened.
        return format!(
            "Blind scan finished in {duration} — {} file(s) ({}). \
             No signature database: this scan cannot detect malware.",
            format_count(summary.files as u64),
            format_bytes(summary.bytes)
        );
    }

    if summary.detections > 0 {
        format!(
            "Scan finished in {duration} — {} file(s) ({}), {} detection(s). Nothing was removed.",
            format_count(summary.files as u64),
            format_bytes(summary.bytes),
            summary.detections
        )
    } else if summary.errors > 0 || summary.skipped > 0 || summary.truncated > 0 {
        format!(
            "Scan incomplete in {duration} — {} file(s), {} error(s), {} skipped, {} truncated. \
             No detections in what was examined.",
            format_count(summary.files as u64),
            summary.errors,
            summary.skipped,
            summary.truncated
        )
    } else {
        format!(
            "Scan finished in {duration} — {} file(s) ({}), no threats found.",
            format_count(summary.files as u64),
            format_bytes(summary.bytes)
        )
    }
}

pub fn format_duration(duration: Duration) -> String {
    if duration.as_secs() >= 60 {
        format!(
            "{}m {:02}s",
            duration.as_secs() / 60,
            duration.as_secs() % 60
        )
    } else if duration.as_secs() >= 1 {
        format!("{:.1} s", duration.as_secs_f64())
    } else {
        format!("{} ms", duration.as_millis())
    }
}

pub fn format_bytes(bytes: u64) -> String {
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

pub fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn format_timestamp(now: SystemTime) -> String {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);

    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to a calendar date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };

    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn scratch(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "feather-gui-test-{}-{name}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn formats_counts_with_grouping() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(1_234_567), "1,234,567");
    }

    #[test]
    fn formats_bytes_and_durations() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(format_duration(Duration::from_millis(250)), "250 ms");
        assert_eq!(format_duration(Duration::from_millis(1_250)), "1.2 s");
        assert_eq!(format_duration(Duration::from_secs(65)), "1m 05s");
    }

    #[test]
    fn timestamps_are_utc() {
        assert_eq!(format_timestamp(UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_timestamp(UNIX_EPOCH + Duration::from_secs(86_400)),
            "1970-01-02 00:00:00 UTC"
        );
        assert_eq!(
            format_timestamp(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29 00:00:00 UTC"
        );
    }

    #[test]
    fn summary_lines_distinguish_clean_detection_and_incomplete() {
        let clean = Summary {
            files: 10,
            bytes: 1024,
            signatures: 5,
            duration: Duration::from_millis(500),
            ..Summary::default()
        };
        assert!(summary_line(&clean).contains("no threats found"));

        let detected = Summary {
            detections: 2,
            ..clean.clone()
        };
        assert!(summary_line(&detected).contains("2 detection(s)"));

        let incomplete = Summary {
            errors: 1,
            skipped: 2,
            ..clean
        };
        assert!(summary_line(&incomplete).contains("Scan incomplete"));
    }

    #[test]
    fn a_blind_scan_never_claims_no_threats_were_found() {
        let blind = Summary {
            files: 10,
            bytes: 1024,
            signatures: 0,
            duration: Duration::from_millis(500),
            ..Summary::default()
        };
        let line = summary_line(&blind);
        assert!(line.contains("Blind scan"), "got: {line}");
        assert!(line.contains("cannot detect malware"), "got: {line}");
        assert!(!line.contains("no threats found"), "got: {line}");
    }

    #[test]
    fn quick_targets_follow_existing_folders() {
        let base = scratch("quick");
        let home = base.join("home");
        std::fs::create_dir_all(home.join("Desktop")).unwrap();
        std::fs::create_dir_all(home.join("Downloads")).unwrap();
        let temp = base.join("temp");
        std::fs::create_dir_all(&temp).unwrap();

        let targets = quick_targets_from(Some(&home), Some(&temp));
        assert_eq!(targets.len(), 3);
        assert!(targets.iter().any(|t| t.path.ends_with("Desktop")));
        assert!(targets.iter().any(|t| t.path.ends_with("Downloads")));
        assert!(targets.iter().any(|t| t.path == temp));

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn quick_targets_fall_back_to_the_profile() {
        let base = scratch("quick-fallback");
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();

        let targets = quick_targets_from(Some(&home), None);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].path, home);
        assert_eq!(targets[0].max_depth, 4);

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn matching_file_is_reported_as_a_detection() {
        let base = scratch("detect");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("sample.bin"), b"abc").unwrap();
        let db = base.join("hashes.txt");
        std::fs::write(&db, format!("{ABC} test-sample\n")).unwrap();

        let outcome = run(Job {
            targets: vec![Target {
                label: "test".to_string(),
                path: root,
                max_depth: 4,
            }],
            db_path: db,
            allow_empty: false,
            data_dir: base.join("data"),
        });

        match outcome {
            Outcome::Finished {
                lines,
                summary,
                log_path,
            } => {
                assert_eq!(summary.detections, 1);
                assert_eq!(summary.files, 1);
                assert_eq!(summary.signatures, 1);
                assert!(lines.iter().any(|line| line.contains("DETECTED")));
                let log_path = log_path.expect("log file");
                let log = std::fs::read_to_string(&log_path).expect("read log");
                assert!(log.contains("DETECTED"), "log: {log}");
                assert!(log.contains(ABC), "log: {log}");
            }
            Outcome::Failed(message) => panic!("scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn empty_database_is_refused_unless_allowed() {
        let base = scratch("empty-db");
        let db = base.join("hashes.txt");
        std::fs::write(&db, b"# no signatures\n").unwrap();

        let job = || Job {
            targets: vec![Target {
                label: "test".to_string(),
                path: base.clone(),
                max_depth: 1,
            }],
            db_path: db.clone(),
            allow_empty: false,
            data_dir: base.join("data"),
        };

        assert!(matches!(run(job()), Outcome::Failed(_)));

        let mut allowed = job();
        allowed.allow_empty = true;
        match run(allowed) {
            Outcome::Finished { summary, .. } => assert_eq!(summary.signatures, 0),
            Outcome::Failed(message) => panic!("blind scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_missing_database_is_refused_unless_a_blind_scan_is_allowed() {
        let base = scratch("missing-db");
        std::fs::write(base.join("sample.bin"), b"abc").unwrap();

        let job = || Job {
            targets: vec![Target {
                label: "test".to_string(),
                path: base.clone(),
                max_depth: 1,
            }],
            db_path: base.join("no-such-hashes.txt"),
            allow_empty: false,
            data_dir: base.join("data"),
        };

        assert!(matches!(run(job()), Outcome::Failed(_)));

        let mut allowed = job();
        allowed.allow_empty = true;
        match run(allowed) {
            Outcome::Finished { summary, .. } => {
                assert_eq!(summary.signatures, 0);
                assert_eq!(summary.files, 1);
            }
            Outcome::Failed(message) => panic!("blind scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn multiple_targets_are_aggregated() {
        let base = scratch("multi");
        let first = base.join("first");
        let second = base.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(first.join("bad.bin"), b"abc").unwrap();
        std::fs::write(second.join("plain.bin"), b"not a sample").unwrap();
        let db = base.join("hashes.txt");
        std::fs::write(&db, format!("{ABC} test-sample\n")).unwrap();

        let outcome = run(Job {
            targets: vec![
                Target {
                    label: "first".to_string(),
                    path: first,
                    max_depth: 2,
                },
                Target {
                    label: "second".to_string(),
                    path: second,
                    max_depth: 2,
                },
            ],
            db_path: db,
            allow_empty: false,
            data_dir: base.join("data"),
        });

        match outcome {
            Outcome::Finished { summary, .. } => {
                assert_eq!(summary.files, 2);
                assert_eq!(summary.detections, 1);
                assert_eq!(summary.signatures, 1);
            }
            Outcome::Failed(message) => panic!("scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn ui_lines_keep_the_tail_and_the_log_path() {
        // Real logs end with the summary and the "Full log:" line; keep those
        // exact lines in the window so the operator can find the full file.
        let mut full: Vec<String> = (0..600).map(|index| format!("line {index}")).collect();
        full.push("Full log: C:\\logs\\last-scan.txt".to_string());
        let log = Path::new(r"C:\logs\last-scan.txt");
        let lines = ui_lines(&full, Some(log));

        assert_eq!(lines.len(), MAX_UI_LINES);
        assert!(lines.iter().any(|line| line.contains("omitted")));
        assert!(lines.iter().any(|line| line.contains("line 599")));
        assert!(lines.iter().any(|line| line.contains("Full log:")));
        assert!(lines.iter().any(|line| line.contains("last-scan.txt")));
    }

    #[test]
    fn ui_lines_add_the_log_path_when_the_tail_lost_it() {
        let full: Vec<String> = (0..600).map(|index| format!("line {index}")).collect();
        let log = Path::new(r"C:\logs\last-scan.txt");
        let lines = ui_lines(&full, Some(log));

        assert_eq!(lines.len(), MAX_UI_LINES + 1);
        assert!(lines.iter().any(|line| line.contains("last-scan.txt")));
    }

    const MARKER_RULE: &str = "rule Gui_Marker {\n  meta:\n    severity = \"malicious\"\n  strings:\n    $a = \"abc\"\n  condition:\n    $a\n}\n";

    /// Smallest PE32 image with a zero section table: only `pe_no_sections`.
    fn minimal_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x58 + 224];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44 + 16..0x44 + 18].copy_from_slice(&224u16.to_le_bytes());
        pe[0x58..0x5A].copy_from_slice(&0x10bu16.to_le_bytes());
        pe
    }

    fn single_target_job(root: PathBuf, db_path: PathBuf, data_dir: PathBuf) -> Job {
        Job {
            targets: vec![Target {
                label: "test".to_string(),
                path: root,
                max_depth: 2,
            }],
            db_path,
            allow_empty: false,
            data_dir,
        }
    }

    #[test]
    fn rules_detect_with_an_empty_database_without_the_blind_checkbox() {
        let base = scratch("rules-detect");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("sample.bin"), b"xx abc yy").unwrap();
        let db = base.join("hashes.txt");
        std::fs::write(&db, b"# no signatures\n").unwrap();
        let rules_dir = settings::rules_dir(&data_dir);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("marker.yar"), MARKER_RULE).unwrap();

        match run(single_target_job(root, db, data_dir)) {
            Outcome::Finished {
                lines,
                summary,
                log_path,
            } => {
                assert_eq!(summary.detections, 1);
                assert_eq!(summary.files, 1);
                assert_eq!(summary.signatures, 0);
                assert_eq!(summary.rules, Some(1));
                assert!(
                    lines
                        .iter()
                        .any(|line| line.contains("DETECTED") && line.contains("Gui_Marker")),
                    "lines: {lines:?}"
                );
                assert!(lines
                    .iter()
                    .any(|line| line.contains("only rule and PE checks")));
                let log = std::fs::read_to_string(log_path.expect("log file")).expect("read log");
                assert!(log.contains("Gui_Marker"), "log: {log}");
            }
            Outcome::Failed(message) => panic!("rule scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn rules_allow_a_missing_database_without_the_blind_checkbox() {
        let base = scratch("rules-missing-db");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("sample.bin"), b"xx abc yy").unwrap();
        let rules_dir = settings::rules_dir(&data_dir);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("marker.yar"), MARKER_RULE).unwrap();

        match run(single_target_job(
            root,
            base.join("no-such-hashes.txt"),
            data_dir,
        )) {
            Outcome::Finished { summary, .. } => {
                assert_eq!(summary.detections, 1);
                assert_eq!(summary.signatures, 0);
                assert_eq!(summary.rules, Some(1));
            }
            Outcome::Failed(message) => panic!("rule scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_malformed_rule_file_fails_the_scan() {
        let base = scratch("bad-rules");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("sample.bin"), b"abc").unwrap();
        let db = base.join("hashes.txt");
        std::fs::write(&db, format!("{ABC} test-sample\n")).unwrap();
        let rules_dir = settings::rules_dir(&data_dir);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("broken.yar"), "rule Broken {\n").unwrap();

        match run(single_target_job(root, db, data_dir)) {
            Outcome::Failed(message) => {
                assert!(
                    message.contains("Cannot load detection rules"),
                    "unexpected message: {message}"
                );
                assert!(message.contains("broken.yar"), "message: {message}");
            }
            Outcome::Finished { .. } => panic!("malformed rules must fail the scan"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn an_empty_rules_directory_enables_pe_heuristics_only() {
        let base = scratch("pe-rules");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("tiny.exe"), minimal_pe()).unwrap();
        let db = base.join("hashes.txt");
        std::fs::write(&db, format!("{ABC} test-sample\n")).unwrap();

        let rules_dir = settings::rules_dir(&data_dir);
        std::fs::create_dir_all(&rules_dir).unwrap();
        match run(single_target_job(
            root.clone(),
            db.clone(),
            data_dir.clone(),
        )) {
            Outcome::Finished { lines, summary, .. } => {
                assert_eq!(summary.detections, 1);
                assert_eq!(summary.signatures, 1);
                assert_eq!(summary.rules, Some(0));
                assert!(
                    lines
                        .iter()
                        .any(|line| line.contains("DETECTED") && line.contains("pe_no_sections")),
                    "lines: {lines:?}"
                );
            }
            Outcome::Failed(message) => panic!("PE scan failed: {message}"),
        }

        // Without the rules directory the same file is not a detection.
        std::fs::remove_dir_all(&rules_dir).unwrap();
        match run(single_target_job(root, db, data_dir)) {
            Outcome::Finished { summary, .. } => {
                assert_eq!(summary.detections, 0);
                assert_eq!(summary.rules, None);
            }
            Outcome::Failed(message) => panic!("hash-only scan failed: {message}"),
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn summary_line_treats_loaded_rules_as_a_real_scan() {
        let clean = Summary {
            files: 10,
            bytes: 1024,
            signatures: 0,
            rules: Some(1),
            duration: Duration::from_millis(500),
            ..Summary::default()
        };
        let line = summary_line(&clean);
        assert!(!line.contains("Blind scan"), "got: {line}");
        assert!(line.contains("no threats found"), "got: {line}");

        let empty_rules = Summary {
            rules: Some(0),
            ..clean
        };
        let line = summary_line(&empty_rules);
        assert!(!line.contains("Blind scan"), "got: {line}");

        let blind = Summary {
            rules: None,
            ..empty_rules
        };
        let line = summary_line(&blind);
        assert!(line.contains("Blind scan"), "got: {line}");
    }
}
