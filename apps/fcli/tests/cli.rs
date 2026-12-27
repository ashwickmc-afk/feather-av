//! End-to-end tests for the `feather` binary.
//!
//! These drive the real executable through its exit-code and output contract,
//! because that contract is what automation depends on. A unit test on
//! `exit_code` cannot catch, for example, the CLI ignoring a failed database
//! load and printing "clean".

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// SHA-256 of the three bytes `abc`.
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// SHA-256 of a string that is never written to disk in these tests.
const UNRELATED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_feather")
}

fn scratch_dir(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "feather-cli-{}-{}-{}",
        std::process::id(),
        name,
        unique
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn write(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, contents).expect("write file");
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run feather binary")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exited normally")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn clean_scan_of_a_file_exits_zero() {
    let dir = scratch_dir("clean");
    let db = dir.join("hashes.txt");
    let sample = dir.join("plain.bin");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&sample, b"definitely not a sample");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).contains("clean"),
        "expected a clean verdict, got: {}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("loaded 1 signatures"),
        "expected the load count on stderr, got: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn detected_file_exits_one() {
    let dir = scratch_dir("detect");
    let db = dir.join("hashes.txt");
    let sample = dir.join("sample.bin");
    write(&db, format!("{ABC} test-sample\n").as_bytes());
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("DETECTED"), "got: {text}");
    assert!(text.contains("test-sample"), "label missing: {text}");
    assert!(text.contains(ABC), "digest missing: {text}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn detection_wins_over_clean_files_in_the_same_tree() {
    let dir = scratch_dir("mixed");
    let root = dir.join("root");
    let db = dir.join("hashes.txt");
    write(&db, format!("{ABC} test-sample\n").as_bytes());
    write(&root.join("sample.bin"), b"abc");
    write(&root.join("plain.bin"), b"not a sample");

    let output = run(&["scan", root.to_str().unwrap(), "--db", db.to_str().unwrap()]);

    // Two files scanned, one detection: the exit code must reflect the
    // detection. The database sits outside the scan root so its presence does
    // not inflate the file count.
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("DETECTED"));
    assert!(
        stdout(&output).contains("2 files"),
        "expected every file in the root to be scanned: {}",
        stdout(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_database_exits_two() {
    let dir = scratch_dir("no-db");
    let sample = dir.join("plain.bin");
    write(&sample, b"abc");

    let missing = dir.join("absent.txt");
    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        missing.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("cannot load signature database"),
        "stderr: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn empty_database_is_refused_by_default() {
    let dir = scratch_dir("empty-db");
    let db = dir.join("hashes.txt");
    let sample = dir.join("plain.bin");
    write(&db, b"# no signatures yet\n");
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("refusing to report clean"),
        "stderr: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).is_empty(),
        "a refused scan must not claim a verdict: {}",
        stdout(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn empty_database_is_allowed_with_the_override() {
    let dir = scratch_dir("empty-db-allowed");
    let db = dir.join("hashes.txt");
    let sample = dir.join("plain.bin");
    write(&db, b"# no signatures yet\n");
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--allow-empty-db",
    ]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("every file will be reported clean"),
        "stderr: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn omitting_the_database_is_refused() {
    let dir = scratch_dir("no-db-flag");
    let sample = dir.join("plain.bin");
    write(&sample, b"abc");

    let output = run(&["scan", sample.to_str().unwrap()]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("refusing to report clean"),
        "stderr: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn malformed_database_is_refused() {
    let dir = scratch_dir("bad-db");
    let db = dir.join("hashes.txt");
    let sample = dir.join("plain.bin");
    write(&db, b"not-a-hash\n");
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("line 1"),
        "parse error should name the line: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_scan_target_exits_two() {
    let dir = scratch_dir("missing-target");
    let db = dir.join("hashes.txt");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());

    let absent = dir.join("nowhere");
    let output = run(&[
        "scan",
        absent.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("nowhere"),
        "the failing path should be named: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn json_output_is_one_valid_record_per_line() {
    let dir = scratch_dir("json");
    let db = dir.join("hashes.txt");
    let sample = dir.join("sample.bin");
    write(&db, format!("{ABC} test-sample\n").as_bytes());
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--json",
    ]);

    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));

    let text = stdout(&output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 2, "expected a result and a summary: {text}");

    let result: serde_json::Value = serde_json::from_str(lines[0]).expect("result line is JSON");
    assert_eq!(result["type"], "result");
    assert_eq!(result["verdict"], "malicious");
    assert_eq!(result["sha256"], ABC);
    assert_eq!(result["detection"]["kind"], "hash");

    let summary: serde_json::Value = serde_json::from_str(lines[1]).expect("summary line is JSON");
    assert_eq!(summary["type"], "summary");
    assert_eq!(summary["files"], 1);
    assert_eq!(summary["detections"], 1);
    assert_eq!(summary["errors"], 0);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn quiet_suppresses_clean_verdicts_and_the_summary() {
    let dir = scratch_dir("quiet");
    let db = dir.join("hashes.txt");
    let sample = dir.join("plain.bin");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--quiet",
    ]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).trim().is_empty(),
        "quiet mode should print nothing for a clean scan: {}",
        stdout(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn depth_truncation_without_detections_fails_the_scan() {
    let dir = scratch_dir("truncated-only");
    let db = dir.join("hashes.txt");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&dir.join("plain.bin"), b"abc");
    write(&dir.join("nested").join("deep.bin"), b"abc");

    let output = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--max-depth",
        "0",
    ]);

    // Nothing was detected, but a subtree was never examined: that is not a
    // clean result, and the truncation must be named.
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("TRUNCATED"), "got: {text}");
    assert!(text.contains("1 truncated"), "got: {text}");

    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(windows)]
#[test]
fn a_file_locked_against_reading_is_skipped_and_fails_the_scan() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = scratch_dir("locked");
    let db = dir.join("hashes.txt");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    let locked = dir.join("locked.bin");
    write(&locked, b"abc");

    let guard = std::fs::OpenOptions::new()
        .write(true)
        .share_mode(0)
        .open(&locked)
        .expect("open exclusively");

    let output = run(&["scan", dir.to_str().unwrap(), "--db", db.to_str().unwrap()]);

    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("SKIPPED"), "got: {text}");
    assert!(text.contains("in_use"), "got: {text}");

    drop(guard);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn version_reports_the_binary_name() {
    let output = run(&["version"]);

    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).starts_with("feather "),
        "got: {}",
        stdout(&output)
    );
}

#[test]
fn max_depth_limits_the_walk() {
    let dir = scratch_dir("depth");
    let db = dir.join("hashes.txt");
    let nested = dir.join("nested");
    write(&db, format!("{ABC} test-sample\n").as_bytes());
    write(&dir.join("root.bin"), b"abc");
    write(&nested.join("deep.bin"), b"abc");

    let shallow = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--max-depth",
        "0",
    ]);
    assert_eq!(code(&shallow), 1, "stderr: {}", stderr(&shallow));
    assert!(
        stdout(&shallow).contains("2 files"),
        "only the root files should be scanned: {}",
        stdout(&shallow)
    );
    assert!(
        stdout(&shallow).contains("1 truncated"),
        "the skipped subtree should be counted: {}",
        stdout(&shallow)
    );

    let deep = run(&["scan", dir.to_str().unwrap(), "--db", db.to_str().unwrap()]);
    assert_eq!(code(&deep), 1, "stderr: {}", stderr(&deep));
    assert!(
        stdout(&deep).contains("3 files"),
        "both payload files should be scanned: {}",
        stdout(&deep)
    );

    std::fs::remove_dir_all(&dir).ok();
}

const MARKER_RULE: &str = "rule Cli_Marker {\n  meta:\n    severity = \"malicious\"\n  strings:\n    $a = \"abc\"\n  condition:\n    $a\n}\n";

fn write_rule(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    write(&path, text.as_bytes());
    path
}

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

fn json_records(output: &Output) -> Vec<serde_json::Value> {
    stdout(output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON record"))
        .collect()
}

#[test]
fn rules_detect_a_file_with_an_unrelated_database() {
    let dir = scratch_dir("rules-detect");
    let db = dir.join("hashes.txt");
    let rules = write_rule(&dir, "marker.yar", MARKER_RULE);
    let sample = dir.join("sample.bin");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&sample, b"abc");

    let text = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(code(&text), 1, "stderr: {}", stderr(&text));
    let out = stdout(&text);
    assert!(out.contains("DETECTED"), "got: {out}");
    assert!(out.contains("Cli_Marker"), "got: {out}");
    assert!(
        stderr(&text).contains("loaded 1 rule(s)"),
        "stderr: {}",
        stderr(&text)
    );
    assert!(
        stderr(&text).contains("loaded 1 signatures"),
        "stderr: {}",
        stderr(&text)
    );

    let json = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&json), 1, "stderr: {}", stderr(&json));
    let records = json_records(&json);
    assert_eq!(records.len(), 2, "records: {records:?}");
    assert_eq!(records[0]["type"], "result");
    assert_eq!(records[0]["verdict"], "malicious");
    assert_eq!(records[0]["sha256"], ABC);
    assert_eq!(records[0]["detection"]["kind"], "rule");
    assert_eq!(records[0]["detection"]["name"], "Cli_Marker");
    assert_eq!(records[1]["detections"], 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rules_lift_the_missing_or_empty_database_refusal() {
    let dir = scratch_dir("rules-no-db");
    let rules = write_rule(&dir, "marker.yar", MARKER_RULE);
    let sample = dir.join("plain.bin");
    write(&sample, b"benign content");

    let without_db = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(code(&without_db), 0, "stderr: {}", stderr(&without_db));
    assert!(
        stdout(&without_db).contains("clean"),
        "got: {}",
        stdout(&without_db)
    );
    assert!(
        stderr(&without_db).contains("loaded 1 rule(s)"),
        "stderr: {}",
        stderr(&without_db)
    );
    assert!(
        stderr(&without_db).contains("scanning with 1 rule(s) and PE checks only"),
        "stderr: {}",
        stderr(&without_db)
    );

    let empty_db = dir.join("empty.txt");
    write(&empty_db, b"# no signatures\n");
    let with_empty_db = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        empty_db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(
        code(&with_empty_db),
        0,
        "stderr: {}",
        stderr(&with_empty_db)
    );
    assert!(
        stderr(&with_empty_db).contains("database contains no entries"),
        "stderr: {}",
        stderr(&with_empty_db)
    );
    assert!(
        stderr(&with_empty_db).contains("scanning with 1 rule(s) and PE checks only"),
        "stderr: {}",
        stderr(&with_empty_db)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rules_allow_a_missing_database_path_and_still_detect() {
    let dir = scratch_dir("rules-missing-db-path");
    let rules = write_rule(&dir, "marker.yar", MARKER_RULE);
    let sample = dir.join("sample.bin");
    write(&sample, b"abc");
    let missing = dir.join("absent.txt");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        missing.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).contains("DETECTED"),
        "got: {}",
        stdout(&output)
    );
    assert!(
        stdout(&output).contains("Cli_Marker"),
        "got: {}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("does not exist"),
        "stderr: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("scanning with 1 rule(s) and PE checks only"),
        "stderr: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn malformed_rules_exit_two_before_scanning() {
    let dir = scratch_dir("bad-rules");
    let db = dir.join("hashes.txt");
    let rules = write_rule(&dir, "bad.yar", "rule Broken {\n");
    let sample = dir.join("sample.bin");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("cannot load detection rules"),
        "stderr: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("bad.yar"),
        "stderr: {}",
        stderr(&output)
    );
    assert!(stdout(&output).is_empty(), "stdout: {}", stdout(&output));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn hash_match_beats_a_matching_malicious_rule() {
    let dir = scratch_dir("hash-wins");
    let db = dir.join("hashes.txt");
    let rules = write_rule(&dir, "marker.yar", MARKER_RULE);
    let sample = dir.join("sample.bin");
    write(&db, format!("{ABC} hash-label\n").as_bytes());
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let records = json_records(&output);
    assert_eq!(records[0]["verdict"], "malicious");
    assert_eq!(records[0]["detection"]["kind"], "hash");
    assert_eq!(records[0]["detection"]["label"], "hash-label");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn malicious_rule_beats_an_earlier_suspicious_rule() {
    let dir = scratch_dir("severity");
    let db = dir.join("hashes.txt");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    let rules = write_rule(
        &dir,
        "order.yar",
        "rule First_Suspicious {\n  strings:\n    $a = \"abc\"\n  condition:\n    $a\n}\n\nrule Second_Malicious {\n  meta:\n    severity = \"malicious\"\n  strings:\n    $a = \"abc\"\n  condition:\n    $a\n}\n",
    );
    let sample = dir.join("sample.bin");
    write(&sample, b"abc");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let records = json_records(&output);
    assert_eq!(records[0]["verdict"], "malicious");
    assert_eq!(records[0]["detection"]["kind"], "rule");
    assert_eq!(records[0]["detection"]["name"], "Second_Malicious");

    // A rule without an explicit severity is suspicious, not malicious.
    let default_rules = write_rule(
        &dir,
        "default.yar",
        "rule Default_Severity {\n  strings:\n    $a = \"unordered\"\n  condition:\n    $a\n}\n",
    );
    let other = dir.join("other.bin");
    write(&other, b"unordered");
    let output = run(&[
        "scan",
        other.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        default_rules.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let records = json_records(&output);
    assert_eq!(records[0]["verdict"], "suspicious");
    assert_eq!(records[0]["detection"]["name"], "Default_Severity");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn empty_rules_directory_still_enables_pe_heuristics() {
    let dir = scratch_dir("pe-rules");
    let db = dir.join("hashes.txt");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    let rules_dir = dir.join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let sample = dir.join("tiny.exe");
    write(&sample, &minimal_pe());

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules_dir.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("DETECTED"), "got: {text}");
    assert!(text.contains("pe_no_sections"), "got: {text}");
    assert!(
        stderr(&output).contains("loaded 0 rule(s)"),
        "stderr: {}",
        stderr(&output)
    );

    let json = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&json), 1, "stderr: {}", stderr(&json));
    let records = json_records(&json);
    assert_eq!(records[0]["verdict"], "suspicious");
    assert_eq!(records[0]["detection"]["kind"], "rule");
    assert_eq!(records[0]["detection"]["name"], "pe_no_sections");

    let without_rules = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);
    assert_eq!(
        code(&without_rules),
        0,
        "stderr: {}",
        stderr(&without_rules)
    );
    assert!(
        stdout(&without_rules).contains("clean"),
        "got: {}",
        stdout(&without_rules)
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn clean_file_with_rules_loaded_exits_zero() {
    let dir = scratch_dir("rules-clean");
    let db = dir.join("hashes.txt");
    let rules = write_rule(&dir, "marker.yar", MARKER_RULE);
    let sample = dir.join("plain.bin");
    write(&db, format!("{UNRELATED} unrelated\n").as_bytes());
    write(&sample, b"definitely not a sample");

    let output = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).contains("clean"),
        "got: {}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("loaded 1 rule(s)"),
        "stderr: {}",
        stderr(&output)
    );

    std::fs::remove_dir_all(&dir).ok();
}
