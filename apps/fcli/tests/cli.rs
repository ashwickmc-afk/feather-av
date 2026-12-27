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
