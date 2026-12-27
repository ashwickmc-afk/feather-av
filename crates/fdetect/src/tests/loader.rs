//! Loader behavior tests using isolated temporary directories.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::tests::run_set;
use crate::{RuleError, RuleSet, MAX_RULE_FILE_BYTES};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("fdetect-loader-{}-{id}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&path, bytes).expect("write fixture file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn load_error(path: &Path) -> RuleError {
    match RuleSet::load_from_path(path) {
        Ok(_) => panic!("expected load failure for {}", path.display()),
        Err(error) => error,
    }
}

fn labels_of(set: RuleSet) -> Vec<String> {
    run_set(Arc::new(set), b"", 1)
        .into_iter()
        .map(|found| found.label)
        .collect()
}

#[test]
fn loads_single_file_directly() {
    let dir = TempDir::new();
    let path = dir.write(
        "rules.yar",
        b"rule One { condition: true }\nrule Two { meta: severity = \"malicious\" condition: true }\n",
    );
    let set = RuleSet::load_from_path(&path).expect("load file");
    assert_eq!(set.len(), 2);
    assert_eq!(labels_of(set.clone()), ["One", "Two"]);
    assert_eq!(labels_of(set)[1], "Two");
}

#[test]
fn file_extension_does_not_matter_when_not_a_directory() {
    let dir = TempDir::new();
    let path = dir.write("rules.txt", b"rule TextFile { condition: true }\n");
    let set = RuleSet::load_from_path(&path).expect("load file directly");
    assert_eq!(set.len(), 1);
    assert_eq!(labels_of(set), ["TextFile"]);
}

#[test]
fn directory_loads_yars_sorted_by_file_name() {
    let dir = TempDir::new();
    dir.write("10.yar", b"rule Ten { condition: true }\n");
    dir.write("2.yar", b"rule Two { condition: true }\n");
    dir.write("b.yara", b"rule Bee { condition: true }\n");
    let set = RuleSet::load_from_path(dir.path()).expect("load directory");
    assert_eq!(set.len(), 3);
    assert_eq!(labels_of(set), ["Ten", "Two", "Bee"]);
}

#[test]
fn directory_ignores_other_extensions_and_nested_entries() {
    let dir = TempDir::new();
    dir.write("ok.yar", b"rule Good { condition: true }\n");
    dir.write("notes.txt", b"this is not a rule at all !!!");
    dir.write("nested/inner.yar", b"rule Nested { condition: broken");
    fs::create_dir_all(dir.path().join("folder.yar")).expect("create dir named like rule file");
    dir.write("folder.yar/deep.yar", b"rule Deep { condition: broken");
    let set = RuleSet::load_from_path(dir.path()).expect("load directory");
    assert_eq!(set.len(), 1);
    assert_eq!(labels_of(set), ["Good"]);
}

#[test]
fn empty_directory_yields_an_empty_set() {
    let dir = TempDir::new();
    let set = RuleSet::load_from_path(dir.path()).expect("load empty directory");
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    let matches = run_set(Arc::new(set), b"MZ data", 3);
    assert!(matches.is_empty());
}

#[test]
fn malformed_file_rejects_whole_directory_with_path_and_line() {
    let dir = TempDir::new();
    dir.write("a.yar", b"rule Fine { condition: true }\n");
    let bad = dir.write("b.yar", b"// comment\nrule Bad {\n  condition: nope\n}\n");
    let error = load_error(dir.path());
    assert_eq!(error.line, Some(3));
    let text = error.to_string();
    assert!(text.starts_with("invalid rule set at line 3: "), "{text}");
    assert!(text.contains(&bad.display().to_string()), "{text}");
    assert!(text.contains("b.yar"), "{text}");
    assert!(text.contains("unexpected `nope`"), "{text}");
}

#[test]
fn malformed_single_file_reports_path_and_line() {
    let dir = TempDir::new();
    let path = dir.write("one.yar", b"rule A {\n  strings:\n    $a = \"x\"\n}\n");
    let error = load_error(&path);
    assert_eq!(error.line, Some(4));
    assert!(error.message.contains("expected `condition` section"));
    assert!(error.message.contains(&path.display().to_string()));
}

#[test]
fn empty_rule_file_is_rejected_with_path() {
    let dir = TempDir::new();
    let path = dir.write("blank.yar", b"// only a comment\n");
    let error = load_error(&path);
    assert_eq!(error.line, None);
    assert_eq!(
        error.to_string(),
        format!(
            "invalid rule set: {}: expected at least one rule",
            path.display()
        )
    );
}

#[test]
fn duplicate_rule_names_across_files_are_rejected() {
    let dir = TempDir::new();
    dir.write("a.yar", b"rule Dup { condition: true }\n");
    let second = dir.write("b.yar", b"// leading\n\nrule Dup {\n  condition: true\n}\n");
    let error = load_error(dir.path());
    assert_eq!(error.line, Some(3));
    assert!(error.message.contains("duplicate rule name `Dup`"));
    assert!(error.message.contains(&second.display().to_string()));
}

#[test]
fn missing_path_fails_cleanly() {
    let dir = TempDir::new();
    let missing = dir.path().join("does-not-exist.yar");
    let error = load_error(&missing);
    assert_eq!(error.line, None);
    assert!(
        error.message.contains("cannot inspect"),
        "{}",
        error.message
    );
    assert!(error.message.contains(&missing.display().to_string()));
    assert!(error.to_string().starts_with("invalid rule set: "));
}

#[test]
fn files_larger_than_one_mebibyte_are_rejected() {
    let dir = TempDir::new();
    let base = b"rule MaxSize { condition: true }\n";
    let mut exact = base.to_vec();
    exact.resize(MAX_RULE_FILE_BYTES, b' ');
    let ok_path = dir.write("exact.yar", &exact);
    let set = RuleSet::load_from_path(&ok_path).expect("exactly 1 MiB is allowed");
    assert_eq!(labels_of(set), ["MaxSize"]);

    let mut too_big = exact.clone();
    too_big.push(b' ');
    let big_path = dir.write("big.yar", &too_big);
    let error = load_error(&big_path);
    assert_eq!(error.line, None);
    assert!(error.message.contains("file exceeds 1048576 bytes"));
    assert!(error.message.contains(&big_path.display().to_string()));

    let dir_two = TempDir::new();
    dir_two.write("big.yara", &too_big);
    let dir_error = load_error(dir_two.path());
    assert_eq!(dir_error.line, None);
    assert!(dir_error.message.contains("file exceeds 1048576 bytes"));
    assert!(dir_error.message.contains("big.yara"));
}

#[test]
fn invalid_utf8_is_rejected() {
    let dir = TempDir::new();
    let path = dir.write("bad-utf8.yar", b"rule A { condition: true }\n\xFF\xFE");
    let error = load_error(&path);
    assert_eq!(error.line, None);
    assert!(
        error.message.contains("not valid UTF-8"),
        "{}",
        error.message
    );
    assert!(error.message.contains(&path.display().to_string()));

    let dir_two = TempDir::new();
    dir_two.write("bad.yar", &[0x80, 0x81, 0x82]);
    let dir_error = load_error(dir_two.path());
    assert!(dir_error.message.contains("not valid UTF-8"));
    assert!(dir_error.message.contains("bad.yar"));
}

#[test]
fn directory_rule_total_is_capped() {
    let dir = TempDir::new();
    let mut first = String::new();
    for index in 0..4096 {
        first.push_str(&format!("rule R{index} {{ condition: false }}\n"));
    }
    dir.write("a.yar", first.as_bytes());
    let second = dir.write("b.yar", b"rule Overflow { condition: false }\n");
    let error = load_error(dir.path());
    assert_eq!(error.line, Some(1));
    assert!(error.message.contains("more than 4096 rules"));
    assert!(error.message.contains(&second.display().to_string()));
}

#[test]
fn rules_from_directory_analyze_together() {
    let dir = TempDir::new();
    dir.write(
        "a.yar",
        b"rule First {\n  strings: $a = \"AAA\"\n  condition: $a\n}\n",
    );
    dir.write(
        "b.yara",
        b"rule Second {\n  strings: $b = \"BBB\"\n  condition: $b\n}\n",
    );
    let set = Arc::new(RuleSet::load_from_path(dir.path()).expect("load directory"));
    let labels: Vec<String> = run_set(Arc::clone(&set), b"AAA BBB", 2)
        .into_iter()
        .map(|item| item.label)
        .collect();
    assert_eq!(labels, ["First", "Second"]);
    let only_second = run_set(set, b"BBB", 1);
    assert_eq!(only_second.len(), 1);
    assert_eq!(only_second[0].label, "Second");
}
