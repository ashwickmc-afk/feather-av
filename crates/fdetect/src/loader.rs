//! Loading rules from files and directories with bounded reads.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ast::{Rule, MAX_RULES, MAX_RULE_FILE_BYTES};
use crate::cursor::clip;
use crate::error::RuleError;
use crate::parser::parse_rules;
use crate::rules::RuleSet;

/// Load a rule file, or all rule files directly inside a directory.
pub(crate) fn load_from_path(path: &Path) -> Result<RuleSet, RuleError> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| RuleError::global(format!("cannot inspect: {err}")).with_path(path))?;
    if metadata.is_file() {
        let parsed = load_file(path)?;
        return Ok(RuleSet {
            rules: parsed.into_iter().map(|(rule, _)| rule).collect(),
        });
    }
    if metadata.is_dir() {
        return load_directory(path);
    }
    Err(RuleError::global("not a regular file or directory").with_path(path))
}

fn load_directory(directory: &Path) -> Result<RuleSet, RuleError> {
    let mut files = collect_rule_files(directory)?;
    files.sort_by(|left, right| {
        left.sort_key
            .cmp(&right.sort_key)
            .then_with(|| left.path.cmp(&right.path))
    });
    let mut combined = RuleSet::default();
    let mut names: HashSet<String> = HashSet::new();
    for file in files {
        let parsed = load_file(&file.path)?;
        for (rule, line) in parsed {
            if !names.insert(rule.name.clone()) {
                return Err(RuleError::at(
                    line,
                    format!("duplicate rule name `{}`", clip(&rule.name)),
                )
                .with_path(&file.path));
            }
            if combined.rules.len() >= MAX_RULES {
                return Err(RuleError::at(line, format!("more than {MAX_RULES} rules"))
                    .with_path(&file.path));
            }
            combined.rules.push(rule);
        }
    }
    Ok(combined)
}

struct RuleFile {
    sort_key: String,
    path: PathBuf,
}

fn collect_rule_files(directory: &Path) -> Result<Vec<RuleFile>, RuleError> {
    let entries = std::fs::read_dir(directory).map_err(|err| {
        RuleError::global(format!("cannot list directory: {err}")).with_path(directory)
    })?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            RuleError::global(format!("cannot read directory entry: {err}")).with_path(directory)
        })?;
        let file_type = entry.file_type().map_err(|err| {
            RuleError::global(format!("cannot inspect {}: {err}", entry.path().display()))
                .with_path(directory)
        })?;
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if !has_rule_extension(&path) {
            continue;
        }
        files.push(RuleFile {
            sort_key: entry.file_name().to_string_lossy().into_owned(),
            path,
        });
    }
    Ok(files)
}

fn has_rule_extension(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"),
        None => false,
    }
}

fn load_file(path: &Path) -> Result<Vec<(Rule, usize)>, RuleError> {
    let file = File::open(path)
        .map_err(|err| RuleError::global(format!("cannot open: {err}")).with_path(path))?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_RULE_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| RuleError::global(format!("cannot read: {err}")).with_path(path))?;
    if bytes.len() > MAX_RULE_FILE_BYTES {
        return Err(
            RuleError::global(format!("file exceeds {MAX_RULE_FILE_BYTES} bytes")).with_path(path),
        );
    }
    let text = String::from_utf8(bytes)
        .map_err(|err| RuleError::global(format!("not valid UTF-8: {err}")).with_path(path))?;
    parse_rules(&text).map_err(|err| err.with_path(path))
}
