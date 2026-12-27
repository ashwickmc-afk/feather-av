//! Shared helpers for in-crate behavior tests.

mod analyzer;
mod condition;
mod loader;
mod parser;
mod pe;
mod pe_builder;

use std::sync::Arc;

use crate::{Analyzer, Match, RuleSet};

/// Chunk sizes used whenever a behavior must hold for every streaming split.
pub(crate) const CHUNK_SIZES: [usize; 8] = [1, 2, 3, 5, 7, 13, 64, 65536];

/// Empty rule set wrapped for analyzer construction.
pub(crate) fn empty_rules() -> Arc<RuleSet> {
    Arc::new(RuleSet::new())
}

/// Feed `data` to a fresh analyzer in chunks of `chunk` bytes and finish.
pub(crate) fn run_set(set: Arc<RuleSet>, data: &[u8], chunk: usize) -> Vec<Match> {
    let mut analyzer = Analyzer::new(set);
    let size = chunk.max(1);
    for piece in data.chunks(size) {
        analyzer.update(piece);
    }
    analyzer.finish(data.len() as u64)
}

/// Parse `rules`, feed `data` in chunks of `chunk` bytes and return matches.
pub(crate) fn run(rules: &str, data: &[u8], chunk: usize) -> Vec<Match> {
    let set = Arc::new(RuleSet::parse(rules).expect("test rules must parse"));
    run_set(set, data, chunk)
}

/// Labels produced by parsing `rules` and running `data` in one chunk.
pub(crate) fn labels(rules: &str, data: &[u8], chunk: usize) -> Vec<String> {
    run(rules, data, chunk)
        .into_iter()
        .map(|found| found.label)
        .collect()
}

/// Assert that every chunk size in [`CHUNK_SIZES`] yields `expected` labels.
pub(crate) fn assert_labels_every_chunk(rules: &str, data: &[u8], expected: &[&str]) {
    let set = Arc::new(RuleSet::parse(rules).expect("test rules must parse"));
    for &chunk in &CHUNK_SIZES {
        let got: Vec<String> = run_set(Arc::clone(&set), data, chunk)
            .into_iter()
            .map(|found| found.label)
            .collect();
        let want: Vec<String> = expected.iter().map(|label| (*label).to_string()).collect();
        assert_eq!(
            got,
            want,
            "chunk size {chunk} on {} bytes of data",
            data.len()
        );
    }
}

/// Assert the single-rule match result (true when the rule matches) for every
/// chunk size in [`CHUNK_SIZES`].
pub(crate) fn assert_rule_every_chunk(rules: &str, data: &[u8], should_match: bool) {
    let set = Arc::new(RuleSet::parse(rules).expect("test rules must parse"));
    for &chunk in &CHUNK_SIZES {
        let matched = !run_set(Arc::clone(&set), data, chunk).is_empty();
        assert_eq!(
            matched,
            should_match,
            "chunk size {chunk} on {} bytes of data",
            data.len()
        );
    }
}
