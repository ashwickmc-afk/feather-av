//! Streaming analyzer that runs YARA-subset rules and PE heuristics.

use std::sync::Arc;

use fcore::Verdict;

use crate::matcher::pattern_matches_at;
use crate::pe::{analyze_pe, PE_CAPTURE_BYTES};
use crate::rules::RuleSet;

/// One detection produced by the analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Rule name or built-in heuristic label.
    pub label: String,
    /// Verdict the rule assigns when its condition holds.
    pub verdict: Verdict,
}

/// Incremental content analyzer.
///
/// Feed file content with [`Analyzer::update`] in chunks of any size, then
/// call [`Analyzer::finish`] with the real file size. Only a small sliding
/// window (the longest pattern length plus one look-behind byte) and the PE
/// prefix are retained, so memory stays bounded regardless of file size.
pub struct Analyzer {
    rules: Arc<RuleSet>,
    matched: Vec<Vec<bool>>,
    max_len: usize,
    buf: Vec<u8>,
    base: u64,
    total: u64,
    next_start: u64,
    pe_prefix: Vec<u8>,
}

impl Analyzer {
    /// Create an analyzer bound to a parsed rule set.
    pub fn new(rules: Arc<RuleSet>) -> Self {
        let matched = rules
            .rules
            .iter()
            .map(|rule| vec![false; rule.patterns.len()])
            .collect();
        let max_len = rules
            .rules
            .iter()
            .flat_map(|rule| rule.patterns.iter())
            .map(|pattern| pattern.kind.max_len())
            .max()
            .unwrap_or(0);
        Self {
            rules,
            matched,
            max_len,
            buf: Vec::new(),
            base: 0,
            total: 0,
            next_start: 0,
            pe_prefix: Vec::new(),
        }
    }

    /// Feed the next chunk of file content.
    pub fn update(&mut self, chunk: &[u8]) {
        self.capture_pe_prefix(chunk);
        if chunk.is_empty() {
            return;
        }
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let new_total = self.total.saturating_add(chunk_len);
        if self.max_len == 0 {
            self.total = new_total;
            self.next_start = new_total;
            self.base = new_total;
            return;
        }
        self.buf.extend_from_slice(chunk);
        self.total = new_total;
        self.scan_window(false);
        self.retain_overlap();
    }

    /// Evaluate all rules and PE heuristics, returning matches in output order.
    pub fn finish(mut self, file_size: u64) -> Vec<Match> {
        self.scan_window(true);
        let mut matches = analyze_pe(&self.pe_prefix, file_size);
        for (index, rule) in self.rules.rules.iter().enumerate() {
            let flags = self.matched.get(index).map(Vec::as_slice).unwrap_or(&[]);
            if rule.matches(flags, file_size) {
                matches.push(Match {
                    label: rule.name.clone(),
                    verdict: rule.verdict,
                });
            }
        }
        matches
    }

    fn capture_pe_prefix(&mut self, chunk: &[u8]) {
        if self.pe_prefix.len() >= PE_CAPTURE_BYTES || chunk.is_empty() {
            return;
        }
        let remaining = PE_CAPTURE_BYTES.saturating_sub(self.pe_prefix.len());
        let take = chunk.len().min(remaining);
        if let Some(part) = chunk.get(..take) {
            self.pe_prefix.extend_from_slice(part);
        }
    }

    fn scan_window(&mut self, at_eof: bool) {
        let Some(rel_start) = self
            .next_start
            .checked_sub(self.base)
            .and_then(|value| usize::try_from(value).ok())
        else {
            return;
        };
        let end = self.buf.len();
        if rel_start >= end {
            return;
        }
        for rel in rel_start..end {
            self.scan_at(rel, at_eof);
        }
    }

    fn scan_at(&mut self, rel: usize, at_eof: bool) {
        for (rule_index, rule) in self.rules.rules.iter().enumerate() {
            let Some(flags) = self.matched.get_mut(rule_index) else {
                continue;
            };
            for (pattern_index, pattern) in rule.patterns.iter().enumerate() {
                let Some(flag) = flags.get_mut(pattern_index) else {
                    continue;
                };
                if *flag {
                    continue;
                }
                if pattern_matches_at(&self.buf, rel, pattern, at_eof) {
                    *flag = true;
                }
            }
        }
    }

    fn retain_overlap(&mut self) {
        let max_len = u64::try_from(self.max_len).unwrap_or(u64::MAX);
        let new_next_start = self.total.saturating_sub(max_len);
        self.next_start = new_next_start;
        let keep_from = new_next_start.saturating_sub(1);
        if keep_from <= self.base {
            return;
        }
        let drop_count = keep_from.saturating_sub(self.base);
        let drop_usize = usize::try_from(drop_count)
            .unwrap_or(self.buf.len())
            .min(self.buf.len());
        if drop_usize == 0 {
            return;
        }
        self.buf.copy_within(drop_usize.., 0);
        let new_len = self.buf.len().saturating_sub(drop_usize);
        self.buf.truncate(new_len);
        self.base = self.base.saturating_add(drop_usize as u64);
    }
}

#[cfg(test)]
mod bounds_tests {
    use std::sync::Arc;

    use super::*;
    use crate::RuleSet;

    #[test]
    fn buffer_and_prefix_stay_bounded() {
        let text = format!(
            "rule Big {{ strings: $a = \"{}\" wide condition: $a }}",
            "a".repeat(512)
        );
        let rules = Arc::new(RuleSet::parse(&text).expect("valid rule"));
        let mut analyzer = Analyzer::new(rules);
        let chunk = vec![b'a'; 4096];
        for _ in 0..800 {
            analyzer.update(&chunk);
            assert!(analyzer.buf.len() <= analyzer.max_len + 1);
            assert!(analyzer.pe_prefix.len() <= PE_CAPTURE_BYTES);
        }
        assert_eq!(analyzer.max_len, 1024);
        assert_eq!(analyzer.buf.len(), analyzer.max_len + 1);
        assert_eq!(analyzer.pe_prefix.len(), PE_CAPTURE_BYTES);
        assert!(analyzer.next_start > analyzer.base);
    }
}
