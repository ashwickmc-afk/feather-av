//! Public rule set type.

use std::path::Path;

use crate::ast::Rule;
use crate::error::RuleError;
use crate::loader;
use crate::parser;

/// Parsed collection of rules from one file or directory.
#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub(crate) rules: Vec<Rule>,
}

impl RuleSet {
    /// Create an empty rule set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of rules in the set.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when the set contains no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Parse rule text. Nothing is returned on error.
    pub fn parse(text: &str) -> Result<Self, RuleError> {
        let parsed = parser::parse_rules(text)?;
        Ok(Self {
            rules: parsed.into_iter().map(|(rule, _)| rule).collect(),
        })
    }

    /// Load rules from a file, or from every `.yar`/`.yara` regular file
    /// directly inside a directory (sorted by filename, not recursive).
    pub fn load_from_path(path: &Path) -> Result<Self, RuleError> {
        loader::load_from_path(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_is_empty() {
        let rules = RuleSet::new();
        assert!(rules.is_empty());
        assert_eq!(rules.len(), 0);
    }

    #[test]
    fn parse_reports_rule_count() {
        let rules = RuleSet::parse("rule A { condition: true }\nrule B { condition: false }\n")
            .expect("valid rules");
        assert_eq!(rules.len(), 2);
        assert!(!rules.is_empty());
    }
}
