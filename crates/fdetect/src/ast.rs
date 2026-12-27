//! In-memory representation of parsed rules.

use fcore::Verdict;

/// Maximum accepted byte length of a rule file.
pub const MAX_RULE_FILE_BYTES: usize = 1024 * 1024;
/// Maximum number of rules in one rule set.
pub const MAX_RULES: usize = 4096;
/// Maximum number of patterns in one rule.
pub const MAX_STRINGS_PER_RULE: usize = 128;
/// Maximum decoded length of one pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 512;
/// Maximum accepted byte length of a rule name.
pub const MAX_RULE_NAME_BYTES: usize = 128;

/// One nibble-aware byte of a hex pattern. A bit set in `mask` means the
/// corresponding bit of the file byte must equal the same bit of `value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HexByte {
    pub(crate) value: u8,
    pub(crate) mask: u8,
}

/// Body of a single pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PatternKind {
    Text {
        bytes: Vec<u8>,
        ascii: bool,
        wide: bool,
        nocase: bool,
        fullword: bool,
    },
    Hex {
        bytes: Vec<HexByte>,
    },
}

impl PatternKind {
    /// Length in bytes of the longest variant this pattern can match.
    pub(crate) fn max_len(&self) -> usize {
        match self {
            PatternKind::Text { bytes, wide, .. } => {
                if *wide {
                    bytes.len().saturating_mul(2)
                } else {
                    bytes.len()
                }
            }
            PatternKind::Hex { bytes } => bytes.len(),
        }
    }
}

/// One parsed pattern with its `$id` (stored without the leading `$`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pattern {
    pub(crate) id: String,
    pub(crate) kind: PatternKind,
}

/// Comparison operator used by `filesize` conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CompareOp {
    pub(crate) fn eval(self, left: i128, right: i128) -> bool {
        match self {
            CompareOp::Eq => left == right,
            CompareOp::Ne => left != right,
            CompareOp::Lt => left < right,
            CompareOp::Le => left <= right,
            CompareOp::Gt => left > right,
            CompareOp::Ge => left >= right,
        }
    }
}

/// Parsed condition expression. Pattern references are resolved to indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Condition {
    True,
    False,
    Pattern(usize),
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Any,
    All,
    AtLeast(usize),
    FileSize(CompareOp, i128),
}

/// One parsed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) name: String,
    pub(crate) verdict: Verdict,
    pub(crate) patterns: Vec<Pattern>,
    pub(crate) condition: Condition,
}

impl Rule {
    /// Evaluate the rule condition against per-pattern match flags.
    pub(crate) fn matches(&self, matched: &[bool], file_size: u64) -> bool {
        eval_condition(&self.condition, matched, file_size)
    }
}

fn eval_condition(condition: &Condition, matched: &[bool], file_size: u64) -> bool {
    match condition {
        Condition::True => true,
        Condition::False => false,
        Condition::Pattern(index) => matched.get(*index).copied().unwrap_or(false),
        Condition::Not(inner) => !eval_condition(inner, matched, file_size),
        Condition::And(left, right) => {
            eval_condition(left, matched, file_size) && eval_condition(right, matched, file_size)
        }
        Condition::Or(left, right) => {
            eval_condition(left, matched, file_size) || eval_condition(right, matched, file_size)
        }
        Condition::Any => matched.iter().any(|flag| *flag),
        Condition::All => !matched.is_empty() && matched.iter().all(|flag| *flag),
        Condition::AtLeast(count) => matched.iter().filter(|flag| **flag).count() >= *count,
        Condition::FileSize(op, value) => op.eval(i128::from(file_size), *value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(bits: &[bool]) -> Vec<bool> {
        bits.to_vec()
    }

    #[test]
    fn pattern_ref_and_boolean_operators() {
        let matched = flags(&[true, false]);
        let expr = Condition::Or(
            Box::new(Condition::And(
                Box::new(Condition::Pattern(0)),
                Box::new(Condition::Not(Box::new(Condition::Pattern(1)))),
            )),
            Box::new(Condition::False),
        );
        assert!(eval_condition(&expr, &matched, 0));
    }

    #[test]
    fn quantifiers_over_them() {
        let two = flags(&[true, true, false]);
        assert!(eval_condition(&Condition::Any, &two, 0));
        assert!(!eval_condition(&Condition::All, &two, 0));
        assert!(eval_condition(&Condition::AtLeast(2), &two, 0));
        assert!(!eval_condition(&Condition::AtLeast(3), &two, 0));
        // Zero patterns: all is false, any is false, at least zero is true.
        assert!(!eval_condition(&Condition::Any, &[], 0));
        assert!(!eval_condition(&Condition::All, &[], 0));
        assert!(eval_condition(&Condition::AtLeast(0), &[], 0));
    }

    #[test]
    fn filesize_comparisons() {
        assert!(eval_condition(
            &Condition::FileSize(CompareOp::Ge, 100),
            &[],
            100
        ));
        assert!(!eval_condition(
            &Condition::FileSize(CompareOp::Gt, 100),
            &[],
            100
        ));
        assert!(eval_condition(
            &Condition::FileSize(CompareOp::Lt, 1),
            &[],
            0
        ));
        assert!(!eval_condition(
            &Condition::FileSize(CompareOp::Lt, -1),
            &[],
            0
        ));
        assert!(eval_condition(
            &Condition::FileSize(CompareOp::Eq, 0),
            &[],
            0
        ));
        assert!(eval_condition(
            &Condition::FileSize(CompareOp::Ne, 1),
            &[],
            0
        ));
        assert!(eval_condition(
            &Condition::FileSize(CompareOp::Le, 0),
            &[],
            0
        ));
    }

    #[test]
    fn pattern_out_of_range_flag_is_false_not_panic() {
        assert!(!eval_condition(&Condition::Pattern(5), &[true], 0));
    }

    #[test]
    fn pattern_max_len_accounts_for_wide_doubling() {
        let text = PatternKind::Text {
            bytes: vec![b'a'; 3],
            ascii: false,
            wide: true,
            nocase: false,
            fullword: false,
        };
        assert_eq!(text.max_len(), 6);
        let hex = PatternKind::Hex {
            bytes: vec![HexByte { value: 0, mask: 0 }; 4],
        };
        assert_eq!(hex.max_len(), 4);
    }
}
