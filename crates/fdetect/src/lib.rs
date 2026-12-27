//! Content analyzer for Feather: a small YARA-like rule engine plus PE header
//! heuristics.
//!
//! # Supported rule subset
//!
//! Rule files are UTF-8 text (an optional UTF-8 BOM is accepted) with `//` and
//! `/* */` comments. Each rule has the shape
//! `rule Name { meta: ... strings: ... condition: ... }` where `meta:` and
//! `strings:` are optional and `condition:` is required. Rule names match
//! `[A-Za-z_][A-Za-z0-9_]*`, are at most 128 bytes long and must be unique
//! within a rule set.
//!
//! * `meta:` entries are `key = "string" | integer | true | false`. Only the
//!   `severity` key is interpreted: `"malicious"` gives [`fcore::Verdict::Malicious`],
//!   `"suspicious"` or an absent severity gives [`fcore::Verdict::Suspicious`].
//!   Any other severity string is rejected. Other keys are ignored and the
//!   last duplicate key wins.
//! * `strings:` holds `$id = "text" modifiers...` or `$id = { hex bytes }`
//!   entries. Text escapes are `\\`, `\"`, `\n`, `\r`, `\t` and `\xHH`; bytes
//!   must be ASCII `0x01..=0x7F`. Modifiers are `ascii`, `wide`, `nocase` and
//!   `fullword`; `ascii` is the default when neither `ascii` nor `wide` is
//!   given, `wide` is UTF-16LE, `ascii wide` keeps both variants, `nocase` is
//!   ASCII case-insensitive and `fullword` requires non-word bytes around the
//!   match (file start and end count as boundaries). `wide` and `fullword`
//!   cannot be combined. Hex patterns allow `??`, `A?` and `?F` nibble
//!   wildcards and no modifiers, jumps, alternations or regexps.
//! * `condition:` supports `or` (lowest precedence), `and`, `not` (highest),
//!   parentheses, `true`, `false`, `$id`, `any of them`, `all of them`,
//!   `<N> of them` (at least `N` patterns) and
//!   `filesize <op> <integer>` with `==`, `!=`, `<`, `<=`, `>` and `>=`.
//!   Keywords are lowercase. Errors carry 1-based line numbers.
//!
//! [`RuleSet::parse`] is atomic and rejects empty text. [`RuleSet::load_from_path`]
//! accepts a single file or a directory, in which case every `.yar`/`.yara`
//! regular file directly inside the directory is loaded (sorted by filename,
//! no recursion). Any malformed file or duplicate rule name rejects the whole
//! set and the error message is prefixed with the offending file path.
//!
//! # Streaming behavior
//!
//! [`Analyzer::update`] accepts chunks of any size and [`Analyzer::finish`]
//! evaluates the rules against the true file size. Pattern matches spanning
//! chunk boundaries are found because only the longest pattern length plus one
//! look-behind byte is retained between updates; the leading PE prefix is
//! captured up to [`PE_CAPTURE_BYTES`]. Memory use is therefore bounded
//! independently of the file size.
//!
//! # PE heuristics
//!
//! They only run when the captured prefix starts with `MZ`, the `e_lfanew`
//! field at offset `0x3C` is sane and the bytes at `e_lfanew` are `PE\0\0`.
//! Every heuristic reports [`fcore::Verdict::Suspicious`] and matches are
//! deduplicated and emitted in this fixed order before any rule matches:
//!
//! 1. `pe_invalid_headers`
//! 2. `pe_headers_out_of_range`
//! 3. `pe_no_sections`
//! 4. `pe_too_many_sections`
//! 5. `pe_packer_section`
//! 6. `pe_wx_section`
//! 7. `pe_invalid_section_name`
//! 8. `pe_section_out_of_bounds`
//! 9. `pe_overlapping_sections`
//! 10. `pe_entry_outside_sections`
//! 11. `pe_entry_outside_code`
//! 12. `pe_entry_in_unbacked_section`
//!
//! # Limits
//!
//! Rule files are limited to [`MAX_RULE_FILE_BYTES`] (1 MiB), rule sets to
//! [`MAX_RULES`] rules, rules to [`MAX_STRINGS_PER_RULE`] patterns and
//! patterns to [`MAX_PATTERN_BYTES`] decoded bytes. Section tables with more
//! than 96 entries report `pe_too_many_sections` and only the first 96 are
//! inspected. Condition expressions are limited to 128 levels of nesting.

pub mod analyzer;
mod ast;
mod condition_parse;
mod cursor;
pub mod error;
mod loader;
mod matcher;
mod parser;
mod pe;
pub mod rules;

pub use analyzer::{Analyzer, Match};
pub use ast::{MAX_PATTERN_BYTES, MAX_RULES, MAX_RULE_FILE_BYTES, MAX_STRINGS_PER_RULE};
pub use error::RuleError;
pub use pe::PE_CAPTURE_BYTES;
pub use rules::RuleSet;

#[cfg(test)]
mod tests;
