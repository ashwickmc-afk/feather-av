//! Parser and rule-language behavior tests.

use std::sync::Arc;

use fcore::Verdict;

use crate::error::RuleError;
use crate::tests::{assert_rule_every_chunk, labels, run, run_set};
use crate::{RuleSet, MAX_PATTERN_BYTES, MAX_RULES, MAX_RULE_FILE_BYTES, MAX_STRINGS_PER_RULE};

fn parse_error(rules: &str) -> RuleError {
    match RuleSet::parse(rules) {
        Ok(_) => panic!("expected a parse error for input:\n{rules}"),
        Err(error) => error,
    }
}

fn assert_error_at(rules: &str, line: usize, needle: &str) -> RuleError {
    let error = parse_error(rules);
    assert_eq!(error.line, Some(line), "line mismatch for error `{error}`");
    assert!(
        error.message.contains(needle),
        "message `{}` lacks `{needle}`",
        error.message
    );
    error
}

fn assert_error_global(rules: &str, needle: &str) -> RuleError {
    let error = parse_error(rules);
    assert_eq!(error.line, None, "expected a global error, got `{error}`");
    assert!(
        error.message.contains(needle),
        "message `{}` lacks `{needle}`",
        error.message
    );
    error
}

fn rule_with_pattern(entry: &str) -> String {
    format!("rule A {{\n  strings:\n    {entry}\n  condition:\n    $a\n}}\n")
}

#[test]
fn minimal_rule_defaults_to_suspicious() {
    let text = "rule Minimal {\n  condition:\n    true\n}\n";
    let parsed = RuleSet::parse(text).expect("valid rule");
    assert_eq!(parsed.len(), 1);
    assert!(!parsed.is_empty());
    let found = run(text, b"", 1);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label, "Minimal");
    assert_eq!(found[0].verdict, Verdict::Suspicious);
}

#[test]
fn severity_meta_controls_verdict() {
    let rules = r#"
rule Mal { meta: severity = "malicious" author = "x" score = -5 ok = true off = false condition: true }
rule Sus { meta: severity = "suspicious" condition: true }
rule Default { meta: owner = "abc" version = 3 condition: true }
rule LastWins { meta: severity = "suspicious" severity = "malicious" author = "y" author = "z" condition: true }
rule Fails { meta: severity = "malicious" condition: false }
"#;
    let found = run(rules, b"", 7);
    let summary: Vec<(&str, Verdict)> = found
        .iter()
        .map(|item| (item.label.as_str(), item.verdict))
        .collect();
    assert_eq!(
        summary,
        [
            ("Mal", Verdict::Malicious),
            ("Sus", Verdict::Suspicious),
            ("Default", Verdict::Suspicious),
            ("LastWins", Verdict::Malicious),
        ]
    );
}

#[test]
fn invalid_severity_is_rejected_with_line() {
    let error = assert_error_at(
        "rule Bad {\n  meta:\n    severity = \"high\"\n  condition: true\n}\n",
        3,
        "invalid meta severity `high`",
    );
    assert!(error
        .to_string()
        .starts_with("invalid rule set at line 3: "));
    assert_error_at(
        "rule Bad {\n  meta: severity = 3\n  condition: true\n}\n",
        2,
        "must be a string",
    );
    assert_error_at(
        "rule Bad {\n  meta: severity = true\n  condition: true\n}\n",
        2,
        "must be a string",
    );
    assert_error_at(
        "rule Bad {\n  meta: severity = \"malicious\"\n        severity = \"low\"\n  condition: true\n}\n",
        3,
        "invalid meta severity `low`",
    );
}

#[test]
fn malformed_meta_entries_report_lines() {
    assert_error_at(
        "rule Bad {\n  meta:\n    owner = unknown\n  condition: true\n}\n",
        3,
        "expected meta value",
    );
    assert_error_at(
        "rule Bad {\n  meta:\n    owner \"x\"\n  condition: true\n}\n",
        3,
        "expected `=` after meta key `owner`",
    );
    assert_error_at(
        "rule Bad {\n  meta:\n    = \"x\"\n  condition: true\n}\n",
        3,
        "expected meta key",
    );
    assert_error_at(
        &format!(
            "rule Bad {{ meta: big = {} condition: true }}",
            "9".repeat(45)
        ),
        1,
        "out of range",
    );
}

#[test]
fn empty_and_comment_only_inputs_are_errors() {
    for text in ["", "   \n\t", "// only\n/* x */\n"] {
        let error = assert_error_global(text, "expected at least one rule");
        assert_eq!(
            error.to_string(),
            "invalid rule set: expected at least one rule"
        );
    }
}

#[test]
fn bom_and_comments_are_accepted() {
    let rules = "\u{feff}// leading\n/* multi\n   line */\nrule /* inline */ A { // trailing\n  condition: /* c */ true or // c2\n    false\n}\n";
    assert_eq!(labels(rules, b"", 3), ["A"]);
    assert_error_at(
        "/* open\nrule A { condition: true }\n",
        1,
        "unterminated block comment",
    );
}

#[test]
fn comments_inside_strings_are_literal_text() {
    let rules = rule_with_pattern("$a = \"http://x/*y*/\"");
    assert_rule_every_chunk(&rules, b"http://x/*y*/", true);
    assert_rule_every_chunk(&rules, b"http://x/", false);
}

#[test]
fn rule_structure_errors_report_lines() {
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"x\"\n}\n",
        4,
        "expected `condition` section",
    );
    assert_error_at(
        "rule A {\n  condition: true\n",
        3,
        "expected `}` to close rule `A`",
    );
    assert_error_at(
        "rule A\ncondition: true\n}\n",
        2,
        "expected `{` after rule name `A`",
    );
    assert_error_at("rules A { condition: true }", 1, "expected `rule` keyword");
    assert_error_at("rule { condition: true }", 1, "expected rule name");
    assert_error_at("rule 1A { condition: true }", 1, "expected rule name");
    assert_error_at(
        "rule A-B { condition: true }",
        1,
        "expected `{` after rule name `A`",
    );
}

#[test]
fn empty_meta_and_strings_sections_are_allowed() {
    assert_eq!(labels("rule A { meta: condition: true }", b"", 1), ["A"]);
    assert_eq!(labels("rule A { strings: condition: true }", b"", 1), ["A"]);
}

#[test]
fn rule_name_length_limit_and_charset() {
    let ok_name = "a".repeat(128);
    let ok = format!("rule {ok_name} {{ condition: true }}");
    assert_eq!(RuleSet::parse(&ok).expect("128-byte name").len(), 1);
    let bad_name = "b".repeat(129);
    let bad = format!("rule\n  {bad_name} {{ condition: true }}");
    assert_error_at(&bad, 2, "limit is 128");
    assert_eq!(labels("rule _a1 { condition: true }", b"", 1), ["_a1"]);
}

#[test]
fn duplicate_rule_names_report_line() {
    let text = "rule Dup {\n  condition: true\n}\nrule Dup {\n  condition: false\n}\n";
    assert_error_at(text, 4, "duplicate rule name `Dup`");
}

#[test]
fn trailing_junk_is_rejected() {
    assert_error_at(
        "rule A { condition: true }\nextra\n",
        2,
        "expected `rule` keyword",
    );
    assert_error_at(
        "rule A {\n  condition: true\n  extra\n}\n",
        3,
        "expected `}` to close rule `A`",
    );
    assert_error_at(
        "rule A { condition: true ! }",
        1,
        "expected `}` to close rule `A`",
    );
}

#[test]
fn text_pattern_escapes_are_decoded() {
    let rules = r#"rule Esc {
  strings:
    $esc = "a\\b\"c\n\r\t\x41\x7f"
  condition:
    $esc
}"#;
    let data = b"a\\b\"c\n\r\tA\x7f";
    assert_rule_every_chunk(rules, data, true);
    assert_rule_every_chunk(rules, b"a\\b\"c\n\r\tA\x7e", false);
}

#[test]
fn invalid_text_escapes_are_rejected_with_line() {
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\\q\"\n  condition: $a\n}\n",
        3,
        "unknown escape sequence",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\\x4\"\n  condition: $a\n}\n",
        3,
        "expected two hex digits",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\\xZZ\"\n  condition: $a\n}\n",
        3,
        "expected two hex digits",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\\x00\"\n  condition: $a\n}\n",
        3,
        "0x00",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\\xFF\"\n  condition: $a\n}\n",
        3,
        "0xFF",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"bad\n\"\n  condition: $a\n}\n",
        3,
        "unterminated string literal",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"unterminated\n  condition: $a\n}\n",
        3,
        "unterminated string literal",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"caf\u{e9}\"\n  condition: $a\n}\n",
        3,
        "only ASCII bytes",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"\"\n  condition: $a\n}\n",
        3,
        "must not be empty",
    );
}

#[test]
fn text_pattern_length_limit() {
    let max_text = "a".repeat(512);
    let ok = format!("rule A {{ strings: $a = \"{max_text}\" condition: $a }}");
    let parsed = RuleSet::parse(&ok).expect("512 bytes allowed");
    let found = run_set(Arc::new(parsed), max_text.as_bytes(), 7);
    assert_eq!(found.len(), 1);
    assert_eq!(MAX_PATTERN_BYTES, 512);

    let too_long = "a".repeat(513);
    let bad = format!("rule A {{\n  strings:\n    $a = \"{too_long}\"\n  condition: $a\n}}\n");
    assert_error_at(&bad, 3, "limit is 512");
}

#[test]
fn duplicate_pattern_ids_are_rejected_with_line() {
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"x\"\n    $a = \"y\"\n  condition: $a\n}\n",
        4,
        "duplicate pattern `$a`",
    );
}

#[test]
fn pattern_count_limit_and_quantified_match() {
    let mut ok = String::from("rule Many {\n  strings:\n");
    for index in 0..MAX_STRINGS_PER_RULE {
        ok.push_str(&format!("    $p{index} = \"str{index}.\"\n"));
    }
    ok.push_str("  condition: all of them\n}\n");
    let parsed = RuleSet::parse(&ok).expect("128 patterns allowed");
    let parts: Vec<String> = (0..MAX_STRINGS_PER_RULE)
        .map(|index| format!("str{index}."))
        .collect();
    let data = parts.join("|");
    let set = Arc::new(parsed);
    for chunk in [1, 7, 64] {
        let found = run_set(Arc::clone(&set), data.as_bytes(), chunk);
        assert_eq!(found.len(), 1, "chunk {chunk}");
    }

    let mut too_many = String::from("rule Many {\n  strings:\n");
    for index in 0..=MAX_STRINGS_PER_RULE {
        too_many.push_str(&format!("    $p{index} = \"s\"\n"));
    }
    too_many.push_str("  condition: any of them\n}\n");
    assert_error_at(
        &too_many,
        3 + MAX_STRINGS_PER_RULE,
        "more than 128 patterns",
    );
}

#[test]
fn malformed_strings_entries_report_lines() {
    assert_error_at(
        &rule_with_pattern("$a \"x\""),
        3,
        "expected `=` after pattern `$a`",
    );
    assert_error_at(
        &rule_with_pattern("$a = x"),
        3,
        "expected string literal or `{` hex pattern",
    );
    assert_error_at(
        &rule_with_pattern("$ = \"x\""),
        3,
        "expected pattern identifier after `$`",
    );
    assert_error_at(
        "rule A {\n  strings:\n    $a = \"x\"\n    junk\n  condition: $a\n}\n",
        4,
        "expected pattern definition",
    );
}

#[test]
fn pattern_id_forms_are_accepted() {
    let rules = "rule A { strings: $_ = \"aa\" $a_1 = \"bb\" condition: $_ and $a_1 }";
    assert_rule_every_chunk(rules, b"aa bb", true);
    assert_rule_every_chunk(rules, b"aa", false);
}

#[test]
fn default_and_wide_modifiers() {
    let ascii_only = rule_with_pattern("$a = \"abc\"");
    assert_rule_every_chunk(&ascii_only, b"xxabcxx", true);
    assert_rule_every_chunk(&ascii_only, b"a\0b\0c\0", false);

    let wide = rule_with_pattern("$a = \"abc\" wide");
    assert_rule_every_chunk(&wide, b"xxa\0b\0c\0xx", true);
    assert_rule_every_chunk(&wide, b"xxabcxx", false);
    assert_rule_every_chunk(&wide, b"a\x01b\0c\0", false);

    let both = rule_with_pattern("$a = \"abc\" ascii wide");
    assert_rule_every_chunk(&both, b"abc", true);
    assert_rule_every_chunk(&both, b"a\0b\0c\0", true);
    assert_rule_every_chunk(&both, b"ab", false);
}

#[test]
fn nocase_is_ascii_case_insensitive() {
    let sensitive = rule_with_pattern("$a = \"AbC\"");
    assert_rule_every_chunk(&sensitive, b"abc", false);
    assert_rule_every_chunk(&sensitive, b"AbC", true);

    let insensitive = rule_with_pattern("$a = \"AbC\" nocase");
    assert_rule_every_chunk(&insensitive, b"xxaBcxx", true);
    assert_rule_every_chunk(&insensitive, b"xxabxx", false);

    let wide_nocase = rule_with_pattern("$a = \"AbC\" wide nocase");
    assert_rule_every_chunk(&wide_nocase, b"xa\0b\0c\0", true);
    assert_rule_every_chunk(&wide_nocase, b"aBc", false);
}

#[test]
fn fullword_requires_word_boundaries() {
    let rules = rule_with_pattern("$a = \"word\" fullword");
    for data in [
        &b"word"[..],
        b"word!",
        b" word",
        b"a word b",
        b"word-word",
        b"word\0",
        b"\x80word\x80",
        b"\xC3\xA9word\xC3\xA9",
    ] {
        assert_rule_every_chunk(&rules, data, true);
    }
    for data in [
        &b"words"[..],
        b"sword",
        b"word1",
        b"1word",
        b"word_",
        b"_word",
        b"Word",
        b"wordX",
        b"Xword",
        b"none",
    ] {
        assert_rule_every_chunk(&rules, data, false);
    }
}

#[test]
fn fullword_combines_with_nocase() {
    let rules = rule_with_pattern("$a = \"word\" fullword nocase");
    assert_rule_every_chunk(&rules, b"a WORD.", true);
    assert_rule_every_chunk(&rules, b"WORDs", false);
}

#[test]
fn wide_and_fullword_cannot_be_combined() {
    let error = assert_error_at(
        &rule_with_pattern("$a = \"x\" wide fullword"),
        3,
        "cannot be combined",
    );
    assert!(error.message.contains("wide") && error.message.contains("fullword"));
    assert_error_at(
        &rule_with_pattern("$a = \"x\" fullword nocase wide"),
        3,
        "cannot be combined",
    );
}

#[test]
fn unknown_or_uppercase_modifier_is_rejected() {
    assert_error_at(
        &rule_with_pattern("$a = \"x\" nocaes"),
        3,
        "expected pattern definition",
    );
    assert_error_at(
        &rule_with_pattern("$a = \"x\" ASCII"),
        3,
        "expected pattern definition",
    );
}

#[test]
fn hex_patterns_match_with_nibble_wildcards() {
    let rules = rule_with_pattern("$a = { 4D 5A ?? A? ?F 50 45 }");
    assert_rule_every_chunk(&rules, b"MZ\x00\xA3\x1FPE", true);
    assert_rule_every_chunk(&rules, b"xxMZ\xFF\xA0\xFFPExx", true);
    assert_rule_every_chunk(&rules, b"MZ\x00\xB3\x1FPE", false);
    assert_rule_every_chunk(&rules, b"MZ\x00\xA3\x1EPE", false);
    assert_rule_every_chunk(&rules, b"MZ\x00\xA3\x1FPD", false);
}

#[test]
fn hex_patterns_allow_compact_and_lowercase_forms() {
    let compact = rule_with_pattern("$a = {4d5a??}");
    assert_rule_every_chunk(&compact, b"MZ\x00", true);
    assert_rule_every_chunk(&compact, b"MZ\xff", true);
    assert_rule_every_chunk(&compact, b"MZ", false);
    let grouped = rule_with_pattern("$a = { 4D5A }");
    assert_rule_every_chunk(&grouped, b"xMZy", true);
    assert_rule_every_chunk(&grouped, b"xMz", false);
}

#[test]
fn hex_pattern_rejects_unsupported_syntax_with_line() {
    assert_error_at(
        &rule_with_pattern("$a = { 4D [2] 5A }"),
        3,
        "hex jumps are not supported",
    );
    assert_error_at(
        &rule_with_pattern("$a = { 4D [2-4] 5A }"),
        3,
        "hex jumps are not supported",
    );
    assert_error_at(
        &rule_with_pattern("$a = { ( 4D | 5A ) }"),
        3,
        "hex alternation is not supported",
    );
    assert_error_at(
        &rule_with_pattern("$a = { 4D | 5A }"),
        3,
        "hex alternation is not supported",
    );
    assert_error_at(
        &rule_with_pattern("$a = { 4D 5 }"),
        3,
        "hex byte must contain only",
    );
    assert_error_at(
        &rule_with_pattern("$a = { 4G }"),
        3,
        "hex byte must contain only",
    );
    assert_error_at(
        &rule_with_pattern("$a = { 4 D }"),
        3,
        "hex byte must contain only",
    );
    assert_error_at(
        &rule_with_pattern("$a = { }"),
        3,
        "hex pattern must not be empty",
    );
    assert_error_at("rule A { strings: $a = { 4D", 1, "unterminated hex pattern");
}

#[test]
fn hex_patterns_reject_all_modifiers() {
    for modifier in ["ascii", "wide", "nocase", "fullword"] {
        let rules = rule_with_pattern(&format!("$a = {{ 4D 5A }} {modifier}"));
        assert_error_at(&rules, 3, "modifiers are not allowed on hex patterns");
    }
}

#[test]
fn hex_pattern_length_limit() {
    let ok_tokens = "41 ".repeat(512);
    let ok = rule_with_pattern(&format!("$a = {{ {ok_tokens}}}"));
    assert_eq!(RuleSet::parse(&ok).expect("512 hex bytes").len(), 1);
    let too_many = "41 ".repeat(513);
    let bad = rule_with_pattern(&format!("$a = {{ {too_many}}}"));
    assert_error_at(&bad, 3, "hex pattern exceeds 512 bytes");
}

#[test]
fn rule_set_limits_are_enforced() {
    let mut rules = String::new();
    for index in 0..MAX_RULES {
        rules.push_str(&format!("rule R{index} {{ condition: false }}\n"));
    }
    let parsed = RuleSet::parse(&rules).expect("4096 rules allowed");
    assert_eq!(parsed.len(), MAX_RULES);
    rules.push_str("rule OneTooMany { condition: false }\n");
    assert_error_at(&rules, MAX_RULES + 1, "more than 4096 rules");
    assert!(rules.len() < MAX_RULE_FILE_BYTES);
}
