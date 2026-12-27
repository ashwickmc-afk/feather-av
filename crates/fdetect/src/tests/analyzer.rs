//! Streaming analyzer behavior tests.

use std::sync::Arc;

use fcore::Verdict;

use crate::tests::pe_builder::{PeBuilder, SectionSpec};
use crate::tests::{
    assert_labels_every_chunk, assert_rule_every_chunk, empty_rules, labels, run, run_set,
    CHUNK_SIZES,
};
use crate::{Analyzer, Match, RuleSet};

fn expected_labels(items: &[&str]) -> Vec<String> {
    items.iter().map(|label| (*label).to_string()).collect()
}

#[test]
fn pattern_spanning_chunks_matches_every_split() {
    let rules = "rule Span { strings: $a = \"ABCDEFGHIJ\" condition: $a }";
    let data = b"xxxxABCDEFGHIJyyyy";
    assert_labels_every_chunk(rules, data, &["Span"]);
    assert_labels_every_chunk(rules, b"xxxxABCDEFGHIyyyy", &[]);
    assert_labels_every_chunk(rules, b"xxxxBCDEFGHIJyyyy", &[]);
}

#[test]
fn large_stream_matches_near_chunk_boundaries() {
    let rules = "rule Needle { strings: $n = \"NEEDLE\" condition: $n }";
    for offset in [65_534usize, 65_535, 65_536, 65_537, 69_990] {
        let mut data = vec![b'.'; 70_000];
        data[offset..offset + 6].copy_from_slice(b"NEEDLE");
        let set = Arc::new(RuleSet::parse(rules).expect("valid rule"));
        for chunk in [7usize, 64, 65_536] {
            let found = run_set(Arc::clone(&set), &data, chunk);
            assert_eq!(found.len(), 1, "offset {offset} chunk {chunk}");
            assert_eq!(found[0].label, "Needle");
        }
    }
}

#[test]
fn rule_declaration_order_and_verdict_mapping() {
    let rules = r#"
rule First { meta: severity = "suspicious" strings: $a = "AAA" condition: $a }
rule Second { meta: severity = "malicious" strings: $b = "BBB" condition: $b }
rule Third { strings: $c = "CCC" condition: $c }
rule FalseOne { meta: severity = "malicious" strings: $d = "DDD" condition: $d and false }
rule Fourth { meta: severity = "malicious" condition: false }
"#;
    let data = b"BBB DDD CCC AAA";
    let wanted = vec![
        Match {
            label: "First".to_string(),
            verdict: Verdict::Suspicious,
        },
        Match {
            label: "Second".to_string(),
            verdict: Verdict::Malicious,
        },
        Match {
            label: "Third".to_string(),
            verdict: Verdict::Suspicious,
        },
    ];
    for &chunk in &CHUNK_SIZES {
        assert_eq!(run(rules, data, chunk), wanted, "chunk size {chunk}");
    }
}

#[test]
fn false_conditions_and_missing_patterns_never_match() {
    let false_rule = "rule Nope { strings: $a = \"present\" condition: false }";
    assert_labels_every_chunk(false_rule, b"present", &[]);
    let and_rule = "rule Both { strings: $a = \"AA\" $b = \"BB\" condition: $a and $b }";
    assert_labels_every_chunk(and_rule, b"AA only", &[]);
    let any_rule = "rule Any { strings: $a = \"AA\" $b = \"BB\" condition: any of them }";
    assert_labels_every_chunk(any_rule, b"nothing here", &[]);
    let missing_file = "rule Empty { condition: filesize == 0 }";
    assert_rule_every_chunk(missing_file, b"x", false);
}

#[test]
fn multiple_patterns_span_chunks_within_one_rule() {
    let rules = "rule Both { strings: $a = \"AAAAA\" $b = \"BBBBB\" condition: $a and $b }";
    assert_labels_every_chunk(rules, b"11111AAAAA22222BBBBB", &["Both"]);
    assert_labels_every_chunk(rules, b"11111AAAAA22222", &[]);
    let order_free = "rule Both { strings: $a = \"AAAAA\" $b = \"BBBBB\" condition: $a and $b }";
    assert_labels_every_chunk(order_free, b"BBBBB-----AAAAA", &["Both"]);
}

#[test]
fn repeated_occurrences_yield_a_single_match() {
    let rules = "rule Repeat { strings: $a = \"xx\" condition: $a }";
    for data in [&b"xx xx xx"[..], b"xxxxxxxx", b"xx"] {
        for &chunk in &CHUNK_SIZES {
            let found = run(rules, data, chunk);
            assert_eq!(found.len(), 1, "chunk {chunk} on {:?}", data);
        }
    }
}

#[test]
fn fullword_handles_chunk_and_file_boundaries() {
    let rules = "rule Word { strings: $a = \"foo\" fullword condition: $a }";
    for matching in [
        &b"foo"[..],
        b"foo!",
        b"!foo",
        b" foo ",
        b"a foo b",
        b"foo-foo",
        b"foo\0",
        b"\tfoo\n",
        b"\x80foo\x80",
        b"\xC3\xA9foo",
        b"foo\xC3\xA9",
        b"foo\x00bar",
    ] {
        assert_rule_every_chunk(rules, matching, true);
    }
    for rejected in [
        &b"foobar"[..],
        b"barfoo",
        b"foofoo",
        b"xfoo",
        b"foo_",
        b"_foo",
        b"foo1",
        b"1foo",
        b"FOO",
        b"fo",
        b"oo",
    ] {
        assert_rule_every_chunk(rules, rejected, false);
    }
}

#[test]
fn fullword_look_behind_survives_large_streams() {
    let rules = "rule Word { strings: $a = \"foo\" fullword condition: $a }";
    let mut good = vec![b'x'; 65_500];
    good.extend_from_slice(b" foo ");
    good.extend_from_slice(&vec![b'.'; 1000]);
    let mut bad = vec![b'x'; 65_500];
    bad.extend_from_slice(b"foo ");
    bad.extend_from_slice(&vec![b'.'; 1000]);
    for chunk in [7usize, 64, 65_536] {
        assert_eq!(run(rules, &good, chunk).len(), 1, "good chunk {chunk}");
        assert!(run(rules, &bad, chunk).is_empty(), "bad chunk {chunk}");
    }
    let at_start = {
        let mut data = b"foo".to_vec();
        data.extend_from_slice(&vec![b'.'; 65_500]);
        data
    };
    assert_eq!(run(rules, &at_start, 64).len(), 1);
    let at_end = {
        let mut data = vec![b'.'; 65_500];
        data.extend_from_slice(b" foo");
        data
    };
    assert_eq!(run(rules, &at_end, 64).len(), 1);
}

#[test]
fn modifiers_stream_consistently() {
    let nocase = "rule N { strings: $a = \"AbC\" nocase condition: $a }";
    assert_rule_every_chunk(nocase, b"xxaBcxx", true);
    assert_rule_every_chunk(nocase, b"xxabxx", false);

    let wide = "rule W { strings: $a = \"AbC\" wide condition: $a }";
    assert_rule_every_chunk(wide, b"xxA\0b\0C\0xx", true);
    assert_rule_every_chunk(wide, b"xxAbCxx", false);
    assert_rule_every_chunk(wide, b"xxA\0b\0c\0xx", false);

    let both = "rule B { strings: $a = \"AbC\" ascii wide condition: $a }";
    assert_rule_every_chunk(both, b"AbC", true);
    assert_rule_every_chunk(both, b"A\0b\0C\0", true);
    assert_rule_every_chunk(both, b"abc", false);

    let wide_nocase = "rule WN { strings: $a = \"AbC\" wide nocase condition: $a }";
    assert_rule_every_chunk(wide_nocase, b"xa\0b\0c\0", true);
    assert_rule_every_chunk(wide_nocase, b"aBc", false);

    let fullword_nocase = "rule FN { strings: $a = \"word\" fullword nocase condition: $a }";
    assert_rule_every_chunk(fullword_nocase, b"a WORD.", true);
    assert_rule_every_chunk(fullword_nocase, b"WORDs", false);
}

#[test]
fn hex_patterns_stream_with_wildcards() {
    let rules = "rule Hex { strings: $h = { 4D 5A ?? A? ?F } condition: $h }";
    assert_rule_every_chunk(rules, b"xxMZ\x00\xA3\x1Fyy", true);
    assert_rule_every_chunk(rules, b"xxMZ\xFF\xAF\x0Fyy", true);
    assert_rule_every_chunk(rules, b"MZ\x00\xB3\x1F", false);
    assert_rule_every_chunk(rules, b"MZ\x00\xA3\x1E", false);
    assert_rule_every_chunk(rules, b"MZ\x00\xA3", false);
    let compact = "rule Compact { strings: $h = { 4D5A?? } condition: $h }";
    assert_rule_every_chunk(compact, b"xxMZ\x7Fyy", true);
    assert_rule_every_chunk(compact, b"xxMZ", false);
}

#[test]
fn quantifiers_and_negation_evaluate_while_streaming() {
    let rules = r#"
rule Two { strings: $a = "AA" $b = "BB" $c = "CC" condition: 2 of them and not $c }
rule All { strings: $a = "AA" $b = "BB" condition: all of them }
rule Any { strings: $x = "XX" $y = "YY" condition: any of them }
"#;
    assert_labels_every_chunk(rules, b"AA BB", &["Two", "All"]);
    assert_labels_every_chunk(rules, b"AA BB CC", &["All"]);
    assert_labels_every_chunk(rules, b"AA CC", &[]);
    assert_labels_every_chunk(rules, b"XX", &["Any"]);
    assert_labels_every_chunk(rules, b"nothing", &[]);
}

#[test]
fn filesize_uses_finish_argument_not_fed_length() {
    let rules = Arc::new(RuleSet::parse("rule Ten { condition: filesize == 10 }").expect("rule"));
    let mut analyzer = Analyzer::new(Arc::clone(&rules));
    analyzer.update(b"12345");
    let found = analyzer.finish(10);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label, "Ten");

    let mut short = Analyzer::new(Arc::clone(&rules));
    short.update(b"12345");
    assert!(short.finish(5).is_empty());

    let mut empty = Analyzer::new(rules);
    empty.update(b"");
    assert!(empty.finish(0).is_empty());
    let zero = Arc::new(RuleSet::parse("rule Zero { condition: filesize == 0 }").expect("rule"));
    assert_eq!(Analyzer::new(zero).finish(0).len(), 1);
}

#[test]
fn finish_without_updates_evaluates_rules() {
    let set = Arc::new(RuleSet::parse("rule Always { condition: true }").expect("rule"));
    let found = Analyzer::new(set).finish(0);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label, "Always");
}

#[test]
fn pattern_matches_even_when_later_bytes_change_filesize() {
    let set = Arc::new(
        RuleSet::parse("rule Needle { strings: $a = \"NEEDLE\" condition: $a }").expect("rule"),
    );
    let mut analyzer = Analyzer::new(set);
    for byte in b"NEEDLE" {
        analyzer.update(std::slice::from_ref(byte));
    }
    let found = analyzer.finish(1_000_000);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label, "Needle");
}

#[test]
fn empty_rule_set_still_runs_pe_heuristics() {
    let image = PeBuilder::pe32()
        .with_section(SectionSpec::named(
            b"UPX0",
            0x1000,
            0x200,
            0x200,
            0x200,
            0x6000_0020,
        ))
        .build();
    for &chunk in &CHUNK_SIZES {
        let found = run_set(empty_rules(), &image, chunk);
        assert_eq!(found.len(), 1, "chunk {chunk}");
        assert_eq!(found[0].label, "pe_packer_section");
        assert_eq!(found[0].verdict, Verdict::Suspicious);
    }
    let clean = PeBuilder::pe32().build();
    assert!(run_set(empty_rules(), &clean, 1).is_empty());
}

#[test]
fn pe_matches_precede_yara_matches_in_fixed_order() {
    let rules = r#"
rule LateOne { meta: severity = "malicious" strings: $m = "MZ" condition: $m }
rule LateTwo { strings: $m = "MZ" condition: $m }
rule Skipped { meta: severity = "malicious" strings: $m = "MZ" condition: $m and false }
"#;
    let image = PeBuilder::pe32()
        .with_section(SectionSpec::named(
            b"UPX0",
            0x1000,
            0x200,
            0x200,
            0x200,
            0xA000_0020,
        ))
        .build();
    let wanted = vec![
        Match {
            label: "pe_packer_section".to_string(),
            verdict: Verdict::Suspicious,
        },
        Match {
            label: "pe_wx_section".to_string(),
            verdict: Verdict::Suspicious,
        },
        Match {
            label: "LateOne".to_string(),
            verdict: Verdict::Malicious,
        },
        Match {
            label: "LateTwo".to_string(),
            verdict: Verdict::Suspicious,
        },
    ];
    for &chunk in &CHUNK_SIZES {
        assert_eq!(run(rules, &image, chunk), wanted, "chunk {chunk}");
    }
    let labels_only = labels(rules, &image, 7);
    assert_eq!(
        labels_only,
        expected_labels(&["pe_packer_section", "pe_wx_section", "LateOne", "LateTwo"])
    );
}
