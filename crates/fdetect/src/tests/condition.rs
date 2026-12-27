//! Condition grammar, precedence and error-reporting tests.

use crate::error::RuleError;
use crate::tests::labels;
use crate::RuleSet;

fn parse_error(rules: &str) -> RuleError {
    match RuleSet::parse(rules) {
        Ok(_) => panic!("expected a parse error for input:\n{rules}"),
        Err(error) => error,
    }
}

fn assert_error_at(rules: &str, line: usize, needle: &str) {
    let error = parse_error(rules);
    assert_eq!(error.line, Some(line), "line mismatch for error `{error}`");
    assert!(
        error.message.contains(needle),
        "message `{}` lacks `{needle}`",
        error.message
    );
}

fn two_flag_rule(condition: &str) -> String {
    format!(
        "rule R {{\n  strings:\n    $t = \"YES\" $f = \"NO\"\n  condition:\n    {condition}\n}}\n"
    )
}

fn eval(condition: &str, data: &[u8]) -> bool {
    !labels(&two_flag_rule(condition), data, 3).is_empty()
}

fn assert_cond_error(condition: &str, line: usize, needle: &str) {
    assert_error_at(&two_flag_rule(condition), line, needle);
}

fn eval_plain(condition: &str) -> bool {
    let rules = format!("rule R {{ condition: {condition} }}");
    !labels(&rules, b"", 1).is_empty()
}

fn three_flag_rule(condition: &str) -> String {
    format!(
        "rule R {{\n  strings:\n    $a = \"AA\" $b = \"BB\" $c = \"CC\"\n  condition:\n    {condition}\n}}\n"
    )
}

fn eval_three(condition: &str, data: &[u8]) -> bool {
    !labels(&three_flag_rule(condition), data, 1).is_empty()
}

#[test]
fn boolean_literals_without_patterns() {
    assert!(eval_plain("true"));
    assert!(!eval_plain("false"));
    assert!(eval_plain("not false"));
    assert!(!eval_plain("true and false"));
    assert!(eval_plain("false or true"));
    assert!(eval_plain("(true and (false or true))"));
}

#[test]
fn or_and_not_precedence() {
    // true or (false and false)
    assert!(eval("$t or $f and $f", b"YES"));
    assert!(!eval("$t or $f and $f", b"---"));
    // (not true) and false
    assert!(!eval("not $t and $f", b"YES"));
    // (not false) and true
    assert!(eval("not $f and $t", b"YES"));
    // (not true) and false
    assert!(!eval("not $f and $t", b"NO"));
    // not (true and false)
    assert!(eval("not ($t and $f)", b"YES"));
    assert!(eval("not $f or $t", b"YES"));
    assert!(eval("not not $t", b"YES"));
    assert!(!eval("not not $t", b"NO"));
}

#[test]
fn parentheses_group_expressions() {
    // (true or false) and false
    assert!(!eval("($t or $f) and $f", b"YES"));
    // (false or true) and true
    assert!(eval("($t or $f) and $f", b"NO"));
    assert!(!eval("($t or $f) and $f", b"---"));
    assert!(eval("(($t))", b"YES"));
    assert!(!eval("not ($t)", b"YES"));
}

#[test]
fn of_them_quantifiers() {
    let ab = b"AA BB";
    let all_three = b"AA BB CC";
    let none = b"zzz";
    assert!(eval_three("any of them", ab));
    assert!(!eval_three("any of them", none));
    assert!(!eval_three("all of them", ab));
    assert!(eval_three("all of them", all_three));
    assert!(eval_three("2 of them", ab));
    assert!(!eval_three("3 of them", ab));
    assert!(eval_three("3 of them", all_three));
    assert!(eval_three("1 of them", ab));
    assert!(!eval_three("1 of them", none));
    assert!(eval_three("0 of them", none));
    assert!(eval_three("2 of them and $a", ab));
    assert!(!eval_three("2 of them and $c", ab));
    assert!(eval_three("1 of them or $c", ab));
    assert!(eval_three("not all of them", ab));
    assert!(!eval_three("not any of them", ab));
    assert!(eval_three("(2 of them) and (not $c)", ab));
    assert!(!eval_three("not 2 of them", ab));
}

#[test]
fn of_them_without_patterns_is_an_error() {
    for condition in [
        "any of them",
        "all of them",
        "1 of them",
        "0 of them",
        "not any of them",
        "2 of them and true",
    ] {
        let rules = format!("rule R {{\n  condition:\n    {condition}\n}}\n");
        let error = parse_error(&rules);
        assert_eq!(error.line, Some(3), "for `{condition}`: {error}");
        assert!(
            error.message.contains("requires at least one pattern"),
            "for `{condition}`: {}",
            error.message
        );
    }
}

#[test]
fn malformed_quantifiers_are_rejected() {
    assert_cond_error("any", 5, "expected `of them`");
    assert_cond_error("all", 5, "expected `of them`");
    assert_cond_error("any of", 5, "expected `them` after `of`");
    assert_cond_error("2 of", 5, "expected `them` after `of`");
    assert_cond_error("-1 of them", 5, "must not be negative");
    assert_cond_error("1 of them extra", 5, "expected `}` to close rule `R`");
    assert_cond_error(
        "99999999999999999999999999999999999999 of them",
        5,
        "out of range",
    );
    assert_cond_error(
        "999999999999999999999999999999999999999999 of them",
        5,
        "out of range",
    );
}

#[test]
fn pattern_reference_errors_report_lines() {
    assert_cond_error("$t and $z", 5, "unknown pattern `$z`");
    assert_cond_error("$", 5, "expected pattern identifier after `$`");
    assert_cond_error("a", 5, "unexpected `a`");
    let cross_rule = "rule One {\n  strings:\n    $a = \"x\"\n  condition: $a\n}\nrule Two {\n  strings:\n    $b = \"y\"\n  condition: $a\n}\n";
    assert_error_at(cross_rule, 9, "unknown pattern `$a`");
    let spaced = "rule R {\n  strings:\n    $a = \"x\"\n  condition:\n    $a\n}\n";
    assert_eq!(labels(spaced, b"x", 1), ["R"]);
}

#[test]
fn keyword_and_operator_errors_report_lines() {
    assert_cond_error("$t and", 6, "expected condition expression, found `}`");
    assert_cond_error("$t or", 6, "expected condition expression, found `}`");
    assert_cond_error("not", 6, "expected condition expression, found `}`");
    assert_cond_error("$t $t", 5, "expected `}` to close rule `R`");
    assert_cond_error("$t and or $t", 5, "unexpected `or`");
    assert_cond_error("($t", 6, "expected `)`, found `}`");
    assert_cond_error("$t)", 5, "expected `}` to close rule `R`");
    assert_cond_error("()", 5, "expected condition expression, found `)`");
    let empty = "rule R {\n  strings:\n    $t = \"YES\"\n  condition:\n}\n";
    assert_error_at(empty, 5, "expected condition expression, found `}`");
}

#[test]
fn condition_keywords_are_lowercase_only() {
    assert_cond_error("TRUE", 5, "unexpected `TRUE`");
    assert_cond_error("True or FALSE", 5, "unexpected `True`");
    assert_cond_error("$t AND $t", 5, "expected `}` to close rule `R`");
    assert_cond_error("$t Or $t", 5, "expected `}` to close rule `R`");
    assert_cond_error("NOT $t", 5, "unexpected `NOT`");
    assert_cond_error("ANY OF THEM", 5, "unexpected `ANY`");
}

#[test]
fn filesize_comparisons() {
    let len = 10;
    let rules = format!("rule R {{ condition: filesize == {len} }}");
    assert_eq!(labels(&rules, &vec![b'x'; len], 5), ["R"]);
    assert!(labels(&rules, &vec![b'x'; len + 1], 5).is_empty());
    let check = |condition: &str, size: usize| {
        let rules = format!("rule R {{ condition: {condition} }}");
        let data = vec![b'x'; size];
        !labels(&rules, &data, 5).is_empty()
    };
    assert!(check("filesize == 10", 10));
    assert!(!check("filesize == 9", 10));
    assert!(check("filesize != 9", 10));
    assert!(!check("filesize != 10", 10));
    assert!(check("filesize < 11", 10));
    assert!(!check("filesize < 10", 10));
    assert!(check("filesize <= 10", 10));
    assert!(!check("filesize <= 9", 10));
    assert!(check("filesize > 9", 10));
    assert!(!check("filesize > 10", 10));
    assert!(check("filesize >= 10", 10));
    assert!(!check("filesize >= 11", 10));
    assert!(check("filesize>=10", 10));
    assert!(check("filesize == 0", 0));
    assert!(check("filesize > -1", 0));
    assert!(!check("filesize < 0", 0));
    assert!(!check("filesize == -1", 0));
}

#[test]
fn filesize_combines_with_patterns() {
    let rules = "rule R {\n  strings:\n    $a = \"YES\"\n  condition:\n    $a and filesize == 3\n}";
    assert_eq!(labels(rules, b"YES", 1), ["R"]);
    assert!(labels(rules, b"YES!", 1).is_empty());
}

#[test]
fn malformed_filesize_expressions_report_lines() {
    assert_cond_error(
        "filesize 10",
        5,
        "expected comparison operator after `filesize`",
    );
    assert_cond_error(
        "filesize = 10",
        5,
        "expected comparison operator after `filesize`",
    );
    assert_cond_error("filesize == abc", 5, "expected integer");
    assert_cond_error("filesize == 10x", 5, "invalid integer literal");
    assert_cond_error("FILESIZE == 10", 5, "unexpected `FILESIZE`");
    assert_cond_error("filesize === 10", 5, "expected integer");
    assert_cond_error("filesize == true", 5, "expected integer");
    assert_cond_error("filesize ==", 6, "expected integer");
    assert_cond_error(
        "filesize == 999999999999999999999999999999999999999999",
        5,
        "out of range",
    );
}

#[test]
fn condition_nesting_is_bounded() {
    let ok = format!("{}true{}", "(".repeat(128), ")".repeat(128));
    assert!(eval_plain(&ok));
    let too_deep = format!("{}true{}", "(".repeat(129), ")".repeat(129));
    let rules = format!("rule R {{ condition: {too_deep} }}");
    assert_error_at(&rules, 1, "nested too deeply");

    let ok_nots = format!("{}true", "not ".repeat(128));
    assert!(eval_plain(&ok_nots));
    let deep_nots = format!("rule R {{ condition: {}true }}", "not ".repeat(129));
    assert_error_at(&deep_nots, 1, "nested too deeply");
}

#[test]
fn comments_and_newlines_inside_conditions() {
    let rules = "rule R {\n  strings:\n    $a = \"x\"\n  condition:\n    $a and /* block\n    comment */\n    (true or // line\n     false)\n}\n";
    assert_eq!(labels(rules, b"x", 1), ["R"]);
    assert!(labels(rules, b"y", 1).is_empty());
}
