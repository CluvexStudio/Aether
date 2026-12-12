//! Reproduction tests for the routing rule grammar, see
//! research/aether-bug-hunting/03-reproduction-cases.md.
//!
//! These assert the documented behaviour ("regexp:... a regular expression", Docs/DOCS.en.md)
//! and fail where the current splitter mangles a regexp that contains a comma.

use aether::routing::{Action, Host, RuleSet};

fn decide(set: &RuleSet, name: &str, port: u16) -> Action {
    set.decide(Host::Domain(name), port)
}

#[test]
fn a_regexp_without_a_comma_blocks() {
    // Control: this is the shape shown in Docs/DOCS.en.md.
    let set = RuleSet::parse(r"regexp:^ad[0-9]+\.example$", "");
    assert_eq!(decide(&set, "ad12.example", 443), Action::Block);
}

#[test]
fn a_regexp_quantifier_with_a_comma_still_blocks() {
    // `{2,4}` is ordinary regexp syntax and validates as a rule.
    let set = RuleSet::parse(r"regexp:^ad[0-9]{2,4}\.example$", "");
    assert_eq!(decide(&set, "ad12.example", 443), Action::Block);
}

#[test]
fn a_direct_regexp_with_a_comma_still_matches() {
    let set = RuleSet::parse("", r"regexp:^(bank|shop)[0-9]{1,2}\.example$");
    assert_eq!(decide(&set, "bank7.example", 443), Action::Direct);
}

#[test]
fn a_regexp_with_a_literal_comma_still_blocks() {
    let set = RuleSet::parse(r"regexp:^tracker,inc\.example$", "");
    assert_eq!(decide(&set, "tracker,inc.example", 443), Action::Block);
}

#[test]
fn a_trailing_dot_is_the_same_dns_name() {
    // RFC 1034/4343: "ads.example.com." is the absolute form of "ads.example.com".
    let set = RuleSet::parse("ads.example.com", "");
    assert_eq!(decide(&set, "ads.example.com.", 443), Action::Block);
}

#[test]
fn a_rule_with_a_trailing_dot_matches_the_bare_name() {
    let set = RuleSet::parse("ads.example.com.", "");
    assert_eq!(decide(&set, "ads.example.com", 443), Action::Block);
}
