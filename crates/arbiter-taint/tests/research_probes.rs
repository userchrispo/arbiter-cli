//! Regression fixtures from the 2026-12-11 research pass (`tests/fixtures/research`).
//!
//! Each file is a small server script that the research ran against Arbiter. The
//! comment on each assertion says what a client can send and what happens; the
//! numbers were measured on the open-source Luau VM.

use arbiter_dom::ProjectGraph;
use arbiter_taint::{scan_project, Finding, ScanReport};
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/research")
        .join(name)
}

fn scan(name: &str) -> ScanReport {
    let graph = ProjectGraph::load(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    scan_project(&graph)
}

fn rule<'r>(report: &'r ScanReport, id: &str) -> Vec<&'r Finding> {
    report.findings.iter().filter(|f| f.rule_id == id).collect()
}

fn labels(f: &Finding) -> Vec<&str> {
    f.remaining_taint.iter().map(String::as_str).collect()
}

/// The one ARB-001 finding in `name`, found by the AST engine.
fn economy(name: &str) -> Finding {
    let report = scan(name);
    let found = rule(&report, "ARB-001");
    assert_eq!(found.len(), 1, "{name}: {:#?}", report.findings);
    assert!(found[0].ast_verified, "{name}: AST engine expected");
    found[0].clone()
}

fn no_economy(name: &str) {
    let report = scan(name);
    assert!(
        rule(&report, "ARB-001").is_empty(),
        "{name}: {:#?}",
        report.findings
    );
}

// -- ARB-001: an economy sink needs a finite, bounded value ------------------------

#[test]
fn negative_quantity_with_only_type_and_nan_checks_is_flagged() {
    // qty = -1e6: `Coins -= 10 * qty` adds ten million coins.
    let f = economy("neg.server.luau");
    assert!(
        labels(&f).contains(&"MAY_BE_NEGATIVE"),
        "{:?}",
        f.remaining_taint
    );
    assert!(
        labels(&f).contains(&"MAY_BE_INF"),
        "{:?}",
        f.remaining_taint
    );
    assert!(
        !labels(&f).contains(&"MAY_BE_NAN"),
        "{:?}",
        f.remaining_taint
    );
}

#[test]
fn infinite_amount_with_a_lower_bound_is_flagged() {
    // amount = math.huge passes `amount < 1`; Gems become inf and the save fails.
    let f = economy("inf.server.luau");
    assert_eq!(labels(&f), vec!["MAY_BE_INF", "MAY_BE_FRACTIONAL"]);
}

#[test]
fn integer_check_by_floor_does_not_exclude_infinity() {
    // math.floor(math.huge) == math.huge, so the integer check lets inf through.
    let f = economy("floor_int.server.luau");
    assert_eq!(labels(&f), vec!["MAY_BE_INF"]);
}

#[test]
fn modulo_one_and_isfinite_exclude_nan_and_infinity() {
    // math.huge % 1 is NaN, so `amount % 1 ~= 0` rejects inf, NaN and fractions.
    no_economy("mod_one.server.luau");
}

#[test]
fn isfinite_with_a_lower_bound_is_safe() {
    no_economy("isfinite.server.luau");
}

#[test]
fn full_guard_is_safe() {
    no_economy("full_guard.server.luau");
}

#[test]
fn debit_checked_against_the_balance_is_safe() {
    // `Coins < cost` bounds cost from above by the server's own balance.
    no_economy("balance_debit.server.luau");
}

#[test]
fn clamp_alone_still_lets_nan_through() {
    // math.clamp(0/0, 1, 100) is NaN.
    let f = economy("clamp_only.server.luau");
    assert!(
        labels(&f).contains(&"MAY_BE_NAN"),
        "{:?}",
        f.remaining_taint
    );
}

#[test]
fn tonumber_of_a_string_keeps_nan_and_inf_open() {
    // tonumber("inf") passes `qty < 1`.
    let f = economy("tonumber_str.server.luau");
    assert!(
        labels(&f).contains(&"MAY_BE_NAN"),
        "{:?}",
        f.remaining_taint
    );
    assert!(
        labels(&f).contains(&"MAY_BE_INF"),
        "{:?}",
        f.remaining_taint
    );
}

#[test]
fn min_and_max_drop_nan_only_when_it_is_not_the_first_argument() {
    // math.max(1, math.min(qty, 99)): NaN in min's first slot survives min, then max
    // ignores NaN in its second slot, so the result is 1. Not a bug.
    no_economy("maxorder.server.luau");
    // math.max(math.min(qty, 99), 1): NaN stays first in both calls and survives.
    let f = economy("minorder_nan.server.luau");
    assert_eq!(labels(&f), vec!["MAY_BE_NAN"]);
}

#[test]
fn a_client_bound_for_math_random_sizes_the_payout() {
    // sides = 2^31 - 1: the client picks a payout of up to two billion coins.
    let f = economy("random_dos.server.luau");
    assert!(
        labels(&f).contains(&"MAY_BE_INF"),
        "{:?}",
        f.remaining_taint
    );
    assert_eq!(f.target_param.as_deref(), Some("sides"));
    economy("randamt.server.luau");
    // Capped at 20: the payout is at most 20.
    no_economy("random_capped.server.luau");
}

#[test]
fn new_syntax_is_parsed_and_analyzed() {
    economy("const_syntax.server.luau");
    economy("iflocal_syntax.server.luau");
}
