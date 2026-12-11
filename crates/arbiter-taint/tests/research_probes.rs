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

// -- ARB-020: client text used as a Lua pattern ------------------------------------

/// The ARB-020/021 findings in `name`, as (target, labels).
fn availability(name: &str, id: &str) -> Vec<(String, Vec<String>)> {
    let report = scan(name);
    rule(&report, id)
        .into_iter()
        .map(|f| {
            assert!(f.ast_verified, "{name}: AST engine expected");
            (
                f.target_param.clone().unwrap_or_default(),
                f.remaining_taint.clone(),
            )
        })
        .collect()
}

#[test]
fn client_search_text_used_as_a_pattern_is_flagged() {
    // query = string.rep(".-", 8) .. "Z": 17 characters, 36.9 s per call. The
    // `#query > 50` cap does not help.
    assert_eq!(
        availability("pattern_dos.server.luau", "ARB-020"),
        vec![("query".to_string(), vec!["UNESCAPED_PATTERN".to_string()])]
    );
    // Method form on a server string.
    assert_eq!(
        availability("pattern_method.server.luau", "ARB-020").len(),
        1,
        "s:gsub(word, ...) uses word as a pattern"
    );
}

#[test]
fn plain_find_and_escaped_patterns_are_safe() {
    assert!(availability("pattern_plain.server.luau", "ARB-020").is_empty());
    assert!(availability("pattern_escaped.server.luau", "ARB-020").is_empty());
}

// -- ARB-021: client-sized allocation or loop --------------------------------------

#[test]
fn client_repeat_count_and_loop_limit_need_a_cap() {
    // times = 5e7 builds a 100 MB string.
    assert_eq!(
        availability("rep_dos.server.luau", "ARB-021"),
        vec![("times".to_string(), vec!["UNBOUNDED_SIZE".to_string()])]
    );
    // count = 1e9 creates parts until the server dies.
    assert_eq!(
        availability("loop_dos.server.luau", "ARB-021"),
        vec![("count".to_string(), vec!["UNBOUNDED_SIZE".to_string()])]
    );
    assert!(availability("rep_capped.server.luau", "ARB-021").is_empty());
}

// -- ARB-004: clicks and touches get no distance check from the engine --------------

fn instance_distance(name: &str) -> Vec<usize> {
    let report = scan(name);
    rule(&report, "ARB-004")
        .into_iter()
        .filter(|f| f.title.starts_with("Click, prompt-hold or touch"))
        .map(|f| f.line)
        .collect()
}

#[test]
fn click_and_touch_rewards_need_a_server_distance_check() {
    // An exploit fires the ClickDetector from across the map: +100 cash per click.
    assert_eq!(instance_distance("click_reward.server.luau"), vec![2]);
    // A client can report a touch on every coin without moving.
    assert_eq!(instance_distance("touch_coin.server.luau"), vec![3]);
    assert!(instance_distance("touch_checked.server.luau").is_empty());
    // Triggered is the one event whose distance the server checks.
    assert!(rule(&scan("prompt_triggered.server.luau"), "ARB-004").is_empty());

    // The touch handler is a surface in the Coverage Ledger.
    let report = scan("touch_coin.server.luau");
    let rows: Vec<_> = report
        .coverage_ledger
        .entries
        .iter()
        .map(|s| (s.adapter.as_str(), format!("{:?}", s.status)))
        .collect();
    assert_eq!(rows, vec![("Touched", "Vulnerable".to_string())]);
}

// -- ARB-006 / ARB-022: purchases ----------------------------------------------------

#[test]
fn bind_receipt_handler_is_a_receipt_callback() {
    // The newer API: a handler that never records PurchaseId grants again on every
    // redelivery, like a ProcessReceipt that never records it.
    let report = scan("bind_receipt.server.luau");
    let found = rule(&report, "ARB-006");
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert!(found[0].ast_verified);
    assert_eq!(found[0].line, 3);
    assert!(rule(&scan("bind_receipt_checked.server.luau"), "ARB-006").is_empty());
}

fn purchase(name: &str) -> Vec<(usize, String, String)> {
    let report = scan(name);
    rule(&report, "ARB-022")
        .into_iter()
        .map(|f| (f.line, format!("{:?}", f.severity), f.title.clone()))
        .collect()
}

#[test]
fn grants_on_purchase_finished_signals_are_flagged() {
    // An exploiter fires PromptProductPurchaseFinished for a product never bought.
    assert_eq!(
        purchase("product_finished.server.luau"),
        vec![(
            12,
            "Critical".to_string(),
            "Purchase granted from a prompt-finished signal".to_string()
        )]
    );
    // Clearing UI state there is fine.
    assert!(purchase("product_finished_ui.server.luau").is_empty());
    // A game pass grant on the purchased flag alone.
    assert_eq!(
        purchase("gamepass_finished.server.luau"),
        vec![(
            4,
            "High".to_string(),
            "Game pass granted without an ownership check".to_string()
        )]
    );
    assert!(purchase("gamepass_checked.server.luau").is_empty());
}

// -- ARB-023: save poisoning ---------------------------------------------------------

fn save(name: &str) -> Vec<(String, Vec<String>)> {
    let report = scan(name);
    rule(&report, "ARB-023")
        .into_iter()
        .map(|f| {
            assert!(f.ast_verified);
            (
                f.target_param.clone().unwrap_or_default(),
                f.remaining_taint.clone(),
            )
        })
        .collect()
}

#[test]
fn client_values_and_keys_stored_unchecked_can_break_the_save() {
    // settings = an Instance or { [0/0] = 1 }: the next save fails and the old one wins.
    assert_eq!(
        save("save_table.server.luau"),
        vec![("settings".to_string(), vec!["UNTRUSTED_TYPE".to_string()])]
    );
    // itemId = 0/0 becomes a NaN key in the saved table.
    assert_eq!(
        save("save_key.server.luau"),
        vec![(
            "itemId".to_string(),
            vec!["UNTRUSTED_KEY".to_string(), "UNBOUNDED_KEYS".to_string()]
        )]
    );
    // volume = 0/0 or math.huge passes the type check and stays in the data.
    assert_eq!(
        save("save_number.server.luau"),
        vec![(
            "volume".to_string(),
            vec!["MAY_BE_NAN".to_string(), "MAY_BE_INF".to_string()]
        )]
    );
    assert!(save("save_checked.server.luau").is_empty());
}

#[test]
fn clients_cannot_add_arbitrary_keys_to_saved_data() {
    // A valid, short name still lets a client add a new key on every call until the
    // player's data is over the DataStore size limit and stops saving.
    assert_eq!(
        save("save_any_key.server.luau"),
        vec![("name".to_string(), vec!["UNBOUNDED_KEYS".to_string()])]
    );
    // Keys looked up in a server table (directly, through a local, or table.find)
    // are a fixed set, and removing a key adds nothing.
    assert!(save("save_catalog_key.server.luau").is_empty());
}

// -- Knit RemoteSignals ---------------------------------------------------------------

#[test]
fn knit_remote_signal_handlers_are_client_surfaces() {
    // amount = -1e9 through self.Client.Tip adds a billion coins.
    let f = economy("knit_signal.server.luau");
    assert_eq!(f.target_param.as_deref(), Some("amount"));
    assert!(
        labels(&f).contains(&"MAY_BE_NEGATIVE"),
        "{:?}",
        f.remaining_taint
    );
}

// -- ARB-006: PurchaseGranted only after the save succeeded ---------------------------

fn granted_after_failed_save(name: &str) -> Vec<usize> {
    let report = scan(name);
    rule(&report, "ARB-006")
        .into_iter()
        .filter(|f| f.title == "Receipt granted after a failed save")
        .map(|f| f.line)
        .collect()
}

#[test]
fn receipts_return_granted_only_after_a_successful_save() {
    // The save throws, the gems stay in memory, and Roblox closes the receipt: the
    // player paid and loses the gems when they rejoin.
    assert_eq!(
        granted_after_failed_save("receipt_granted_on_failure.server.luau"),
        vec![17]
    );
    // The pcall's result is thrown away, so a failed save still returns Granted.
    assert_eq!(
        granted_after_failed_save("receipt_unchecked_save.server.luau"),
        vec![15]
    );
    assert!(granted_after_failed_save("receipt_save_checked.server.luau").is_empty());
    assert!(granted_after_failed_save("bind_receipt_checked.server.luau").is_empty());
}

// -- ARB-021: recursive walks over client tables ------------------------------------

#[test]
fn recursive_walks_over_client_tables_need_a_depth_limit() {
    // build = a table nested hundreds of levels deep: each call walks all of it.
    assert_eq!(
        availability("deep_walk.server.luau", "ARB-021"),
        vec![("build".to_string(), vec!["UNBOUNDED_DEPTH".to_string()])]
    );
    assert!(availability("deep_walk_limited.server.luau", "ARB-021").is_empty());
}
