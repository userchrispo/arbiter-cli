//! Each fixture is a small Rojo project with one known bug (or none). The runtime has to
//! confirm the bug as a replay that reproduces, and confirm nothing on the safe one.

use arbiter_dom::ProjectGraph;
use arbiter_fuzzer::game_model::derive_game_model;
use arbiter_runtime::fuzz::{
    run_replay, Economy, FindingKind, FuzzOptions, FuzzReport, Fuzzer, Replay, Suspect,
};
use arbiter_runtime::Program;
use arbiter_taint::{scan_project, SurfaceStatus};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn confirm(name: &str) -> (Rc<Program>, Economy, FuzzReport) {
    let path = fixture(name);
    let graph = ProjectGraph::load(&path).expect("fixture loads");
    let report = scan_project(&graph);
    let model = derive_game_model(Some(&graph), &report.remotes);
    let suspects = report
        .coverage_ledger
        .entries
        .iter()
        .filter(|e| e.status == SurfaceStatus::Vulnerable)
        .flat_map(|e| {
            e.finding_ids.iter().map(|id| Suspect {
                surface: e.name.clone(),
                rule_id: id.clone(),
            })
        })
        .collect();
    let program = Rc::new(Program::load(&path).expect("fixture runs"));
    let opts = FuzzOptions {
        budget: Duration::from_secs(20),
        ..FuzzOptions::default()
    };
    let economy = Economy::from_model(&model);
    let report = Fuzzer::new(program.clone(), model, suspects, opts).run();
    (program, economy, report)
}

fn expect(name: &str, kind: FindingKind, surface: &str) {
    let (program, economy, report) = confirm(name);
    let hit = report
        .findings
        .iter()
        .find(|x| x.kind == kind && x.surface == surface && x.reproduced)
        .unwrap_or_else(|| {
            let got: Vec<String> = report
                .findings
                .iter()
                .map(|x| format!("{:?} on {} ({})", x.kind, x.surface, x.reproduced))
                .collect();
            panic!(
                "{name}: expected {kind:?} on {surface}, got {got:?}; notes {:?}",
                report.notes
            )
        });
    // The replay file round-trips and still reproduces in a fresh world.
    let replay = Replay::new(name, &economy, hit);
    let json = serde_json::to_string(&replay).unwrap();
    let back: Replay = serde_json::from_str(&json).unwrap();
    assert!(
        run_replay(&program, &back).is_some(),
        "{name}: replay did not reproduce"
    );
    assert!(
        hit.steps().len() <= 4,
        "{name}: replay not shrunk: {:?}",
        hit.steps()
    );
}

#[test]
fn nan_or_negative_quantity_is_confirmed() {
    expect("nan_shop", FindingKind::ReversedTrade, "Buy");
}

#[test]
fn yield_between_check_and_change_is_a_confirmed_double_payout() {
    expect("yield_sell", FindingKind::Race, "Sell");
}

#[test]
fn client_reported_score_is_confirmed_though_static_rules_pass_it() {
    expect(
        "client_score",
        FindingKind::ClientChosenReward,
        "SubmitScore",
    );
}

#[test]
fn receipt_without_purchase_id_record_is_confirmed() {
    expect(
        "receipt_replay",
        FindingKind::ReceiptReplay,
        "MarketplaceService.ProcessReceipt",
    );
}

#[test]
fn grant_in_prompt_finished_is_confirmed() {
    expect(
        "finished_grant",
        FindingKind::GrantOutsideReceipt,
        "MarketplaceService.PromptProductPurchaseFinished",
    );
}

#[test]
fn validated_shop_confirms_nothing() {
    let (_, _, report) = confirm("safe_shop");
    let confirmed: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.reproduced)
        .map(|f| f.title.clone())
        .collect();
    assert!(confirmed.is_empty(), "false positives: {confirmed:?}");
    assert!(
        report.reached.iter().any(|s| s == "Buy"),
        "Buy was never exercised"
    );
}
