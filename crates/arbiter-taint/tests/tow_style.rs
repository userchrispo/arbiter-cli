//! Regression test on a Tow That Car-style project: the two real reward issues
//! (ARB-019) and the unchecked sell counter (ARB-004, economy) must be found and
//! attributed to their surfaces in the Coverage Ledger.

use std::path::Path;

use arbiter_dom::ProjectGraph;
use arbiter_taint::{scan_project, Confidence, ScanReport, Severity, SurfaceStatus};

fn scan(variant: &str) -> ScanReport {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tow_style")
        .join(variant);
    let graph = ProjectGraph::load(&dir).expect("fixture loads");
    scan_project(&graph)
}

/// (rule, file name, target) for every finding, sorted.
fn findings(report: &ScanReport) -> Vec<(String, String, Option<String>)> {
    let mut out: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let file = f.roblox_path.rsplit('/').next().unwrap_or("");
            let file = file.trim_end_matches(".luau").to_string();
            (f.rule_id.clone(), file, f.target_param.clone())
        })
        .collect();
    out.sort();
    out
}

fn check(report: &ScanReport, surface: impl Fn(&str) -> String) {
    assert_eq!(
        findings(report),
        vec![
            ("ARB-004".into(), "YardService".into(), None),
            (
                "ARB-019".into(),
                "PullService".into(),
                Some("cursor01".into())
            ),
            (
                "ARB-019".into(),
                "PullService".into(),
                Some("payload.hits".into())
            ),
        ],
        "{:#?}",
        report.findings
    );
    for f in &report.findings {
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.ast_verified, "{} should come from the AST", f.rule_id);
    }
    let sell = report.findings.iter().find(|f| f.rule_id == "ARB-004");
    assert_eq!(sell.unwrap().confidence, Confidence::Advisory);

    let status = |name: &str| {
        let name = surface(name);
        report
            .coverage_ledger
            .entries
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no ledger row {name}"))
            .status
    };
    assert_eq!(status("CommitTiming"), SurfaceStatus::Vulnerable);
    assert_eq!(status("GrabResult"), SurfaceStatus::Vulnerable);
    // The sell finding is Advisory, so its surface is flagged for review, not vulnerable.
    assert_eq!(status("SellCar"), SurfaceStatus::NeedsReview);
    assert_eq!(report.coverage_ledger.needs_review, 1);
    assert_eq!(status("ClaimTip"), SurfaceStatus::VerifiedSafe);
}

#[test]
fn direct_handlers_are_found_and_attributed() {
    check(&scan("direct"), |name| name.to_string());
}

/// Needs action-dispatch following (claude/action-dispatch) and the registrars
/// passed to `ast_rules`; run with `--ignored` until both are merged.
#[test]
#[ignore = "needs action-dispatch following"]
fn dispatched_handlers_are_found_and_attributed() {
    check(&scan("dispatch"), |name| format!("Intent:{name}"));
}
