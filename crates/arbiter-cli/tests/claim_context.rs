use serde_json::Value;
use std::{fs, process::Command};

// ARB-003 is decided per handler from what the handler is named and calls, so the
// reward hint comes from the remote's name here. The yield sits inside the handler.
#[test]
fn disclaimer_text_is_not_a_reward_hint_and_cannot_hide_other_hints() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Notice.server.luau");
    let check = |name: &str, expect: bool| {
        let source =
            format!("{name}.OnServerEvent:Connect(function(player)\n\ttask.wait(1)\nend)\n");
        fs::write(&path, source).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_arbiter"))
            .arg("scan")
            .arg(&path)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let hits: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["rule_id"] == "ARB-003")
            .collect();
        assert_eq!(hits.len(), usize::from(expect), "{name}");
        if expect {
            assert_eq!(hits[0]["line"], 2);
        }
    };
    for name in ["Notice", "Disclaimer", "DISCLAIMERS"] {
        check(name, false);
    }
    for name in [
        "claimReward",
        "Reclaim",
        "DAILY_CLAIM",
        "redeem",
        "ConfirmTrade",
        "disclaimerClaim",
        "disclaimer_claim",
        "otherDisclaimer",
    ] {
        check(name, true);
    }
}
