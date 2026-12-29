use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn disclaimer_text_is_not_a_reward_hint_and_cannot_hide_other_hints() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Notice.server.luau");
    let check = |label: &str, expect: bool| {
        let source = format!(
            "local disclaimer = {label}\nNotice.OnServerEvent:Connect(function(player) end)\ntask.wait(1)\n"
        );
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
        assert_eq!(hits.len(), usize::from(expect), "{label}");
        if expect {
            assert_eq!(hits[0]["line"], 3);
        }
    };
    for label in [
        "nil",
        "'DISCLAIMER'",
        "'Disclaimers: terms'",
        "'※disclaimer※'",
    ] {
        check(label, false);
    }
    for label in [
        "claimReward",
        "Reclaim",
        "DAILY_CLAIM",
        "redeem",
        "ConfirmTrade",
        "'disclaimer claim'",
        "'claim disclaimer'",
        "'disclaimers.Claim'",
        "'disclaimer_claim'",
        "'disclaimerClaim'",
        "'disclaimeré'",
        "'otherDisclaimer'",
        "'claim", // malformed input still gets the existing text check
    ] {
        check(label, true);
    }
}
