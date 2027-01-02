//! A count-only projection. Keep source-derived strings out of successful replies.
use arbiter_dom::ProjectGraph;
use arbiter_taint::{luau_parses, ScanReport};
use serde_json::json;
use std::collections::BTreeMap;

/// `unverified_count` counts findings in scripts that do not parse, whose findings
/// come from line checks alone.
pub(super) fn render(report: &ScanReport, graph: &ProjectGraph) -> String {
    let mut parses: BTreeMap<&str, bool> = BTreeMap::new();
    // Only scanner-defined severities and rule IDs become keys. Map sizes are
    // bounded by the rule catalog, even when a finding occurs on every line.
    let mut severity = BTreeMap::new();
    let mut active = BTreeMap::new();
    let mut waived = BTreeMap::new();
    let mut unverified = 0usize;
    for finding in &report.findings {
        *severity.entry(finding.severity.as_str()).or_insert(0usize) += 1;
        *active.entry(finding.rule_id.as_str()).or_insert(0usize) += 1;
        let ok = *parses.entry(finding.script_id.as_str()).or_insert_with(|| {
            graph
                .scripts
                .iter()
                .find(|s| s.id == finding.script_id)
                .is_none_or(|s| luau_parses(&s.source))
        });
        unverified += usize::from(!ok);
    }
    for finding in &report.waived_findings {
        *waived.entry(finding.rule_id.as_str()).or_insert(0usize) += 1;
    }

    let ledger = &report.coverage_ledger;
    json!({
        "schema": "arbiter.scan-summary.v1",
        "scripts_scanned": report.scripts_scanned,
        "remotes_discovered": report.remotes_discovered,
        "finding_count": report.findings.len(),
        "unverified_count": unverified,
        "by_severity": severity,
        "by_rule": active,
        "waived_count": report.waived_findings.len(),
        "waived_by_rule": waived,
        "coverage_ledger": {
            "total_surfaces": ledger.total_surfaces,
            "verified_safe": ledger.verified_safe,
            "vulnerable": ledger.vulnerable,
            "waived": ledger.waived,
            "all_resolved": ledger.all_resolved,
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{call_tool, handle_request, ScanCache};
    use serde_json::Value;
    use std::fs;

    #[test]
    fn summary_counts_findings_without_disclosing_details_or_replacing_full_reports() {
        let dir = std::env::temp_dir().join(format!("arbiter-summary-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("PrivateHandler.server.luau");
        fs::write(
            &path,
            "require(12345) -- arbiter-ignore ARB-005: Private waiver\n\
            require(12345)\nrequire(12345)\n\
            PrivateRemote.OnServerEvent:Connect(function(player, qty)\n\
            player.Coins.Value += qty\nend)\n",
        )
        .unwrap();
        let mut cache = ScanCache::default();
        let mut request = |mut args: Value| {
            args["path"] = json!(dir);
            let reply = call_tool("scan_place", &args, &mut cache);
            serde_json::from_str::<Value>(reply["content"][0]["text"].as_str().unwrap()).unwrap()
        };
        let full = request(json!({}));
        assert_eq!(full["findings"].as_array().unwrap().len(), 3);
        assert_eq!(full["waived_findings"][0]["reason"], "Private waiver");
        assert_eq!(
            full["coverage_ledger"]["entries"][0]["name"],
            "PrivateRemote"
        );
        let summary = request(json!({"summary":true}));
        assert_eq!(
            summary,
            json!({
                "schema":"arbiter.scan-summary.v1", "scripts_scanned":1, "remotes_discovered":1,
                "finding_count":3, "unverified_count":0, "by_severity":{"Critical":3},
                "by_rule":{"ARB-001":1,"ARB-005":2}, "waived_count":1, "waived_by_rule":{"ARB-005":1},
                "coverage_ledger":{"total_surfaces":1,"verified_safe":0,"vulnerable":1,"waived":0,"all_resolved":false}
            })
        );
        assert_eq!(request(json!({"summary":true,"format":"json"})), summary);
        assert_eq!(request(json!({"summary":false})), full);
        assert_eq!(request(json!({"format":"sarif"}))["version"], "2.1.0");
        fs::write(&path, "require(12345)\nlocal =").unwrap();
        assert_eq!(request(json!({"summary":true}))["unverified_count"], 1);
        fs::write(&path, "return 1").unwrap();
        let clean = request(json!({"summary":true}));
        assert_eq!(clean["by_rule"], json!({}));
        assert_eq!(clean["finding_count"], 0);
        assert_eq!(request(json!({}))["findings"], json!([]));
        fs::remove_dir_all(&dir).unwrap();
        let missing = call_tool(
            "scan_place",
            &json!({"path":dir,"summary":true}),
            &mut cache,
        );
        assert_eq!(missing["isError"], true);
    }

    #[test]
    fn summary_requires_boolean_and_json() {
        let tools = handle_request(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap();
        let scan = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "scan_place")
            .unwrap();
        assert_eq!(
            scan["inputSchema"]["properties"]["summary"]["type"],
            "boolean"
        );
        let mut cache = ScanCache::default();
        let dir = std::env::temp_dir().join(format!("arbiter-invalid-view-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for mut args in [
            json!({"summary":"true"}),
            json!({"summary":null}),
            json!({"summary":true,"format":"SARIF"}),
            json!({"summary":true,"format":"txt"}),
            json!({"summary":true,"format":false}),
        ] {
            args["path"] = json!(dir);
            let reply = call_tool("scan_place", &args, &mut cache);
            assert_eq!(reply["isError"], true);
        }
        fs::remove_dir(&dir).unwrap();
    }
}
