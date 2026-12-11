pub mod redteam;

use arbiter_adapters::{AdapterKind, DiscoveredRemote};
use arbiter_taint::ScanReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FuzzMode {
    #[default]
    StudioClient,
    OpenCloudServer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzPlan {
    pub target_name: String,
    pub mode: FuzzMode,
    pub total_remotes: usize,
    pub batched_open_cloud_tasks: usize,
    pub harness_luau: String,
}

pub fn generate_fuzz_harness(report: &ScanReport) -> FuzzPlan {
    generate_fuzz_harness_with_mode(report, FuzzMode::StudioClient)
}

pub fn generate_fuzz_harness_with_mode(report: &ScanReport, mode: FuzzMode) -> FuzzPlan {
    let mut seen = BTreeSet::new();
    let mut unique_remotes: Vec<&DiscoveredRemote> = Vec::new();
    for r in &report.remotes {
        if seen.insert((r.name.clone(), format!("{:?}", r.adapter))) {
            unique_remotes.push(r);
        }
    }

    let mode_label = match mode {
        FuzzMode::StudioClient => "Studio Playtest (LocalScript / Client -> Server)",
        FuzzMode::OpenCloudServer => "Open Cloud Luau Execution (Server-Side Invariant Harness)",
    };

    let mut luau = format!(
        "-- Arbiter Active Exploit Fuzzer Harness ({mode_label})\n\
         -- Target: {target}\n\
         -- Remotes: {count} | Static findings: {findings}\n\n\
         local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\
         local HttpService = game:GetService(\"HttpService\")\n\
         local Players = game:GetService(\"Players\")\n\n\
         local MUTATIONS = {{\n\
             {{ label = \"NaN (0/0)\", value = 0/0 }},\n\
             {{ label = \"+math.huge\", value = math.huge }},\n\
             {{ label = \"-math.huge\", value = -math.huge }},\n\
             {{ label = \"Negative quantity\", value = -1000000 }},\n\
             {{ label = \"Fractional quantity\", value = 0.0001 }},\n\
             {{ label = \"Invalid UTF-8 rollback byte\", value = \"\\255\\254ArbiterDup\" }},\n\
             {{ label = \"Oversized 64KB string\", value = string.rep(\"A\", 65536) }},\n\
             {{ label = \"Deep nested table\", value = {{{{{{{{}}}}}}}} }},\n\
             {{ label = \"Truncated 1-byte buffer\", value = buffer.create(1) }},\n\
             {{ label = \"NaN Vector3\", value = Vector3.new(0/0, 0/0, 0/0) }},\n\
         }}\n\n\
         local results = {{ passed = 0, anomalies = 0, errors = 0, cases = {{}} }}\n\n\
         local function snapshotEconomy()\n\
             local snap = {{}}\n\
             local player = Players.LocalPlayer or Players:GetPlayers()[1]\n\
             if not player then return snap end\n\
             local ls = player:FindFirstChild(\"leaderstats\")\n\
             if ls then\n\
                 for _, child in ipairs(ls:GetChildren()) do\n\
                     if child:IsA(\"NumberValue\") or child:IsA(\"IntValue\") then\n\
                         snap[child.Name] = child.Value\n\
                     end\n\
                 end\n\
             end\n\
             return snap\n\
         end\n\n\
         local function checkEconomyInvariants(remoteName, label, beforeSnap, afterSnap)\n\
             for stat, afterVal in pairs(afterSnap) do\n\
                 local beforeVal = beforeSnap[stat]\n\
                 if afterVal ~= afterVal or math.abs(afterVal) == math.huge then\n\
                     results.anomalies += 1\n\
                     table.insert(results.cases, {{ remote = remoteName, mutation = label, issue = \"ECONOMY_NAN_OR_INF:\" .. stat }})\n\
                 elseif typeof(beforeVal) == \"number\" and label == \"Negative quantity\" and afterVal > beforeVal then\n\
                     results.anomalies += 1\n\
                     table.insert(results.cases, {{ remote = remoteName, mutation = label, issue = \"NEGATIVE_QTY_GAIN:\" .. stat }})\n\
                 end\n\
             end\n\
         end\n\n",
        mode_label = mode_label,
        target = report
            .target_name
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>(),
        count = unique_remotes.len(),
        findings = report.findings.len(),
    );

    match mode {
        FuzzMode::StudioClient => {
            luau.push_str(
                "local function fuzzRemoteInstance(remoteName, adapterKind)\n\
                     local remote = ReplicatedStorage:FindFirstChild(remoteName, true)\n\
                     if not remote then\n\
                         warn(\"[Arbiter Fuzzer] Remote not found in ReplicatedStorage:\", remoteName)\n\
                         return\n\
                     end\n\
                     for _, m in ipairs(MUTATIONS) do\n\
                         local beforeSnap = snapshotEconomy()\n\
                         local ok, err = pcall(function()\n\
                             if remote:IsA(\"RemoteEvent\") or remote:IsA(\"UnreliableRemoteEvent\") then\n\
                                 remote:FireServer(\"ArbiterProbe\", m.value, m.value)\n\
                             elseif remote:IsA(\"RemoteFunction\") then\n\
                                 remote:InvokeServer(\"ArbiterProbe\", m.value, m.value)\n\
                             end\n\
                         end)\n\
                         task.wait(0.05)\n\
                         local afterSnap = snapshotEconomy()\n\
                         if not ok then\n\
                             results.errors += 1\n\
                             table.insert(results.cases, { remote = remoteName, mutation = m.label, issue = tostring(err) })\n\
                         else\n\
                             results.passed += 1\n\
                             checkEconomyInvariants(remoteName, m.label, beforeSnap, afterSnap)\n\
                         end\n\
                     end\n\
                 end\n\n",
            );
            for r in &unique_remotes {
                let esc = escape_luau_string(&r.name);
                if matches!(
                    r.adapter,
                    AdapterKind::ProximityPrompt | AdapterKind::ClickDetector
                ) {
                    luau.push_str(&format!("-- World surface ({:?}): {esc}\n", r.adapter));
                } else {
                    luau.push_str(&format!(
                        "fuzzRemoteInstance(\"{esc}\", \"{:?}\")\n",
                        r.adapter
                    ));
                }
            }
        }
        FuzzMode::OpenCloudServer => {
            luau.push_str(
                "-- Open Cloud Luau Execution runs server-side (LocalPlayer & FireServer are unavailable).\n\
                 local function auditServerRemoteSurface(remoteName, adapterKind)\n\
                     local remote = ReplicatedStorage:FindFirstChild(remoteName, true)\n\
                     if not remote then\n\
                         table.insert(results.cases, { remote = remoteName, mutation = \"presence\", issue = \"MISSING_IN_REPLICATED_STORAGE\" })\n\
                         return\n\
                     end\n\
                     results.passed += 1\n\
                 end\n\n",
            );
            for r in &unique_remotes {
                let esc = escape_luau_string(&r.name);
                luau.push_str(&format!(
                    "auditServerRemoteSurface(\"{esc}\", \"{:?}\")\n",
                    r.adapter
                ));
            }
        }
    }

    luau.push_str(
        "\nlocal okJson, summaryJson = pcall(function() return HttpService:JSONEncode(results) end)\n\
         print(\"[Arbiter Fuzzer] Completed.\", okJson and (\"SUMMARY_JSON=\" .. summaryJson) or \"\")\n\
         if results.anomalies > 0 then\n\
             error(\"[Arbiter Fuzzer] Detected \" .. tostring(results.anomalies) .. \" exploit anomalies!\")\n\
         end\n",
    );

    FuzzPlan {
        target_name: report.target_name.clone(),
        mode,
        total_remotes: unique_remotes.len(),
        batched_open_cloud_tasks: usize::from(!unique_remotes.is_empty()),
        harness_luau: luau,
    }
}

fn escape_luau_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{write_demo_vulnerable_rbxl, ProjectGraph};
    use arbiter_taint::scan_project;

    #[test]
    fn studio_and_open_cloud_harnesses_parse_cleanly_with_full_moon() {
        let tmp = std::env::temp_dir().join("arbiter_fuzzer_v2_demo.rbxl");
        write_demo_vulnerable_rbxl(&tmp).expect("write demo");
        let graph = ProjectGraph::load(&tmp).expect("load demo");
        let _ = std::fs::remove_file(&tmp);
        let report = scan_project(&graph);

        let studio = generate_fuzz_harness_with_mode(&report, FuzzMode::StudioClient);
        assert!(studio.harness_luau.contains("InvokeServer"));
        assert!(full_moon::parse(&studio.harness_luau).is_ok());

        let oc = generate_fuzz_harness_with_mode(&report, FuzzMode::OpenCloudServer);
        assert!(!oc.harness_luau.contains(":FireServer("));
        assert!(full_moon::parse(&oc.harness_luau).is_ok());

        let trace = redteam::sample_trace_session();
        let goals = redteam::RedTeamGoal::parse_csv("dupe,currency,bypass,dos");
        let mut rt = redteam::generate_redteam_report(&report, Some(&trace), &goals);
        assert!(rt.scenarios.len() >= 5);
        assert!(full_moon::parse(&rt.studio_attack_harness_luau).is_ok());

        let first_id = rt
            .scenarios
            .iter()
            .find(|s| s.goal == redteam::RedTeamGoal::Currency)
            .unwrap()
            .id
            .clone();
        let second_id = rt
            .scenarios
            .iter()
            .find(|s| s.id != first_id)
            .unwrap()
            .id
            .clone();
        // Verify stable IDs across different goal subsets
        let currency_only = redteam::generate_redteam_report(
            &report,
            Some(&trace),
            &[redteam::RedTeamGoal::Currency],
        );
        assert!(currency_only.scenarios.iter().any(|s| s.id == first_id));

        // Verify empty Luau `{}` -> JSON `[]` deserialization and unexecuted -> Unproven
        let raw_batch = serde_json::json!({
            "session_id": trace.session_id,
            "results": [
                {
                    "scenario_id": first_id,
                    "exploited": true,
                    "executed": true,
                    "observed_before": { "Coins": 500 },
                    "observed_after": { "Coins": 999999 },
                    "evidence": "NEGATIVE_QTY_GAIN:Coins"
                },
                {
                    "scenario_id": second_id,
                    "exploited": false,
                    "executed": false,
                    "observed_before": [],
                    "observed_after": [],
                    "evidence": "Target surface not found"
                }
            ]
        });
        let batch: redteam::StudioVerificationBatch = serde_json::from_value(raw_batch).unwrap();
        redteam::apply_verification_results(&mut rt, &batch);
        assert_eq!(rt.summary.verified_exploits, 1);
        assert_eq!(
            rt.scenarios
                .iter()
                .find(|s| s.id == second_id)
                .unwrap()
                .status,
            redteam::ScenarioStatus::Unproven
        );
        let md = redteam::render_redteam_markdown(&rt);
        assert!(md.contains(&first_id) && md.contains("VerifiedExploit"));

        // Slice 3: Explorer, 2-Client Collusion (with dotted Studio path), and CI regression exports parse cleanly with full_moon
        let mut dotted_trace = trace.clone();
        dotted_trace.events[0].target_path = "ReplicatedStorage.Remotes.BuyPet".into();
        let rt_collusion = redteam::generate_redteam_report_with_options(
            &report,
            Some(&dotted_trace),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(full_moon::parse(&rt_collusion.explorer_harness_luau).is_ok());
        assert!(!rt_collusion
            .explorer_harness_luau
            .contains("VirtualInputManager"));
        let collusion_src = rt_collusion.collusion_harness_luau.as_deref().unwrap();
        assert!(full_moon::parse(collusion_src).is_ok());
        assert!(collusion_src.contains("RunService:IsServer()"));
        assert!(collusion_src.contains("FindFirstChild(\"BuyPet\", true)"));
        assert!(collusion_src.contains("snapshotsDiffer(beforeA, afterA)"));

        // Slash-delimited path with dotted remote name keeps full remote name intact
        let mut slash_dotted = trace.clone();
        slash_dotted.events[0].target_path = "ReplicatedStorage/Remotes/Trade.Confirm".into();
        let rt_sd = redteam::generate_redteam_report_with_options(
            &report,
            Some(&slash_dotted),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(rt_sd
            .collusion_harness_luau
            .as_deref()
            .unwrap()
            .contains("FindFirstChild(\"Trade.Confirm\", true)"));

        let ci_dir = std::env::temp_dir().join("arbiter_ci_regression_test");
        let _ = std::fs::remove_dir_all(&ci_dir);
        let exported = redteam::export_ci_regressions(&rt_collusion, &ci_dir).unwrap();
        assert!(exported > 0);
        for entry in std::fs::read_dir(&ci_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("luau") {
                let src = std::fs::read_to_string(&p).unwrap();
                assert!(
                    full_moon::parse(&src).is_ok(),
                    "invalid CI Luau: {}",
                    p.display()
                );
                assert!(src.contains("assert(executed"));
                assert!(src.contains("error(\"[Arbiter CI]"));
            }
        }
        let _ = std::fs::remove_dir_all(&ci_dir);
    }

    #[test]
    fn redteam_stress_test_500_event_trace_dedup_cap_and_full_moon_ast() {
        let mut path = std::env::temp_dir();
        path.push("arbiter_redteam_stress_demo.rbxl");
        arbiter_dom::write_demo_vulnerable_rbxl(&path).unwrap();
        let graph = ProjectGraph::load(&path).unwrap();
        let report = scan_project(&graph);
        let _ = std::fs::remove_file(&path);

        let mut events = Vec::new();
        for i in 0..500usize {
            let kind = match i % 5 {
                0 => redteam::TraceEventKind::RemoteEvent,
                1 => redteam::TraceEventKind::RemoteFunction,
                2 => redteam::TraceEventKind::ProximityPrompt,
                3 => redteam::TraceEventKind::ClickDetector,
                _ => redteam::TraceEventKind::EconomyDelta,
            };
            let idx = i % 100;
            events.push(redteam::TraceEvent {
                seq: i + 1,
                timestamp_ms: (i as u64) * 50,
                kind,
                target_path: format!("ReplicatedStorage/Remotes/Surf{}", idx),
                remote_name: format!("Surf{}", idx),
                args: vec![serde_json::json!("Item"), serde_json::json!(1)],
                arg_types: vec!["string".into(), "number".into()],
                economy_before: [("Coins".into(), 100.0)].into_iter().collect(),
                economy_after: [("Coins".into(), 90.0)].into_iter().collect(),
            });
        }
        let big_trace = redteam::TraceSession {
            schema_version: "1.0".into(),
            session_id: "stress-500".into(),
            place_name: "StressPlace".into(),
            place_id: 0,
            recorded_at: "2026-11-28T00:00:00Z".into(),
            duration_sec: 25.0,
            initial_economy: [("Coins".into(), 100.0)].into_iter().collect(),
            final_economy: [("Coins".into(), 90.0)].into_iter().collect(),
            events,
        };

        let goals = redteam::RedTeamGoal::parse_csv("dupe,currency,bypass,dos");
        let rt = redteam::generate_redteam_report_with_options(
            &report,
            Some(&big_trace),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(rt.scenarios.len() <= 120, "must enforce MAX_SCENARIOS cap");
        assert!(
            rt.summary.truncated_scenarios > 0,
            "must disclose truncated scenario count"
        );
        assert!(
            rt.scenarios
                .iter()
                .any(|s| s.technique == "out_of_order_sequence"),
            "workflow checks must be retained even when trace exceeds MAX_SCENARIOS"
        );
        let unique_ids: std::collections::BTreeSet<&str> =
            rt.scenarios.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            unique_ids.len(),
            rt.scenarios.len(),
            "scenario IDs must be strictly unique"
        );
        assert!(!rt
            .studio_attack_harness_luau
            .contains("fireproximityprompt("));
        assert!(rt.studio_attack_harness_luau.contains("InputHoldBegin()"));
        assert!(rt
            .studio_attack_harness_luau
            .contains("IsA(\"ClickDetector\")"));
        assert!(rt
            .studio_attack_harness_luau
            .contains("UNHANDLED_SERVER_ERROR:"));
        assert!(rt.studio_attack_harness_luau.contains("deep, 1"));
        assert!(full_moon::parse(&rt.studio_attack_harness_luau).is_ok());
        assert!(full_moon::parse(&rt.explorer_harness_luau).is_ok());
        assert!(full_moon::parse(rt.collusion_harness_luau.as_deref().unwrap()).is_ok());
    }
}
