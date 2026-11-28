use arbiter_adapters::AdapterKind;
use arbiter_taint::ScanReport;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Luau's `HttpService:JSONEncode({})` serializes an empty Lua table as JSON array `[]`.
/// Accept both JSON objects (`{"Coins": 500}`) and empty arrays (`[]`) for economy snapshots.
fn deserialize_economy_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Null => Ok(BTreeMap::new()),
        serde_json::Value::Array(arr) if arr.is_empty() => Ok(BTreeMap::new()),
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                if let Some(n) = v.as_f64() {
                    out.insert(k, n);
                }
            }
            Ok(out)
        }
        other => Err(serde::de::Error::custom(format!(
            "expected economy snapshot object or empty array, got {}",
            other
        ))),
    }
}

fn stable_scenario_id(goal: RedTeamGoal, technique: &str, entry_surface: &str, title: &str) -> String {
    // Deterministic 64-bit FNV-1a hash so scenario IDs stay stable across plan/goal changes
    let mut hash: u64 = 0xcbf29ce484222325;
    for part in [goal.as_str(), "|", technique, "|", entry_surface, "|", title] {
        for b in part.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    format!("RT-{:08X}", (hash as u32) ^ ((hash >> 32) as u32))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceEventKind {
    RemoteEvent,
    RemoteFunction,
    ProximityPrompt,
    ClickDetector,
    EconomyDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub seq: usize,
    #[serde(default)]
    pub timestamp_ms: u64,
    pub kind: TraceEventKind,
    pub target_path: String,
    pub remote_name: String,
    #[serde(default)]
    pub args: Vec<serde_json::Value>,
    #[serde(default)]
    pub arg_types: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub economy_before: BTreeMap<String, f64>,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub economy_after: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSession {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub session_id: String,
    #[serde(default)]
    pub place_name: String,
    #[serde(default)]
    pub place_id: u64,
    #[serde(default)]
    pub recorded_at: String,
    #[serde(default)]
    pub duration_sec: f64,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub initial_economy: BTreeMap<String, f64>,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub final_economy: BTreeMap<String, f64>,
    #[serde(default)]
    pub events: Vec<TraceEvent>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedTeamGoal {
    Dupe,
    Currency,
    Bypass,
    Dos,
}

impl RedTeamGoal {
    pub fn as_str(&self) -> &'static str {
        match self {
            RedTeamGoal::Dupe => "dupe",
            RedTeamGoal::Currency => "currency",
            RedTeamGoal::Bypass => "bypass",
            RedTeamGoal::Dos => "dos",
        }
    }

    pub fn parse_csv(csv: &str) -> Vec<RedTeamGoal> {
        let mut out = Vec::new();
        for tok in csv.split(',') {
            let g = match tok.trim().to_ascii_lowercase().as_str() {
                "dupe" | "duplication" => Some(RedTeamGoal::Dupe),
                "currency" | "economy" => Some(RedTeamGoal::Currency),
                "bypass" | "auth" | "progression" => Some(RedTeamGoal::Bypass),
                "dos" | "crash" => Some(RedTeamGoal::Dos),
                _ => None,
            };
            if let Some(goal) = g {
                if !out.contains(&goal) {
                    out.push(goal);
                }
            }
        }
        if out.is_empty() {
            vec![
                RedTeamGoal::Dupe,
                RedTeamGoal::Currency,
                RedTeamGoal::Bypass,
                RedTeamGoal::Dos,
            ]
        } else {
            out
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioStatus {
    VerifiedExploit,
    HighRiskCandidate,
    Blocked,
    Unproven,
    HarnessError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedTeamScenario {
    pub id: String,
    pub goal: RedTeamGoal,
    pub title: String,
    pub entry_surface: String,
    pub status: ScenarioStatus,
    pub technique: String,
    #[serde(default)]
    pub linked_rules: Vec<String>,
    #[serde(default)]
    pub kill_chain: Vec<String>,
    pub poc_luau: String,
    #[serde(default)]
    pub observed_before: BTreeMap<String, f64>,
    #[serde(default)]
    pub observed_after: Option<BTreeMap<String, f64>>,
    #[serde(default)]
    pub evidence: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedTeamSummary {
    pub total_scenarios: usize,
    pub verified_exploits: usize,
    pub high_risk_candidates: usize,
    pub blocked: usize,
    pub unproven: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedTeamReport {
    pub schema_version: String,
    pub target_name: String,
    pub trace_session_id: Option<String>,
    pub goals: Vec<RedTeamGoal>,
    pub summary: RedTeamSummary,
    pub scenarios: Vec<RedTeamScenario>,
    pub studio_attack_harness_luau: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioScenarioResult {
    pub scenario_id: String,
    pub exploited: bool,
    #[serde(default)]
    pub executed: Option<bool>,
    #[serde(default)]
    pub harness_error: bool,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub observed_before: BTreeMap<String, f64>,
    #[serde(default, deserialize_with = "deserialize_economy_map")]
    pub observed_after: BTreeMap<String, f64>,
    #[serde(default)]
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioVerificationBatch {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub results: Vec<StudioScenarioResult>,
}

fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn escape_luau(s: &str) -> String {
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

fn json_val_to_luau(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "nil".into(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => format!("\"{}\"", escape_luau(s)),
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(json_val_to_luau).collect();
            format!("{{ {} }}", items.join(", "))
        }
        serde_json::Value::Object(map) => {
            let entries: Vec<String> = map
                .iter()
                .map(|(k, val)| format!("[\"{}\"] = {}", escape_luau(k), json_val_to_luau(val)))
                .collect();
            format!("{{ {} }}", entries.join(", "))
        }
    }
}

fn format_mutated_args(args: &[serde_json::Value], mutate_idx: usize, luau_expr: &str) -> String {
    let mut parts = Vec::with_capacity(args.len().max(mutate_idx + 1));
    let total = args.len().max(mutate_idx + 1);
    for i in 0..total {
        if i == mutate_idx {
            parts.push(luau_expr.to_string());
        } else if let Some(v) = args.get(i) {
            parts.push(json_val_to_luau(v));
        } else {
            parts.push("nil".into());
        }
    }
    parts.join(", ")
}

fn find_linked_rules(report: &ScanReport, remote_name: &str, rule_filter: &[&str]) -> Vec<String> {
    let low = remote_name.to_ascii_lowercase();
    let mut ids = BTreeSet::new();
    for f in &report.findings {
        let rule_ok = rule_filter.is_empty() || rule_filter.iter().any(|r| *r == f.rule_id);
        if !rule_ok {
            continue;
        }
        if f.roblox_path.to_ascii_lowercase().contains(&low)
            || f.code_excerpt.to_ascii_lowercase().contains(&low)
            || report
                .remotes
                .iter()
                .any(|r| r.name.eq_ignore_ascii_case(remote_name) && r.source_path == f.roblox_path)
        {
            ids.insert(f.rule_id.clone());
        }
    }
    ids.into_iter().collect()
}

pub fn generate_redteam_report(
    report: &ScanReport,
    trace: Option<&TraceSession>,
    goals: &[RedTeamGoal],
) -> RedTeamReport {
    let active_goals: Vec<RedTeamGoal> = if goals.is_empty() {
        vec![
            RedTeamGoal::Dupe,
            RedTeamGoal::Currency,
            RedTeamGoal::Bypass,
            RedTeamGoal::Dos,
        ]
    } else {
        goals.to_vec()
    };

    let mut scenarios: Vec<RedTeamScenario> = Vec::new();
    let mut covered_remotes: BTreeSet<String> = BTreeSet::new();
    let mut expected_deltas: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();

    let mut push_scenario = |goal: RedTeamGoal,
                             title: String,
                             entry_surface: String,
                             technique: &str,
                             linked_rules: Vec<String>,
                             kill_chain: Vec<String>,
                             poc_luau: String,
                             observed_before: BTreeMap<String, f64>,
                             remediation: String| -> Option<String> {
        if !active_goals.contains(&goal) {
            return None;
        }
        let status = if !linked_rules.is_empty() {
            ScenarioStatus::HighRiskCandidate
        } else {
            ScenarioStatus::Unproven
        };
        let id = stable_scenario_id(goal, technique, &entry_surface, &title);
        scenarios.push(RedTeamScenario {
            id: id.clone(),
            goal,
            title,
            entry_surface,
            status,
            technique: technique.to_string(),
            linked_rules,
            kill_chain,
            poc_luau,
            observed_before,
            observed_after: None,
            evidence: None,
            remediation,
        });
        Some(id)
    };

    if let Some(session) = trace {
        let mut seen_events = BTreeSet::new();
        for ev in &session.events {
            if matches!(ev.kind, TraceEventKind::EconomyDelta) {
                continue;
            }
            let key = (ev.remote_name.clone(), format!("{:?}", ev.kind));
            if !seen_events.insert(key) {
                continue;
            }
            covered_remotes.insert(ev.remote_name.to_ascii_lowercase());
            let call_method = if ev.kind == TraceEventKind::RemoteFunction {
                "InvokeServer"
            } else {
                "FireServer"
            };
            let esc_remote = escape_luau(&ev.remote_name);

            if matches!(
                ev.kind,
                TraceEventKind::ProximityPrompt | TraceEventKind::ClickDetector
            ) {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-004", "ARB-009"]);
                let poc = format!(
                    "local target = workspace:FindFirstChild(\"{esc_remote}\", true)\n\
                     if target and target:IsA(\"ProximityPrompt\") then\n\
                         executed = true\n\
                         -- Simulate triggering from out-of-range position\n\
                         fireproximityprompt(target)\n\
                     end"
                );
                push_scenario(
                    RedTeamGoal::Bypass,
                    format!("Out-of-range interaction bypass on {}", ev.remote_name),
                    ev.target_path.clone(),
                    "distance_authority_bypass",
                    linked,
                    vec![
                        format!("Phase 1 player interacted with {}", ev.target_path),
                        "Replay prompt/click trigger without server-side Magnitude or line-of-sight check".into(),
                        "Assert server rejects trigger when character > MaxActivationDistance + 8 studs".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Verify server-side (hrp.Position - promptPart.Position).Magnitude <= prompt.MaxActivationDistance + 8 before granting rewards.".into(),
                );
                continue;
            }

            // 1. Numeric arg -> Currency / NaN / Negative replay
            if let Some(num_idx) = ev
                .args
                .iter()
                .position(|a| a.is_number())
                .or_else(|| ev.arg_types.iter().position(|t| t == "number"))
            {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-001", "ARB-012"]);
                let nan_args = format_mutated_args(&ev.args, num_idx, "0/0");
                let neg_args = format_mutated_args(&ev.args, num_idx, "-1000000");
                let poc = format!(
                    "local remote = ReplicatedStorage:FindFirstChild(\"{esc_remote}\", true)\n\
                     if remote then\n\
                         executed = true\n\
                         pcall(function() remote:{call_method}({nan_args}) end)\n\
                         task.wait(0.05)\n\
                         pcall(function() remote:{call_method}({neg_args}) end)\n\
                     end"
                );
                push_scenario(
                    RedTeamGoal::Currency,
                    format!(
                        "NaN & negative quantity replay on {} (arg #{})",
                        ev.remote_name,
                        num_idx + 1
                    ),
                    ev.target_path.clone(),
                    "payload_tampering",
                    linked,
                    vec![
                        format!(
                            "Phase 1 observed legitimate call {}({})",
                            ev.remote_name,
                            ev.args
                                .iter()
                                .map(json_val_to_luau)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        format!("Mutate arg #{} to 0/0 (NaN) and -1000000 while keeping sibling args valid", num_idx + 1),
                        "Assert leaderstats/currency neither turns NaN nor increases on negative purchase".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Guard numeric client args with typeof(x) == \"number\" and x == x and x > 0 and x <= MAX and math.floor(x) == x.".into(),
                );
            }

            // 2. Heartbeat burst dupe replay (5x concurrent in same frame)
            {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-003", "ARB-018", "ARB-014"]);
                let orig_args = ev
                    .args
                    .iter()
                    .map(json_val_to_luau)
                    .collect::<Vec<_>>()
                    .join(", ");
                let poc = format!(
                    "local remote = ReplicatedStorage:FindFirstChild(\"{esc_remote}\", true)\n\
                     if remote then\n\
                         executed = true\n\
                         for _ = 1, 5 do\n\
                             task.spawn(function()\n\
                                 pcall(function() remote:{call_method}({orig_args}) end)\n\
                             end)\n\
                         end\n\
                     end"
                );
                let mut single_delta = BTreeMap::new();
                for (stat, after_v) in &ev.economy_after {
                    if let Some(before_v) = ev.economy_before.get(stat) {
                        single_delta.insert(stat.clone(), after_v - before_v);
                    }
                }
                if let Some(sc_id) = push_scenario(
                    RedTeamGoal::Dupe,
                    format!("5x same-frame Heartbeat race replay on {}", ev.remote_name),
                    ev.target_path.clone(),
                    "heartbeat_race_burst",
                    linked,
                    vec![
                        format!("Phase 1 observed legitimate state-mutating call on {}", ev.remote_name),
                        "Fire 5 concurrent task.spawn replays in a single Heartbeat before any async yield finishes".into(),
                        "Assert per-player in-flight lock / cooldown blocks duplicate grants or double-spend".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Acquire a synchronous per-player in-flight lock before any yield, and re-verify player.Parent / Profile:IsActive() after yields.".into(),
                ) {
                    expected_deltas.insert(sc_id, single_delta);
                }
            }

            // 3. String arg -> Invalid UTF-8 DataStore rollback dupe
            if let Some(str_idx) = ev
                .args
                .iter()
                .position(|a| a.is_string())
                .or_else(|| ev.arg_types.iter().position(|t| t == "string"))
            {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-002", "ARB-015"]);
                let utf8_args = format_mutated_args(&ev.args, str_idx, "\"\\255\\254ArbiterDup\"");
                let poc = format!(
                    "local remote = ReplicatedStorage:FindFirstChild(\"{esc_remote}\", true)\n\
                     if remote then\n\
                         executed = true\n\
                         pcall(function() remote:{call_method}({utf8_args}) end)\n\
                     end"
                );
                push_scenario(
                    RedTeamGoal::Dupe,
                    format!(
                        "Invalid UTF-8 rollback poisoning on {} (arg #{})",
                        ev.remote_name,
                        str_idx + 1
                    ),
                    ev.target_path.clone(),
                    "utf8_rollback_poisoning",
                    linked,
                    vec![
                        format!("Phase 1 observed string arg #{} on {}", str_idx + 1, ev.remote_name),
                        "Inject invalid UTF-8 bytes (0xFF 0xFE) to force DataStore:SetAsync rejection on leave".into(),
                        "Assert server rejects invalid UTF-8 before storing in player profile".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Validate typeof(str) == \"string\" and utf8.len(str) ~= nil and #str <= MAX_LEN before persisting.".into(),
                );
            }

            // 4. DoS / Oversized / Truncated buffer payload
            {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-011", "ARB-007"]);
                let dos_args = format_mutated_args(&ev.args, 0, "string.rep(\"A\", 65536)");
                let buf_args = format_mutated_args(&ev.args, 0, "buffer.create(1)");
                let poc = format!(
                    "local remote = ReplicatedStorage:FindFirstChild(\"{esc_remote}\", true)\n\
                     if remote then\n\
                         executed = true\n\
                         pcall(function() remote:{call_method}({dos_args}) end)\n\
                         pcall(function() remote:{call_method}({buf_args}) end)\n\
                     end"
                );
                push_scenario(
                    RedTeamGoal::Dos,
                    format!("Oversized 64KB string & 1-byte buffer DoS on {}", ev.remote_name),
                    ev.target_path.clone(),
                    "oversized_and_truncated_payload",
                    linked,
                    vec![
                        format!("Phase 1 observed active remote {}", ev.remote_name),
                        "Send 64KB string and truncated 1-byte buffer to test OOB reads and server throttling".into(),
                        "Assert server rejects oversized/malformed payloads without unhandled errors".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Enforce strict typeof() checks, string length caps, and buffer.len(buf) >= expectedBytes before reading.".into(),
                );
            }
        }

        // 5. Out-of-order multi-step sequence bypass when 2+ remotes were observed
        let remote_events: Vec<&TraceEvent> = session
            .events
            .iter()
            .filter(|e| matches!(e.kind, TraceEventKind::RemoteEvent | TraceEventKind::RemoteFunction))
            .collect();
        if remote_events.len() >= 2 {
            let first = remote_events[0];
            let last = remote_events[remote_events.len() - 1];
            if first.remote_name != last.remote_name {
                let esc_last = escape_luau(&last.remote_name);
                let call_method = if last.kind == TraceEventKind::RemoteFunction {
                    "InvokeServer"
                } else {
                    "FireServer"
                };
                let last_args = last
                    .args
                    .iter()
                    .map(json_val_to_luau)
                    .collect::<Vec<_>>()
                    .join(", ");
                let poc = format!(
                    "local remote = ReplicatedStorage:FindFirstChild(\"{esc_last}\", true)\n\
                     if remote then\n\
                         executed = true\n\
                         -- Skip prerequisite `{}` and invoke final step directly\n\
                         pcall(function() remote:{call_method}({last_args}) end)\n\
                     end",
                    sanitize_comment(&first.remote_name)
                );
                let linked = find_linked_rules(report, &last.remote_name, &[]);
                push_scenario(
                    RedTeamGoal::Bypass,
                    format!(
                        "Out-of-order workflow bypass: invoke {} without {}",
                        last.remote_name, first.remote_name
                    ),
                    last.target_path.clone(),
                    "out_of_order_sequence",
                    linked,
                    vec![
                        format!("Phase 1 observed normal sequence: {} -> {}", first.remote_name, last.remote_name),
                        format!("Skip {} entirely and invoke {} directly with captured final args", first.remote_name, last.remote_name),
                        "Assert server state machine rejects out-of-order transition".into(),
                    ],
                    poc,
                    last.economy_before.clone(),
                    "Maintain an explicit server-side session state machine and reject terminal remote calls unless prerequisite steps completed on the server.".into(),
                );
            }
        }
    }

    // Fallback / supplemental scenarios from Arbiter's static Coverage Ledger for unexercised remotes
    for r in &report.remotes {
        if covered_remotes.contains(&r.name.to_ascii_lowercase()) {
            continue;
        }
        if matches!(r.adapter, AdapterKind::ProximityPrompt | AdapterKind::ClickDetector) {
            continue;
        }
        covered_remotes.insert(r.name.to_ascii_lowercase());
        let esc = escape_luau(&r.name);
        let call_method = if r.adapter == AdapterKind::RawRemoteFunction {
            "InvokeServer"
        } else {
            "FireServer"
        };
        let linked = find_linked_rules(report, &r.name, &[]);
        let poc = format!(
            "local remote = ReplicatedStorage:FindFirstChild(\"{esc}\", true)\n\
             if remote then\n\
                 executed = true\n\
                 pcall(function() remote:{call_method}(\"ArbiterRedTeam\", 0/0, -1000000) end)\n\
                 pcall(function() remote:{call_method}(\"\\255\\254ArbiterDup\", buffer.create(1)) end)\n\
             end"
        );
        push_scenario(
            RedTeamGoal::Currency,
            format!("Unexercised surface probe on {} ({:?})", r.name, r.adapter),
            r.source_path.clone(),
            "ledger_surface_probe",
            linked,
            vec![
                format!("Discovered unexercised surface {} via Coverage Ledger ({:?})", r.name, r.adapter),
                "Probe directly with NaN, negative quantity, invalid UTF-8, and 1-byte buffer".into(),
                "Assert no economy corruption or unhandled server errors".into(),
            ],
            poc,
            BTreeMap::new(),
            "Apply Arbiter's fixed remote guard order (rate limit -> typeof -> finite/bounds -> utf8.len -> ownership -> mutation).".into(),
        );
    }

    let summary = compute_summary(&scenarios);
    let harness = build_studio_attack_harness(
        &report.target_name,
        trace.map(|t| t.session_id.as_str()).unwrap_or("ledger-only"),
        &scenarios,
        &expected_deltas,
    );

    RedTeamReport {
        schema_version: "1.0".into(),
        target_name: report.target_name.clone(),
        trace_session_id: trace.map(|t| t.session_id.clone()),
        goals: active_goals,
        summary,
        scenarios,
        studio_attack_harness_luau: harness,
    }
}

fn compute_summary(scenarios: &[RedTeamScenario]) -> RedTeamSummary {
    let mut s = RedTeamSummary {
        total_scenarios: scenarios.len(),
        ..Default::default()
    };
    for sc in scenarios {
        match sc.status {
            ScenarioStatus::VerifiedExploit => s.verified_exploits += 1,
            ScenarioStatus::HighRiskCandidate => s.high_risk_candidates += 1,
            ScenarioStatus::Blocked => s.blocked += 1,
            ScenarioStatus::Unproven | ScenarioStatus::HarnessError => s.unproven += 1,
        }
    }
    s
}

pub fn apply_verification_results(report: &mut RedTeamReport, batch: &StudioVerificationBatch) {
    for res in &batch.results {
        if let Some(sc) = report.scenarios.iter_mut().find(|s| s.id == res.scenario_id) {
            if !res.observed_before.is_empty() {
                sc.observed_before = res.observed_before.clone();
            }
            if !res.observed_after.is_empty() {
                sc.observed_after = Some(res.observed_after.clone());
            }
            if !res.evidence.is_empty() {
                sc.evidence = Some(res.evidence.clone());
            }
            sc.status = if res.harness_error {
                ScenarioStatus::HarnessError
            } else if res.executed == Some(false) {
                ScenarioStatus::Unproven
            } else if res.exploited {
                ScenarioStatus::VerifiedExploit
            } else {
                ScenarioStatus::Blocked
            };
        }
    }
    report.summary = compute_summary(&report.scenarios);
}

fn build_studio_attack_harness(
    target_name: &str,
    session_id: &str,
    scenarios: &[RedTeamScenario],
    expected_deltas: &BTreeMap<String, BTreeMap<String, f64>>,
) -> String {
    let safe_target = sanitize_comment(target_name);
    let safe_session = escape_luau(session_id);
    let mut luau = format!(
        "-- Arbiter Red-Team Phase-2 Studio Attack Harness\n\
         -- Target: {safe_target} | Scenarios: {count}\n\
         -- Strictly loopback 127.0.0.1:49122 (local Studio Play Solo / Local Server only)\n\n\
         local ARBITER_NONCE = \"__ARBITER_NONCE__\"\n\
         local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\
         local HttpService = game:GetService(\"HttpService\")\n\
         local Players = game:GetService(\"Players\")\n\
         local RunService = game:GetService(\"RunService\")\n\n\
         if not RunService:IsStudio() then\n\
             error(\"[Arbiter RedTeam] Refusing to run outside Roblox Studio sandbox!\")\n\
         end\n\n\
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
         local function detectExploit(technique, beforeSnap, afterSnap, expectedDelta)\n\
             for stat, afterVal in pairs(afterSnap) do\n\
                 local beforeVal = beforeSnap[stat]\n\
                 if afterVal ~= afterVal or math.abs(afterVal) == math.huge then\n\
                     return true, \"ECONOMY_NAN_OR_INF:\" .. stat\n\
                 elseif typeof(beforeVal) == \"number\" and technique == \"payload_tampering\" and afterVal > beforeVal then\n\
                     return true, \"NEGATIVE_QTY_GAIN:\" .. stat\n\
                 elseif typeof(beforeVal) == \"number\" and technique == \"heartbeat_race_burst\" then\n\
                     local delta = afterVal - beforeVal\n\
                     local expected = expectedDelta and expectedDelta[stat] or nil\n\
                     if typeof(expected) == \"number\" and expected > 0 and delta > expected * 1.5 then\n\
                         return true, \"BURST_DUPE:\" .. stat .. \"=\" .. tostring(delta) .. \" (expected <= \" .. tostring(expected) .. \")\"\n\
                     elseif typeof(expected) == \"number\" and expected < 0 and delta > 0 then\n\
                         return true, \"BURST_INVERTED_SPEND:\" .. stat .. \"=\" .. tostring(delta)\n\
                     end\n\
                 end\n\
             end\n\
             return false, \"Blocked or no economy invariant violated\"\n\
         end\n\n\
         local batch = {{ session_id = \"{safe_session}\", results = {{}} }}\n\n",
        count = scenarios.len(),
    );

    for sc in scenarios {
        let esc_id = escape_luau(&sc.id);
        let esc_tech = escape_luau(&sc.technique);
        let delta_lua = match expected_deltas.get(&sc.id) {
            Some(map) if !map.is_empty() => {
                let entries: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("[\"{}\"] = {}", escape_luau(k), v))
                    .collect();
                format!("{{ {} }}", entries.join(", "))
            }
            _ => "nil".to_string(),
        };
        let indented_poc: String = sc
            .poc_luau
            .lines()
            .map(|l| format!("        {}", l))
            .collect::<Vec<_>>()
            .join("\n");
        luau.push_str(&format!(
            "do\n\
                 local beforeSnap = snapshotEconomy()\n\
                 local executed = false\n\
                 local ok, err = pcall(function()\n\
             {indented_poc}\n\
                 end)\n\
                 task.wait(0.15)\n\
                 local afterSnap = snapshotEconomy()\n\
                 local exploited, evidence = false, \"Target surface not found in DataModel (unexecuted)\"\n\
                 if executed then\n\
                     exploited, evidence = detectExploit(\"{esc_tech}\", beforeSnap, afterSnap, {delta_lua})\n\
                 end\n\
                 if not ok then\n\
                     evidence = \"Harness error: \" .. tostring(err)\n\
                 end\n\
                 table.insert(batch.results, {{\n\
                     scenario_id = \"{esc_id}\",\n\
                     exploited = exploited,\n\
                     executed = executed,\n\
                     harness_error = not ok,\n\
                     observed_before = beforeSnap,\n\
                     observed_after = afterSnap,\n\
                     evidence = evidence,\n\
                 }})\n\
             end\n\n"
        ));
    }

    luau.push_str(
        "local okJson, payload = pcall(function() return HttpService:JSONEncode(batch) end)\n\
         if okJson then\n\
             print(\"[Arbiter RedTeam:\" .. ARBITER_NONCE .. \"] RESULTS_JSON=\" .. payload)\n\
         end\n",
    );
    luau
}

pub fn render_redteam_markdown(report: &RedTeamReport) -> String {
    let mut md = format!(
        "# Arbiter Red-Team Field Report — {}\n\n\
         - **Trace Session:** `{}`\n\
         - **Goals:** `{}`\n\
         - **Total Scenarios:** {} | **Verified Exploits:** {} | **High-Risk Candidates:** {} | **Blocked:** {} | **Unproven:** {}\n\n\
         | ID | Goal | Status | Surface | Technique | Linked Rules |\n\
         | --- | --- | --- | --- | --- | --- |\n",
        report.target_name,
        report.trace_session_id.as_deref().unwrap_or("none (Coverage Ledger only)"),
        report
            .goals
            .iter()
            .map(|g| g.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        report.summary.total_scenarios,
        report.summary.verified_exploits,
        report.summary.high_risk_candidates,
        report.summary.blocked,
        report.summary.unproven,
    );

    for sc in &report.scenarios {
        let rules = if sc.linked_rules.is_empty() {
            "-".to_string()
        } else {
            sc.linked_rules.join(", ")
        };
        md.push_str(&format!(
            "| `{}` | `{}` | `{:?}` | `{}` | `{}` | {} |\n",
            sc.id, sc.goal.as_str(), sc.status, sc.entry_surface, sc.technique, rules
        ));
    }

    md.push_str("\n## Scenario Details\n\n");
    for sc in &report.scenarios {
        md.push_str(&format!(
            "### {} — {} (`{:?}`)\n\
             - **Objective:** `{}` | **Entry Surface:** `{}`\n",
            sc.id,
            sc.title,
            sc.status,
            sc.goal.as_str(),
            sc.entry_surface
        ));
        if let Some(ev) = &sc.evidence {
            md.push_str(&format!("- **Observed Evidence:** {}\n", ev));
        }
        if !sc.observed_before.is_empty() {
            md.push_str(&format!(
                "- **State Before:** `{}`\n",
                serde_json::to_string(&sc.observed_before).unwrap_or_default()
            ));
        }
        if let Some(after) = &sc.observed_after {
            md.push_str(&format!(
                "- **State After:** `{}`\n",
                serde_json::to_string(after).unwrap_or_default()
            ));
        }
        md.push_str("- **Kill Chain:**\n");
        for (idx, step) in sc.kill_chain.iter().enumerate() {
            md.push_str(&format!("  {}. {}\n", idx + 1, step));
        }
        md.push_str(&format!(
            "- **Remediation:** {}\n\n```luau\n{}\n```\n\n",
            sc.remediation, sc.poc_luau
        ));
    }
    md
}

pub fn sample_trace_session() -> TraceSession {
    let mut before_buy = BTreeMap::new();
    before_buy.insert("Coins".into(), 500.0);
    let mut after_buy = BTreeMap::new();
    after_buy.insert("Coins".into(), 350.0);

    TraceSession {
        schema_version: "1.0".into(),
        session_id: "trace-demo-petplaza".into(),
        place_name: "PetPlaza_Demo.rbxl".into(),
        place_id: 0,
        recorded_at: "2026-11-28T04:30:00Z".into(),
        duration_sec: 18.5,
        initial_economy: before_buy.clone(),
        final_economy: after_buy.clone(),
        events: vec![
            TraceEvent {
                seq: 1,
                timestamp_ms: 1200,
                kind: TraceEventKind::RemoteEvent,
                target_path: "ReplicatedStorage/Remotes/BuyPet".into(),
                remote_name: "BuyPet".into(),
                args: vec![serde_json::json!("DragonEgg"), serde_json::json!(1)],
                arg_types: vec!["string".into(), "number".into()],
                economy_before: before_buy,
                economy_after: after_buy.clone(),
            },
            TraceEvent {
                seq: 2,
                timestamp_ms: 4800,
                kind: TraceEventKind::RemoteEvent,
                target_path: "ReplicatedStorage/Remotes/RenamePet".into(),
                remote_name: "RenamePet".into(),
                args: vec![serde_json::json!("Sparky")],
                arg_types: vec!["string".into()],
                economy_before: after_buy.clone(),
                economy_after: after_buy,
            },
        ],
    }
}
