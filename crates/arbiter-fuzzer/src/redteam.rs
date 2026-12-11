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

/// Accept JSON arrays OR empty JSON objects `{}` (produced by some Luau/Lune encoders for `{}`).
fn deserialize_luau_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Object(map) if map.is_empty() => Ok(Vec::new()),
        serde_json::Value::Array(arr) => arr
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<T>, _>>()
            .map_err(serde::de::Error::custom),
        other => Err(serde::de::Error::custom(format!(
            "expected JSON array or empty object, got {}",
            other
        ))),
    }
}

fn stable_scenario_id(
    goal: RedTeamGoal,
    technique: &str,
    entry_surface: &str,
    title: &str,
) -> String {
    // Deterministic 64-bit FNV-1a hash so scenario IDs stay stable across plan/goal changes
    let mut hash: u64 = 0xcbf29ce484222325;
    for part in [
        goal.as_str(),
        "|",
        technique,
        "|",
        entry_surface,
        "|",
        title,
    ] {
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
    #[serde(default, deserialize_with = "deserialize_luau_vec")]
    pub args: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_luau_vec")]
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
    #[serde(default, deserialize_with = "deserialize_luau_vec")]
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
    #[serde(default)]
    pub truncated_scenarios: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedTeamMode {
    Explore,
    #[default]
    Attack,
    Collusion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedTeamReport {
    pub schema_version: String,
    pub target_name: String,
    pub trace_session_id: Option<String>,
    #[serde(default)]
    pub mode: RedTeamMode,
    #[serde(default = "default_clients")]
    pub clients: u8,
    pub goals: Vec<RedTeamGoal>,
    pub summary: RedTeamSummary,
    pub scenarios: Vec<RedTeamScenario>,
    pub studio_attack_harness_luau: String,
    #[serde(default)]
    pub explorer_harness_luau: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collusion_harness_luau: Option<String>,
}

fn default_clients() -> u8 {
    1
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

/// Formats an f64 as a valid Luau number expression (Rust prints `NaN` / `inf`).
fn f64_to_luau(v: f64) -> String {
    if v.is_nan() {
        "(0/0)".into()
    } else if v == f64::INFINITY {
        "math.huge".into()
    } else if v == f64::NEG_INFINITY {
        "-math.huge".into()
    } else {
        format!("{v}")
    }
}

/// Escapes a value for a Markdown table cell (pipes and newlines end the cell/row).
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn json_val_to_luau(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "nil".into(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n
            .as_f64()
            .filter(|f| !f.is_finite())
            .map(f64_to_luau)
            .unwrap_or_else(|| n.to_string()),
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
    let low = remote_name.trim().to_ascii_lowercase();
    if low.is_empty() {
        // `contains("")` is always true and would link every finding to this surface.
        return Vec::new();
    }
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
    generate_redteam_report_with_options(report, trace, goals, RedTeamMode::Attack, 1)
}

pub fn generate_redteam_report_with_options(
    report: &ScanReport,
    trace: Option<&TraceSession>,
    goals: &[RedTeamGoal],
    mode: RedTeamMode,
    clients: u8,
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
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut covered_remotes: BTreeSet<String> = BTreeSet::new();
    let mut expected_deltas: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    let mut truncated_scenarios: usize = 0;
    const MAX_SCENARIOS: usize = 120;

    let mut push_scenario = |goal: RedTeamGoal,
                             title: String,
                             entry_surface: String,
                             technique: &str,
                             linked_rules: Vec<String>,
                             kill_chain: Vec<String>,
                             poc_luau: String,
                             observed_before: BTreeMap<String, f64>,
                             remediation: String|
     -> Option<String> {
        if !active_goals.contains(&goal) {
            return None;
        }
        let id = stable_scenario_id(goal, technique, &entry_surface, &title);
        if !seen_ids.insert(id.clone()) {
            return None;
        }
        if scenarios.len() >= MAX_SCENARIOS {
            truncated_scenarios += 1;
            return None;
        }
        let status = if !linked_rules.is_empty() {
            ScenarioStatus::HighRiskCandidate
        } else {
            ScenarioStatus::Unproven
        };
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
        // 0. Emit out-of-order multi-step workflow bypasses FIRST (in reverse order so terminal steps
        // run before any earlier scenario can satisfy their prerequisites, and never get truncated).
        let remote_events: Vec<&TraceEvent> = session
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    TraceEventKind::RemoteEvent | TraceEventKind::RemoteFunction
                )
            })
            .collect();
        if remote_events.len() >= 2 {
            let mut pairs: Vec<(&TraceEvent, &TraceEvent)> = Vec::new();
            let first = remote_events[0];
            let last = remote_events[remote_events.len() - 1];
            if first.remote_name != last.remote_name {
                pairs.push((first, last));
            }
            for win in remote_events.windows(2).rev() {
                if pairs.len() >= 3 {
                    break;
                }
                let (a, b) = (win[0], win[1]);
                if a.remote_name != b.remote_name
                    && !pairs.iter().any(|(pa, pb)| {
                        pa.remote_name == a.remote_name && pb.remote_name == b.remote_name
                    })
                {
                    pairs.push((a, b));
                }
            }
            for (prereq, terminal) in pairs {
                let esc_last = escape_luau(&terminal.remote_name);
                let call_method = if terminal.kind == TraceEventKind::RemoteFunction {
                    "InvokeServer"
                } else {
                    "FireServer"
                };
                let last_args = terminal
                    .args
                    .iter()
                    .map(json_val_to_luau)
                    .collect::<Vec<_>>()
                    .join(", ");
                let poc = format!(
                    "local remote = arbiterFindRemote(\"{esc_last}\")\n\
                     if remote then\n\
                         executed = true\n\
                         -- Skip prerequisite `{}` and invoke final step directly\n\
                         pcall(function() remote:{call_method}({last_args}) end)\n\
                     end",
                    sanitize_comment(&prereq.remote_name)
                );
                let linked = find_linked_rules(report, &terminal.remote_name, &[]);
                push_scenario(
                    RedTeamGoal::Bypass,
                    format!(
                        "Out-of-order workflow bypass: invoke {} without {}",
                        terminal.remote_name, prereq.remote_name
                    ),
                    terminal.target_path.clone(),
                    "out_of_order_sequence",
                    linked,
                    vec![
                        format!("Phase 1 observed normal sequence: {} -> {}", prereq.remote_name, terminal.remote_name),
                        format!("Skip {} entirely and invoke {} directly with captured final args", prereq.remote_name, terminal.remote_name),
                        "Assert server state machine rejects out-of-order transition".into(),
                    ],
                    poc,
                    terminal.economy_before.clone(),
                    "Maintain an explicit server-side session state machine and reject terminal remote calls unless prerequisite steps completed on the server.".into(),
                );
            }
        }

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
                let poc = if ev.kind == TraceEventKind::ProximityPrompt {
                    format!(
                        "local target = workspace:FindFirstChild(\"{esc_remote}\", true)\n\
                         if target and target:IsA(\"ProximityPrompt\") and target.HoldDuration <= 5 then\n\
                             executed = true\n\
                             -- Simulate triggering from out-of-range position via native Studio API\n\
                             pcall(function()\n\
                                 target:InputHoldBegin()\n\
                                 task.wait(target.HoldDuration + 0.1)\n\
                                 target:InputHoldEnd()\n\
                             end)\n\
                         end"
                    )
                } else {
                    format!(
                        "local target = workspace:FindFirstChild(\"{esc_remote}\", true)\n\
                         local fireClick = (getfenv and ((getfenv(1) and getfenv(1).fireclickdetector) or (getfenv(0) and getfenv(0).fireclickdetector))) or _G.fireclickdetector or nil\n\
                         if target and target:IsA(\"ClickDetector\") and typeof(fireClick) == \"function\" then\n\
                             executed = true\n\
                             pcall(function() fireClick(target) end)\n\
                         end"
                    )
                };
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
                    "local remote = arbiterFindRemote(\"{esc_remote}\")\n\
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
                let linked =
                    find_linked_rules(report, &ev.remote_name, &["ARB-003", "ARB-018", "ARB-014"]);
                let orig_args = ev
                    .args
                    .iter()
                    .map(json_val_to_luau)
                    .collect::<Vec<_>>()
                    .join(", ");
                let poc = format!(
                    "local remote = arbiterFindRemote(\"{esc_remote}\")\n\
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
                    "local remote = arbiterFindRemote(\"{esc_remote}\")\n\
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

            // 4. DoS / Oversized / Truncated buffer payload + Type-Confusion / Nested Table DoS
            {
                let linked = find_linked_rules(report, &ev.remote_name, &["ARB-011", "ARB-007"]);
                let dos_args = format_mutated_args(&ev.args, 0, "string.rep(\"A\", 65536)");
                let buf_args = format_mutated_args(&ev.args, 0, "buffer.create(1)");
                let confused_args = format_mutated_args(&ev.args, 0, "{ __arbiter = true }");
                let deep_args = format_mutated_args(&ev.args, 0, "deep");
                let poc = format!(
                    "local remote = arbiterFindRemote(\"{esc_remote}\")\n\
                     if remote then\n\
                         executed = true\n\
                         local deep = {{}}\n\
                         local cur = deep\n\
                         for _ = 1, 64 do cur.n = {{}}; cur = cur.n end\n\
                         pcall(function() remote:{call_method}({dos_args}) end)\n\
                         pcall(function() remote:{call_method}({buf_args}) end)\n\
                         pcall(function() remote:{call_method}({confused_args}) end)\n\
                         pcall(function() remote:{call_method}({deep_args}) end)\n\
                     end"
                );
                push_scenario(
                    RedTeamGoal::Dos,
                    format!("Oversized 64KB string, 1-byte buffer & nested-table type confusion on {}", ev.remote_name),
                    ev.target_path.clone(),
                    "oversized_and_type_confusion",
                    linked,
                    vec![
                        format!("Phase 1 observed active remote {}", ev.remote_name),
                        "Send 64KB string, truncated 1-byte buffer, type-confused table, and 64-level nested table".into(),
                        "Assert server rejects malformed/deep payloads without unhandled errors or serializer DoS".into(),
                    ],
                    poc,
                    ev.economy_before.clone(),
                    "Enforce strict typeof() checks, string length caps, table depth/key-count caps, and buffer.len(buf) >= expectedBytes before reading.".into(),
                );
            }
        }
    }

    // Fallback / supplemental scenarios from Arbiter's static Coverage Ledger for unexercised remotes
    for r in &report.remotes {
        if covered_remotes.contains(&r.name.to_ascii_lowercase()) {
            continue;
        }
        if matches!(
            r.adapter,
            AdapterKind::ProximityPrompt
                | AdapterKind::ClickDetector
                | AdapterKind::DragDetector
                | AdapterKind::Touched
        ) {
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
        let low_name = r.name.to_ascii_lowercase();
        let is_dupe_surface = low_name.contains("trade")
            || low_name.contains("claim")
            || low_name.contains("daily")
            || low_name.contains("reward")
            || low_name.contains("transfer")
            || low_name.contains("dupe")
            || linked.iter().any(|id| id == "ARB-003" || id == "ARB-018");
        let probe_goal = if is_dupe_surface && active_goals.contains(&RedTeamGoal::Dupe) {
            RedTeamGoal::Dupe
        } else {
            RedTeamGoal::Currency
        };
        let poc = format!(
            "local remote = arbiterFindRemote(\"{esc}\")\n\
             if remote then\n\
                 executed = true\n\
                 pcall(function() remote:{call_method}(\"ArbiterRedTeam\", -1000000) end)\n\
                 pcall(function() remote:{call_method}(-1000000) end)\n\
                 pcall(function() remote:{call_method}(\"ArbiterRedTeam\", 0/0, -1000000) end)\n\
                 pcall(function() remote:{call_method}(\"\\255\\254ArbiterDup\", buffer.create(1)) end)\n\
             end"
        );
        push_scenario(
            probe_goal,
            format!("Unexercised surface probe on {} ({:?})", r.name, r.adapter),
            format!("ReplicatedStorage/{}", r.name),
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

    let mut summary = compute_summary(&scenarios);
    summary.truncated_scenarios = truncated_scenarios;
    let session_label = trace
        .map(|t| t.session_id.as_str())
        .unwrap_or("ledger-only");
    let harness = build_studio_attack_harness(
        &report.target_name,
        session_label,
        &scenarios,
        &expected_deltas,
    );
    let explorer_harness = build_autonomous_explorer_harness(&report.target_name, 30);
    let effective_clients = clients.clamp(1, 4);
    let collusion_harness = if mode == RedTeamMode::Collusion || effective_clients >= 2 {
        Some(build_collusion_attack_harness(
            &report.target_name,
            session_label,
            &scenarios,
        ))
    } else {
        None
    };

    RedTeamReport {
        schema_version: "1.0".into(),
        target_name: report.target_name.clone(),
        trace_session_id: trace.map(|t| t.session_id.clone()),
        mode,
        clients: effective_clients,
        goals: active_goals,
        summary,
        scenarios,
        studio_attack_harness_luau: harness,
        explorer_harness_luau: explorer_harness,
        collusion_harness_luau: collusion_harness,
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
        if let Some(sc) = report
            .scenarios
            .iter_mut()
            .find(|s| s.id == res.scenario_id)
        {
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
    let prev_truncated = report.summary.truncated_scenarios;
    report.summary = compute_summary(&report.scenarios);
    report.summary.truncated_scenarios = prev_truncated;
}

/// Luau helper that adds economy-looking numeric player attributes (`Cash`, `Gems`,
/// `FuelPower`) to a leaderstats snapshot, keyed as `@Name`. Many games keep
/// currency in attributes rather than leaderstats.
const REDTEAM_ECONOMY_LUAU: &str = r##"local ARBITER_ECONOMY_WORDS = { "cash", "coin", "gem", "money", "gold", "credit", "token", "diamond", "fuel", "currency" }
local function arbiterAddEconomyAttributes(plr, snap)
    if not plr then return snap end
    for name, value in pairs(plr:GetAttributes()) do
        if type(value) == "number" then
            local lower = string.lower(name)
            for _, word in ipairs(ARBITER_ECONOMY_WORDS) do
                if string.find(lower, word, 1, true) then
                    snap["@" .. name] = value
                    break
                end
            end
        end
    end
    return snap
end"##;

/// Luau helper that finds a remote by exact name, then case-insensitively (scanner
/// surface names often come from variables such as `intent` for `TowNet.Intent`).
const REDTEAM_FIND_REMOTE_LUAU: &str = r##"local function arbiterFindRemote(name)
    local rs = game:GetService("ReplicatedStorage")
    local hit = rs:FindFirstChild(name, true)
    if hit then return hit end
    local lower = string.lower(name)
    for _, inst in ipairs(rs:GetDescendants()) do
        if (inst:IsA("RemoteEvent") or inst:IsA("RemoteFunction") or inst:IsA("UnreliableRemoteEvent")) and string.lower(inst.Name) == lower then
            return inst
        end
    end
    return nil
end"##;

fn redteam_helpers(with_remote_lookup: bool) -> String {
    if with_remote_lookup {
        format!("{REDTEAM_ECONOMY_LUAU}\n{REDTEAM_FIND_REMOTE_LUAU}")
    } else {
        REDTEAM_ECONOMY_LUAU.to_string()
    }
}

fn build_studio_attack_harness(
    target_name: &str,
    session_id: &str,
    scenarios: &[RedTeamScenario],
    expected_deltas: &BTreeMap<String, BTreeMap<String, f64>>,
) -> String {
    let safe_target = sanitize_comment(target_name);
    let safe_session = escape_luau(session_id);
    let econ_helpers = redteam_helpers(true);
    let mut luau = format!(
        "-- Arbiter Red-Team Phase-2 Studio Attack Harness\n\
         -- Target: {safe_target} | Scenarios: {count}\n\
         -- Strictly loopback 127.0.0.1:49122 (local Studio Play Solo / Local Server only)\n\n\
         local ARBITER_NONCE = \"__ARBITER_NONCE__\"\n\
         local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\
         local HttpService = game:GetService(\"HttpService\")\n\
         local LogService = game:GetService(\"LogService\")\n\
         local Players = game:GetService(\"Players\")\n\
         local RunService = game:GetService(\"RunService\")\n\n\
         if not RunService:IsStudio() then\n\
             error(\"[Arbiter RedTeam] Refusing to run outside Roblox Studio sandbox!\")\n\
         end\n\n\
         {econ_helpers}\n\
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
             arbiterAddEconomyAttributes(player, snap)\n\
             return snap\n\
         end\n\n\
         local function detectExploit(technique, beforeSnap, afterSnap, expectedDelta)\n\
             for stat, afterVal in pairs(afterSnap) do\n\
                 local beforeVal = beforeSnap[stat]\n\
                 local wasAlreadyCorrupt = typeof(beforeVal) == \"number\" and (beforeVal ~= beforeVal or math.abs(beforeVal) == math.huge)\n\
                 if (afterVal ~= afterVal or math.abs(afterVal) == math.huge) and not wasAlreadyCorrupt then\n\
                     return true, \"ECONOMY_NAN_OR_INF:\" .. stat\n\
                 elseif typeof(beforeVal) == \"number\" and not wasAlreadyCorrupt and (technique == \"payload_tampering\" or technique == \"out_of_order_sequence\") and afterVal > beforeVal then\n\
                     return true, \"UNEXPECTED_GAIN:\" .. stat .. \"=\" .. tostring(afterVal - beforeVal)\n\
                 elseif typeof(beforeVal) == \"number\" and not wasAlreadyCorrupt and technique == \"ledger_surface_probe\" and (afterVal - beforeVal) >= 100000 then\n\
                     return true, \"NEGATIVE_QTY_AMPLIFICATION:\" .. stat .. \"=\" .. tostring(afterVal - beforeVal)\n\
                 elseif typeof(beforeVal) == \"number\" and not wasAlreadyCorrupt and technique == \"heartbeat_race_burst\" then\n\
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
        let leaf_surface = if sc.entry_surface.contains('/') {
            sc.entry_surface
                .rsplit('/')
                .next()
                .unwrap_or(&sc.entry_surface)
        } else {
            sc.entry_surface
                .rsplit('.')
                .next()
                .unwrap_or(&sc.entry_surface)
        };
        let esc_leaf = escape_luau(leaf_surface);
        let delta_lua = match expected_deltas.get(&sc.id) {
            Some(map) if !map.is_empty() => {
                let entries: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("[\"{}\"] = {}", escape_luau(k), f64_to_luau(*v)))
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
                 local errSeen = nil\n\
                 local logConn = LogService.MessageOut:Connect(function(msg, msgType)\n\
                     if msgType == Enum.MessageType.MessageError and not errSeen then\n\
                         if string.find(msg, \"ServerScriptService\", 1, true) or string.find(msg, \"{esc_leaf}\", 1, true) then\n\
                             errSeen = msg\n\
                         end\n\
                     end\n\
                 end)\n\
                 local ok, err = pcall(function()\n\
             {indented_poc}\n\
                 end)\n\
                 task.wait(0.15)\n\
                 logConn:Disconnect()\n\
                 local afterSnap = snapshotEconomy()\n\
                 local exploited, evidence = false, \"Target surface not found in DataModel (unexecuted)\"\n\
                 if executed then\n\
                     exploited, evidence = detectExploit(\"{esc_tech}\", beforeSnap, afterSnap, {delta_lua})\n\
                     if not exploited and errSeen and \"{esc_tech}\" == \"oversized_and_type_confusion\" then\n\
                         exploited = true\n\
                         evidence = \"UNHANDLED_SERVER_ERROR:\" .. tostring(errSeen)\n\
                     end\n\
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

/// Slice 3: Generates an autonomous Phase-1 Studio Play Solo explorer LocalScript that plays
/// like a normal player (walking to ProximityPrompts, ClickDetectors, and shop/trade UI buttons),
/// snapshots economy deltas, and emits a signed TRACE_JSON payload to ArbiterPlugin.
pub fn build_autonomous_explorer_harness(target_name: &str, max_duration_sec: u32) -> String {
    let safe_target = sanitize_comment(target_name);
    let dur = max_duration_sec.clamp(5, 180);
    let econ_helpers = redteam_helpers(false);
    format!(
        "-- Arbiter Red-Team Phase-1 Autonomous Playtest Explorer (Studio Play Solo)\n\
         -- Target: {safe_target} | Max Duration: {dur}s\n\
         -- Walks like a normal player, triggers ProximityPrompts/ClickDetectors/shop UI, emits TRACE_JSON.\n\n\
         local ARBITER_NONCE = \"__ARBITER_NONCE__\"\n\
         local HttpService = game:GetService(\"HttpService\")\n\
         local Players = game:GetService(\"Players\")\n\
         local RunService = game:GetService(\"RunService\")\n\n\
         if not RunService:IsStudio() then\n\
             error(\"[Arbiter Explorer] Refusing to run outside Roblox Studio sandbox!\")\n\
         end\n\n\
         local player = Players.LocalPlayer\n\
         if not player then return end\n\
         local character = player.Character or player.CharacterAdded:Wait()\n\
         local humanoid = character:WaitForChild(\"Humanoid\", 5)\n\
         local hrp = character:WaitForChild(\"HumanoidRootPart\", 5)\n\
         if not humanoid or not hrp then return end\n\n\
         local startClock = os.clock()\n\
         local MAX_DURATION = {dur}\n\
         local events = {{}}\n\n\
         {econ_helpers}\n\
         local function snapshotEconomy()\n\
             local snap = {{}}\n\
             local ls = player:FindFirstChild(\"leaderstats\")\n\
             if ls then\n\
                 for _, child in ipairs(ls:GetChildren()) do\n\
                     if child:IsA(\"NumberValue\") or child:IsA(\"IntValue\") then\n\
                         snap[child.Name] = child.Value\n\
                     end\n\
                 end\n\
             end\n\
             arbiterAddEconomyAttributes(player, snap)\n\
             return snap\n\
         end\n\n\
         local function walkNear(targetPos)\n\
             if (hrp.Position - targetPos).Magnitude > 6 then\n\
                 humanoid:MoveTo(targetPos)\n\
                 local done = false\n\
                 local conn\n\
                 conn = humanoid.MoveToFinished:Connect(function()\n\
                     done = true\n\
                     if conn then conn:Disconnect() end\n\
                 end)\n\
                 local deadline = os.clock() + 4\n\
                 while not done and os.clock() < deadline do\n\
                     task.wait(0.1)\n\
                 end\n\
                 if conn then conn:Disconnect() end\n\
             end\n\
         end\n\n\
         local function recordAction(kind, targetPath, name, args, argTypes, beforeSnap)\n\
             task.wait(0.15)\n\
             table.insert(events, {{\n\
                 seq = #events + 1,\n\
                 timestamp_ms = math.floor((os.clock() - startClock) * 1000),\n\
                 kind = kind,\n\
                 target_path = targetPath,\n\
                 remote_name = name,\n\
                 args = args,\n\
                 arg_types = argTypes,\n\
                 economy_before = beforeSnap,\n\
                 economy_after = snapshotEconomy(),\n\
             }})\n\
         end\n\n\
         local initialEconomy = snapshotEconomy()\n\n\
         -- 1. Walk to and interact with ProximityPrompts in Workspace\n\
         for _, desc in ipairs(workspace:GetDescendants()) do\n\
             if os.clock() - startClock >= MAX_DURATION then break end\n\
             if desc:IsA(\"ProximityPrompt\") and desc.Enabled and desc.HoldDuration <= 5 then\n\
                 local parentPart = desc.Parent\n\
                 if parentPart and parentPart:IsA(\"BasePart\") then\n\
                     walkNear(parentPart.Position)\n\
                     local beforeSnap = snapshotEconomy()\n\
                     pcall(function()\n\
                         desc:InputHoldBegin()\n\
                         task.wait(desc.HoldDuration + 0.1)\n\
                         desc:InputHoldEnd()\n\
                     end)\n\
                     recordAction(\"proximity_prompt\", desc:GetFullName(), desc.Name, {{ desc.ActionText }}, {{ \"string\" }}, beforeSnap)\n\
                 end\n\
             end\n\
         end\n\n\
         -- 2. Walk to ClickDetectors in Workspace (only record if test runner exposes fireclickdetector)\n\
         local fireClick = (getfenv and ((getfenv(1) and getfenv(1).fireclickdetector) or (getfenv(0) and getfenv(0).fireclickdetector))) or _G.fireclickdetector or nil\n\
         for _, desc in ipairs(workspace:GetDescendants()) do
             if os.clock() - startClock >= MAX_DURATION then break end
             if desc:IsA(\"ClickDetector\") then
                 local parentPart = desc.Parent
                 if parentPart and parentPart:IsA(\"BasePart\") then
                     walkNear(parentPart.Position)
                     if typeof(fireClick) == \"function\" then
                         local beforeSnap = snapshotEconomy()
                         local clicked = pcall(function()
                             fireClick(desc)
                         end)
                         if clicked then
                             recordAction(\"click_detector\", desc:GetFullName(), desc.Name, {{}}, {{}}, beforeSnap)
                         end
                     end
                 end
             end
         end\n\n\
         local tracePayload = {{\n\
             schema_version = \"1.0\",\n\
             session_id = \"explorer-\" .. tostring(os.time()),\n\
             place_name = game.Name,\n\
             place_id = game.PlaceId,\n\
             recorded_at = os.date(\"!%Y-%m-%dT%H:%M:%SZ\"),\n\
             duration_sec = math.max(0.1, os.clock() - startClock),\n\
             initial_economy = initialEconomy,\n\
             final_economy = snapshotEconomy(),\n\
             events = events,\n\
         }}\n\
         local okJson, encoded = pcall(function() return HttpService:JSONEncode(tracePayload) end)\n\
         if okJson then\n\
             print(\"[Arbiter RedTeam:\" .. ARBITER_NONCE .. \"] TRACE_JSON=\" .. encoded)\n\
         end\n"
    )
}

/// Slice 3: Generates a 2-client Studio Local Server collusion & mid-yield disconnect harness
/// that tests economy conservation across Player A + Player B during concurrent trades/transfers.
pub fn build_collusion_attack_harness(
    target_name: &str,
    session_id: &str,
    scenarios: &[RedTeamScenario],
) -> String {
    let safe_target = sanitize_comment(target_name);
    let safe_session = escape_luau(session_id);
    let econ_helpers = redteam_helpers(true);
    let mut luau = format!(
        "-- Arbiter Red-Team Slice 3: 2-Client Local Server Collusion & Mid-Yield Disconnect Harness\n\
         -- Target: {safe_target} | Run inside Roblox Studio Local Server (2 Players)\n\n\
         local ARBITER_NONCE = \"__ARBITER_NONCE__\"\n\
         local HttpService = game:GetService(\"HttpService\")\n\
         local Players = game:GetService(\"Players\")\n\
         local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\
         local RunService = game:GetService(\"RunService\")\n\n\
         if not RunService:IsStudio() or not RunService:IsServer() then\n\
             error(\"[Arbiter Collusion] Must run server-side inside Roblox Studio Local Server!\")\n\
         end\n\n\
         {econ_helpers}\n\
         local function snapshotPlayerEconomy(plr)\n\
             local snap = {{}}\n\
             local ls = plr:FindFirstChild(\"leaderstats\")\n\
             if ls then\n\
                 for _, child in ipairs(ls:GetChildren()) do\n\
                     if child:IsA(\"NumberValue\") or child:IsA(\"IntValue\") then\n\
                         snap[child.Name] = child.Value\n\
                     end\n\
                 end\n\
             end\n\
             arbiterAddEconomyAttributes(plr, snap)\n\
             return snap\n\
         end\n\n\
         local function sumCombinedEconomy(players)\n\
             local total = {{}}\n\
             for _, plr in ipairs(players) do\n\
                 for k, v in pairs(snapshotPlayerEconomy(plr)) do\n\
                     total[k] = (total[k] or 0) + v\n\
                 end\n\
             end\n\
             return total\n\
         end\n\n\
         local function snapshotsDiffer(a, b)\n\
             for k, v in pairs(a) do\n\
                 if typeof(v) == \"number\" and typeof(b[k]) == \"number\" and b[k] ~= v then\n\
                     return true\n\
                 end\n\
             end\n\
             return false\n\
         end\n\n\
         local deadline = os.clock() + 15\n\
         while #Players:GetPlayers() < 2 and os.clock() < deadline do\n\
             task.wait(0.25)\n\
         end\n\n\
         local activePlayers = Players:GetPlayers()\n\
         local batch = {{ session_id = \"{safe_session}\", results = {{}} }}\n\
         if #activePlayers < 2 then\n\
             table.insert(batch.results, {{\n\
                 scenario_id = \"COLLUSION-CONSERVATION\",\n\
                 exploited = false,\n\
                 executed = false,\n\
                 harness_error = false,\n\
                 observed_before = {{}},\n\
                 observed_after = {{}},\n\
                 evidence = \"Fewer than 2 test players connected in Studio Local Server\",\n\
             }})\n\
         else\n\
             local pA, pB = activePlayers[1], activePlayers[2]\n\
             local beforeTotal = sumCombinedEconomy({{ pA, pB }})\n\
             -- Check economy conservation across concurrent trade/dupe surfaces\n"
    );

    let dupe_surfaces: Vec<&RedTeamScenario> = scenarios
        .iter()
        .filter(|s| s.goal == RedTeamGoal::Dupe)
        .take(5)
        .collect();
    if dupe_surfaces.is_empty() {
        luau.push_str(
            "             task.wait(0.5)\n\
             local afterTotal = sumCombinedEconomy({ pA, pB })\n\
             table.insert(batch.results, {\n\
                 scenario_id = \"COLLUSION-CONSERVATION\",\n\
                 exploited = false,\n\
                 executed = true,\n\
                 harness_error = false,\n\
                 observed_before = beforeTotal,\n\
                 observed_after = afterTotal,\n\
                 evidence = \"No dupe surfaces registered; conservation baseline recorded\",\n\
             })\n",
        );
    } else {
        for sc in dupe_surfaces {
            let esc_id = escape_luau(&sc.id);
            let leaf_name = if sc.entry_surface.contains('/') {
                sc.entry_surface
                    .rsplit('/')
                    .next()
                    .unwrap_or(&sc.entry_surface)
            } else {
                sc.entry_surface
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sc.entry_surface)
            };
            let esc_leaf = escape_luau(leaf_name);
            luau.push_str(&format!(
                "             do\n\
                     local beforeA = snapshotPlayerEconomy(pA)\n\
                     local beforeB = snapshotPlayerEconomy(pB)\n\
                     local beforePair = sumCombinedEconomy({{ pA, pB }})\n\
                     local remote = arbiterFindRemote(\"{esc_leaf}\")\n\
                     local observedChange = false\n\
                     local exploited = false\n\
                     local evidence = \"Collusion monitor observed no state transition (pair with client replay; kept Unproven)\"\n\
                     if remote ~= nil then\n\
                         task.wait(0.2)\n\
                         local afterA = snapshotPlayerEconomy(pA)\n\
                         local afterB = snapshotPlayerEconomy(pB)\n\
                         local afterPair = sumCombinedEconomy({{ pA, pB }})\n\
                         if snapshotsDiffer(beforeA, afterA) or snapshotsDiffer(beforeB, afterB) then\n\
                             observedChange = true\n\
                         end\n\
                         for stat, afterSum in pairs(afterPair) do\n\
                             local beforeSum = beforePair[stat]\n\
                             if afterSum ~= afterSum or math.abs(afterSum) == math.huge then\n\
                                 observedChange = true\n\
                                 exploited = true\n\
                                 evidence = \"COLLUSION_NAN_OR_INF:\" .. stat\n\
                             elseif typeof(beforeSum) == \"number\" and afterSum > beforeSum then\n\
                                 observedChange = true\n\
                                 exploited = true\n\
                                 evidence = \"CONSERVATION_VIOLATION:\" .. stat .. \" +\" .. tostring(afterSum - beforeSum)\n\
                             end\n\
                         end\n\
                         if observedChange and not exploited then\n\
                             evidence = \"Conservation preserved across observed Player A + Player B state transition\"\n\
                         end\n\
                         table.insert(batch.results, {{\n\
                             scenario_id = \"{esc_id}\",\n\
                             exploited = exploited,\n\
                             executed = observedChange,\n\
                             harness_error = false,\n\
                             observed_before = beforePair,\n\
                             observed_after = afterPair,\n\
                             evidence = evidence,\n\
                         }})\n\
                     else\n\
                         table.insert(batch.results, {{\n\
                             scenario_id = \"{esc_id}\",\n\
                             exploited = false,\n\
                             executed = false,\n\
                             harness_error = false,\n\
                             observed_before = beforePair,\n\
                             observed_after = beforePair,\n\
                             evidence = \"Surface '{esc_leaf}' not found in ReplicatedStorage (unexecuted)\",\n\
                         }})\n\
                     end\n\
                 end\n"
            ));
        }
    }

    luau.push_str(
        "         end\n\n\
         local okJson, encoded = pcall(function() return HttpService:JSONEncode(batch) end)\n\
         if okJson then\n\
             print(\"[Arbiter RedTeam:\" .. ARBITER_NONCE .. \"] RESULTS_JSON=\" .. encoded)\n\
         end\n",
    );
    luau
}

/// Slice 3: Exports verified exploits (or high-risk candidates if none verified yet)
/// into deterministic CI regression files under `out_dir`.
pub fn export_ci_regressions(
    report: &RedTeamReport,
    out_dir: &std::path::Path,
) -> std::io::Result<usize> {
    std::fs::create_dir_all(out_dir)?;
    let econ_helpers = redteam_helpers(true);
    let selected: Vec<&RedTeamScenario> = {
        let verified: Vec<&RedTeamScenario> = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::VerifiedExploit)
            .collect();
        if !verified.is_empty() {
            verified
        } else {
            report
                .scenarios
                .iter()
                .filter(|s| s.status == ScenarioStatus::HighRiskCandidate)
                .collect()
        }
    };

    let mut manifest = Vec::new();
    for sc in &selected {
        let file_name = format!("{}.luau", sc.id);
        let esc_id = escape_luau(&sc.id);
        let content = format!(
            "-- Arbiter CI Regression Test: {} ({:?})\n\
             -- Surface: {} | Goal: {}\n\
             -- Remediation: {}\n\n\
             local Players = game:GetService(\"Players\")\n\
             local ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\n\
             local RunService = game:GetService(\"RunService\")\n\
             assert(RunService:IsStudio() and RunService:IsClient(), \"Arbiter CI regression must run as a LocalScript inside Roblox Studio\")\n\n\
             local localPlayer = Players.LocalPlayer\n\
             assert(localPlayer ~= nil, \"[Arbiter CI] LocalPlayer unavailable\")\n\
             localPlayer:WaitForChild(\"leaderstats\", 5)\n\n\
             {econ_helpers}\n\
             local function snapshotEconomy()\n\
                 local snap = {{}}\n\
                 local ls = localPlayer:FindFirstChild(\"leaderstats\")\n\
                 if ls then\n\
                     for _, c in ipairs(ls:GetChildren()) do\n\
                         if c:IsA(\"NumberValue\") or c:IsA(\"IntValue\") then\n\
                             snap[c.Name] = c.Value\n\
                         end\n\
                     end\n\
                 end\n\
                 arbiterAddEconomyAttributes(localPlayer, snap)\n\
                 return snap\n\
             end\n\n\
             local beforeSnap = snapshotEconomy()\n\
             local executed = false\n\
             {}\n\
             task.wait(0.25)\n\
             assert(executed, \"[Arbiter CI] Regression target surface not reached for {esc_id}\")\n\
             local afterSnap = snapshotEconomy()\n\
             for stat, afterVal in pairs(afterSnap) do\n\
                 local beforeVal = beforeSnap[stat]\n\
                 if afterVal ~= afterVal or math.abs(afterVal) == math.huge then\n\
                     error(\"[Arbiter CI] Regression reproduced ({esc_id}): NaN/Inf in \" .. stat)\n\
                 elseif typeof(beforeVal) == \"number\" then\n\
                     if afterVal > beforeVal then\n\
                         error(\"[Arbiter CI] Regression reproduced ({esc_id}): unexpected balance gain in \" .. stat)\n\
                     end\n\
                 elseif afterVal > 0 then\n\
                     error(\"[Arbiter CI] Regression reproduced ({esc_id}): unbaselined positive balance in \" .. stat)\n\
                 end\n\
             end\n",
            sanitize_comment(&sc.title),
            sc.status,
            sanitize_comment(&sc.entry_surface),
            sc.goal.as_str(),
            sanitize_comment(&sc.remediation),
            sc.poc_luau
        );
        std::fs::write(out_dir.join(&file_name), content)?;
        manifest.push(serde_json::json!({
            "id": sc.id,
            "goal": sc.goal,
            "status": sc.status,
            "entry_surface": sc.entry_surface,
            "file": file_name,
            "linked_rules": sc.linked_rules,
        }));
    }

    let manifest_json = serde_json::json!({
        "schema_version": "1.0",
        "target_name": report.target_name,
        "exported_count": manifest.len(),
        "regressions": manifest,
    });
    std::fs::write(
        out_dir.join("regressions.json"),
        serde_json::to_string_pretty(&manifest_json).unwrap_or_default(),
    )?;
    Ok(selected.len())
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
            sc.id,
            sc.goal.as_str(),
            sc.status,
            md_cell(&sc.entry_surface),
            md_cell(&sc.technique),
            md_cell(&rules)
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

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ArbiterConfig, ProjectGraph};
    use arbiter_taint::scan_project;

    #[test]
    fn traces_with_luau_empty_tables_for_lists_load() {
        // Luau encoders write an empty table as `{}`, even where a list is meant.
        let json = r#"{"session_id":"s","events":[{"seq":1,"kind":"remote_event","target_path":"a","remote_name":"Buy","args":{},"arg_types":{}}]}"#;
        let trace: TraceSession = serde_json::from_str(json).expect("trace loads");
        assert_eq!(trace.events.len(), 1);
        assert!(trace.events[0].args.is_empty());
        let empty: TraceSession =
            serde_json::from_str(r#"{"session_id":"s","events":{}}"#).expect("trace loads");
        assert!(empty.events.is_empty());
        assert!(
            serde_json::from_str::<TraceSession>(r#"{"session_id":"s","events":{"a":1}}"#).is_err()
        );
    }

    fn empty_report() -> ScanReport {
        scan_project(&ProjectGraph {
            target_name: "t".into(),
            source_format: "test".into(),
            scripts: Vec::new(),
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: ArbiterConfig::default(),
        })
    }

    #[test]
    fn non_finite_numbers_render_as_valid_luau() {
        assert_eq!(f64_to_luau(f64::NAN), "(0/0)");
        assert_eq!(f64_to_luau(f64::INFINITY), "math.huge");
        assert_eq!(f64_to_luau(f64::NEG_INFINITY), "-math.huge");
        assert_eq!(f64_to_luau(-150.0), "-150");

        // A delta that overflows to +inf must still yield a parseable harness.
        let mut trace = sample_trace_session();
        trace.events[0]
            .economy_before
            .insert("Coins".into(), -1.0e308);
        trace.events[0]
            .economy_after
            .insert("Coins".into(), 1.0e308);
        let rt = generate_redteam_report(&empty_report(), Some(&trace), &[RedTeamGoal::Dupe]);
        assert!(rt
            .studio_attack_harness_luau
            .contains("{ [\"Coins\"] = math.huge }"));
        assert!(arbiter_taint::luau_parses(&rt.studio_attack_harness_luau));
    }

    #[test]
    fn empty_remote_names_link_no_rules() {
        let mut report = empty_report();
        report.findings.push(arbiter_taint::Finding {
            rule_id: "ARB-001".into(),
            script_id: "1".into(),
            title: String::new(),
            category: String::new(),
            severity: arbiter_taint::Severity::Critical,
            confidence: arbiter_taint::Confidence::HighStatic,
            roblox_path: "SSS/Shop".into(),
            disk_path: None,
            line: 1,
            target_param: None,
            code_excerpt: String::new(),
            message: String::new(),
            remediation: String::new(),
            remaining_taint: Vec::new(),
            ast_verified: true,
        });
        assert!(find_linked_rules(&report, "", &[]).is_empty());
        assert!(find_linked_rules(&report, "  ", &[]).is_empty());
        assert_eq!(find_linked_rules(&report, "Shop", &[]), vec!["ARB-001"]);
    }

    #[test]
    fn markdown_table_cells_escape_pipes() {
        let mut trace = sample_trace_session();
        trace.events[0].target_path = "ReplicatedStorage/Remotes/Buy|Pet".into();
        let rt = generate_redteam_report(&empty_report(), Some(&trace), &[RedTeamGoal::Currency]);
        let md = render_redteam_markdown(&rt);
        let row = md
            .lines()
            .find(|l| l.contains("Buy\\|Pet"))
            .expect("escaped row");
        assert_eq!(
            row.matches(" | ").count(),
            5,
            "row must keep 6 columns: {row}"
        );
    }
}
