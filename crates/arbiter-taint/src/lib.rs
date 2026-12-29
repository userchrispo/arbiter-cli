use bitflags::bitflags;
use arbiter_adapters::{
    append_dom_remotes, discover_schema_remotes, discover_script_remotes, DiscoveredRemote,
};
use arbiter_dom::{ExecContext, ProjectGraph, ScriptUnit};
use serde::{Deserialize, Serialize};
use serde_json::json;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TaintMask: u16 {
        const UNTRUSTED_TYPE   = 1 << 0;
        const MAY_BE_NAN       = 1 << 1;
        const MAY_BE_INF       = 1 << 2;
        const MAY_BE_NEGATIVE  = 1 << 3;
        const MAY_BE_FRACTIONAL = 1 << 4;
        const INVALID_UTF8     = 1 << 5;
        const UNBOUNDED_LEN    = 1 << 6;
        const UNBOUNDED_TABLE  = 1 << 7;
        const UNVERIFIED_OWNER = 1 << 8;
        const UNVERIFIED_DIST  = 1 << 9;
        const FULL_CLIENT_ARG  = 0x03FF;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    ConfirmedExploitable,
    HighStatic,
    Advisory,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::ConfirmedExploitable => "Confirmed-Exploitable",
            Confidence::HighStatic => "High-Static",
            Confidence::Advisory => "Advisory",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    pub roblox_path: String,
    pub disk_path: Option<String>,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_param: Option<String>,
    pub code_excerpt: String,
    pub message: String,
    pub remediation: String,
    pub remaining_taint: Vec<String>,
    pub ast_verified: bool,
}

fn default_confidence() -> Confidence {
    Confidence::HighStatic
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaivedFinding {
    pub rule_id: String,
    pub roblox_path: String,
    pub line: usize,
    pub reason: String,
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SurfaceStatus {
    VerifiedSafe,
    Vulnerable,
    Waived,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceLedgerEntry {
    pub name: String,
    pub adapter: String,
    pub source_path: String,
    pub line: usize,
    pub uses_binary_buffer: bool,
    pub status: SurfaceStatus,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub total_surfaces: usize,
    pub verified_safe: usize,
    pub vulnerable: usize,
    pub waived: usize,
    pub all_resolved: bool,
    pub entries: Vec<SurfaceLedgerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_name: String,
    pub source_format: String,
    pub scripts_scanned: usize,
    pub remotes_discovered: usize,
    #[serde(default)]
    pub server_authority: bool,
    #[serde(default)]
    pub diff_base: Option<String>,
    pub remotes: Vec<DiscoveredRemote>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub waived_findings: Vec<WaivedFinding>,
    pub coverage_ledger: CoverageLedger,
}

pub fn all_rules() -> Vec<RuleMetadata> {
    vec![
        RuleMetadata {
            id: "ARB-001",
            name: "NaN / math.huge economy quantity bypass",
            category: "Economy",
            severity: Severity::Critical,
            summary: "Numeric client argument reaches currency/inventory arithmetic without typeof, NaN (x ~= x), bounds, and integer checks.",
        },
        RuleMetadata {
            id: "ARB-002",
            name: "Invalid UTF-8 DataStore rollback duplication",
            category: "DataStore",
            severity: Severity::Critical,
            summary: "Client-supplied string reaches DataStore/ProfileStore persistence without utf8.len() validation.",
        },
        RuleMetadata {
            id: "ARB-003",
            name: "Concurrent trade or reward race condition",
            category: "Trading",
            severity: Severity::Critical,
            summary: "Remote handler yields (task.wait/DataStore) while mutating economy state without a per-player re-entrancy lock.",
        },
        RuleMetadata {
            id: "ARB-004",
            name: "Missing server-side distance validation",
            category: "Authorization",
            severity: Severity::High,
            summary: "World interaction remote trusts client pickup/chest/hit trigger without checking HumanoidRootPart Magnitude on the server.",
        },
        RuleMetadata {
            id: "ARB-005",
            name: "Obfuscated backdoor or dynamic asset loader",
            category: "Supply Chain",
            severity: Severity::Critical,
            summary: "Script uses getfenv/setfenv, loadstring, byte-escaped require, numeric require(assetId), or InsertService:LoadAsset.",
        },
        RuleMetadata {
            id: "ARB-006",
            name: "ProcessReceipt missing PurchaseId idempotency",
            category: "Economy",
            severity: Severity::Critical,
            summary: "MarketplaceService.ProcessReceipt grants Developer Product rewards without checking PurchaseId deduplication.",
        },
        RuleMetadata {
            id: "ARB-007",
            name: "RemoteFunction:InvokeClient infinite-yield DoS",
            category: "Availability",
            severity: Severity::High,
            summary: "Server calls InvokeClient on a RemoteFunction; a modified client can never return and permanently hang or leak server threads.",
        },
        RuleMetadata {
            id: "ARB-008",
            name: "Client-spoofable TeleportData trust",
            category: "Authorization",
            severity: Severity::High,
            summary: "Server trusts player:GetJoinData().TeleportData for currency, items, or permissions instead of DataStore/MemoryStore.",
        },
        RuleMetadata {
            id: "ARB-009",
            name: "Unvalidated SetNetworkOwner authority transfer",
            category: "Physics",
            severity: Severity::High,
            summary: "Server transfers BasePart network ownership to a client inside a remote handler without distance or ownership validation.",
        },
        RuleMetadata {
            id: "ARB-010",
            name: "Server secret or webhook exposed in ReplicatedStorage",
            category: "Secrets",
            severity: Severity::Critical,
            summary: "Webhook URL, Open Cloud key, or private token lives in client-replicated storage where any client can dump it.",
        },
        RuleMetadata {
            id: "ARB-011",
            name: "Unvalidated binary buffer read on remote payload",
            category: "Networking",
            severity: Severity::High,
            summary: "Remote handler reads from a client-supplied Luau buffer without checking typeof(buf) == 'buffer' and buffer.len(buf).",
        },
        RuleMetadata {
            id: "ARB-012",
            name: "Unvalidated CFrame/Vector3 NaN propagation",
            category: "Physics",
            severity: Severity::High,
            summary: "Client-supplied Vector3 or CFrame reaches PivotTo/MoveTo/CFrame without finite-component NaN/Inf validation.",
        },
        RuleMetadata {
            id: "ARB-013",
            name: "SharedTable / Parallel Luau TOCTOU race",
            category: "Concurrency",
            severity: Severity::High,
            summary: "Non-atomic SharedTable read-modify-write inside a task.desynchronize() parallel Actor without SharedTable.update() or SharedTable.increment().",
        },
        RuleMetadata {
            id: "ARB-014",
            name: "MemoryStoreService lockless cross-server transfer",
            category: "Concurrency",
            severity: Severity::Critical,
            summary: "Cross-server trade/transfer uses MemoryStore GetAsync + SetAsync instead of atomic UpdateAsync, enabling cross-server item dupes.",
        },
        RuleMetadata {
            id: "ARB-015",
            name: "DataStoreService key injection or unguarded save",
            category: "DataStore",
            severity: Severity::High,
            summary: "Remote handler builds a DataStore key from untrusted client strings without player.UserId scoping or calls SetAsync without pcall.",
        },
        RuleMetadata {
            id: "ARB-016",
            name: "Hidden RunContext.Server script inside Workspace",
            category: "Supply Chain",
            severity: Severity::High,
            summary: "Active server script embedded inside a Workspace Model/Part (common free-model backdoor hiding spot).",
        },
        RuleMetadata {
            id: "ARB-017",
            name: "Client-replicated Humanoid state trust",
            category: "Trust Boundary",
            severity: Severity::Medium,
            summary: "Server grants economy or combat rewards based on client-replicated Humanoid.WalkSpeed/JumpPower/Health properties.",
        },
        RuleMetadata {
            id: "ARB-018",
            name: "Async yield-hazard TOCTOU without re-entrancy or liveness check",
            category: "Concurrency",
            severity: Severity::Critical,
            summary: "Server remote mutates state across a yielding call (GetAsync/SetAsync/UpdateAsync/TeleportAsync/task.wait) without a per-player lock and post-yield Profile:IsActive()/player.Parent re-check.",
        },
    ]
}

mod directory;
mod waivers;

pub use directory::DirectoryCache;

pub fn scan_project(graph: &ProjectGraph) -> ScanReport {
    scan_project_with_diff(graph, None, None)
}

pub fn scan_project_with_diff(
    graph: &ProjectGraph,
    diff_base: Option<String>,
    changed_files: Option<&[String]>,
) -> ScanReport {
    // Select the input before analysis so waivers, counts and coverage all
    // describe the same files. The CLI narrows its owned graph directly.
    if let Some(changed) = changed_files {
        let paths: std::collections::HashSet<_> = changed.iter().map(std::path::Path::new).collect();
        let mut selected = graph.clone();
        selected.scripts.retain(|s| {
            paths.contains(std::path::Path::new(&s.roblox_path))
                || s.disk_path.as_deref().is_some_and(|p| paths.contains(p))
        });
        selected.blink_files.retain(|f| paths.contains(f.path.as_path()));
        selected.zap_files.retain(|f| paths.contains(f.path.as_path()));
        selected.remotes.retain(|r| paths.contains(std::path::Path::new(&r.roblox_path)));
        return scan_project_with_diff(&selected, diff_base, None);
    }
    scan(graph, diff_base, &mut [])
}

fn scan(
    graph: &ProjectGraph,
    diff_base: Option<String>,
    cache: &mut [Option<directory::Entry>],
) -> ScanReport {
    let mut remotes = discover_schema_remotes(graph);
    let mut budget = directory::MAX_BYTES;
    let today = time::OffsetDateTime::now_utc().date();
    let mut findings = Vec::new();
    let mut waived_findings = Vec::new();
    let mut raw = Vec::new();
    for (index, script) in graph.scripts.iter().enumerate() {
        let analyze = |remotes: &mut Vec<DiscoveredRemote>, raw: &mut Vec<Finding>| {
            discover_script_remotes(std::slice::from_ref(script), remotes);
            if !script.disabled {
                analyze_script(script, graph, raw);
            }
        };
        if let Some(slot) = cache.get_mut(index) {
            directory::reuse(slot, &mut budget, script, &mut remotes, &mut raw, analyze);
        } else {
            analyze(&mut remotes, &mut raw);
        }
        waivers::apply(&script.source, today, &mut raw, &mut findings, &mut waived_findings);
    }
    append_dom_remotes(graph, &mut remotes);

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.confidence.cmp(&b.confidence))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.roblox_path.cmp(&b.roblox_path))
            .then_with(|| a.line.cmp(&b.line))
    });

    let coverage_ledger = build_coverage_ledger(&remotes, &findings, &waived_findings);

    ScanReport {
        target_name: graph.target_name.clone(),
        source_format: graph.source_format.clone(),
        scripts_scanned: graph.scripts.len(),
        remotes_discovered: remotes.len().max(graph.remotes.len()),
        server_authority: graph.server_authority,
        diff_base,
        remotes,
        findings,
        waived_findings,
        coverage_ledger,
    }
}

fn build_coverage_ledger(
    remotes: &[DiscoveredRemote],
    findings: &[Finding],
    waived: &[WaivedFinding],
) -> CoverageLedger {
    // Adapter and finding paths originate from the same ScriptUnit. A suffix
    // match misattributes findings between files like old.lua and notold.lua.
    let mut by_path = std::collections::HashMap::new();
    for finding in findings {
        by_path.entry(finding.roblox_path.as_str())
            .or_insert_with(Vec::new)
            .push(finding.rule_id.as_str());
    }
    let waived_paths: std::collections::HashSet<_> =
        waived.iter().map(|w| w.roblox_path.as_str()).collect();
    let mut entries = Vec::with_capacity(remotes.len());
    let mut verified_safe = 0;
    let mut vulnerable = 0;
    let mut waived_count = 0;

    for r in remotes {
        let matching_findings: Vec<String> = by_path.get(r.source_path.as_str())
            .into_iter().flatten().map(|id| (*id).to_owned()).collect();
        let matching_waived = waived_paths.contains(r.source_path.as_str());

        let status = if !matching_findings.is_empty() {
            vulnerable += 1;
            SurfaceStatus::Vulnerable
        } else if matching_waived {
            waived_count += 1;
            SurfaceStatus::Waived
        } else {
            verified_safe += 1;
            SurfaceStatus::VerifiedSafe
        };

        entries.push(SurfaceLedgerEntry {
            name: r.name.clone(),
            adapter: format!("{:?}", r.adapter),
            source_path: r.source_path.clone(),
            line: r.line,
            uses_binary_buffer: r.uses_binary_buffer,
            status,
            finding_ids: matching_findings,
        });
    }

    CoverageLedger {
        total_surfaces: entries.len(),
        verified_safe,
        vulnerable,
        waived: waived_count,
        all_resolved: vulnerable == 0,
        entries,
    }
}

/// Strip all Luau single-line (`--`) and multi-line (`--[=[...]=]`) comments while
/// preserving string literals and exact 1:1 line numbers.
fn strip_comments_preserving_lines(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    fn match_long_bracket(b: &[u8], pos: usize) -> Option<(usize, usize)> {
        if pos >= b.len() || b[pos] != b'[' {
            return None;
        }
        let mut j = pos + 1;
        while j < b.len() && b[j] == b'=' {
            j += 1;
        }
        if j < b.len() && b[j] == b'[' {
            Some((j - pos - 1, j + 1))
        } else {
            None
        }
    }

    fn find_long_bracket_end(b: &[u8], start: usize, eqs: usize) -> usize {
        let mut i = start;
        while i < b.len() {
            if b[i] == b']' {
                let mut j = i + 1;
                let mut count = 0;
                while j < b.len() && b[j] == b'=' && count < eqs {
                    j += 1;
                    count += 1;
                }
                if count == eqs && j < b.len() && b[j] == b']' {
                    return j + 1;
                }
            }
            i += 1;
        }
        b.len()
    }

    while i < len {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    break;
                }
                i += 1;
            }
            out.push_str(&source[start..i]);
            continue;
        }
        if let Some((eqs, body_start)) = match_long_bracket(bytes, i) {
            let end = find_long_bracket_end(bytes, body_start, eqs);
            out.push_str(&source[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            if let Some((eqs, body_start)) = match_long_bracket(bytes, i + 2) {
                let end = find_long_bracket_end(bytes, body_start, eqs);
                for &ch in &bytes[i..end] {
                    if ch == b'\n' {
                        out.push('\n');
                    }
                }
                i = end;
            } else {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_first_handler_client_params(src: &str) -> Vec<String> {
    if let Some(pos) = src.find("function(") {
        let rest = &src[pos + "function(".len()..];
        if let Some(end) = rest.find(')') {
            return rest[..end]
                .split(',')
                .skip(1) // skip `player`
                .filter_map(|p| {
                    let name = p.split(':').next()?.trim();
                    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                        Some(name.to_string())
                    } else {
                        None
                    }
                })
                .collect();
        }
    }
    Vec::new()
}

fn extract_first_call_arg(line: &str, call_prefix: &str) -> Option<String> {
    let pos = line.find(call_prefix)?;
    let after = &line[pos + call_prefix.len()..];
    let open = after.find('(')?;
    let arg_part = &after[open + 1..];
    let first = arg_part.split([',', ')']).next()?.trim();
    if !first.is_empty() && first.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some(first.to_string())
    } else {
        None
    }
}

fn find_enclosing_handler_start(lines: &[&str], target_idx: usize) -> usize {
    let start = target_idx.min(lines.len().saturating_sub(1));
    for i in (0..=start).rev() {
        let line = lines[i];
        if line.contains(".OnServerEvent")
            || line.contains(".OnServerInvoke")
            || line.contains(".Triggered")
            || line.contains(".MouseClick")
            || line.contains(".listen(")
            || line.contains(".SetCallback(")
        {
            return i;
        }
    }
    0
}

fn extract_enclosing_handler_client_params(lines: &[&str], target_idx: usize) -> Vec<String> {
    let start = target_idx.min(lines.len().saturating_sub(1));
    for i in (0..=start).rev() {
        let line = lines[i];
        let is_handler = line.contains(".OnServerEvent")
            || line.contains(".OnServerInvoke")
            || line.contains(".Triggered")
            || line.contains(".MouseClick")
            || line.contains(".listen(")
            || line.contains(".SetCallback(");
        if is_handler {
            let slice = lines[i..=start].join("\n");
            let params = extract_first_handler_client_params(&slice);
            if !params.is_empty() {
                return params;
            }
        }
    }
    extract_first_handler_client_params(&lines.join("\n"))
}

fn strip_string_literals_for_code_scan(line: &str, out: &mut String) {
    let bytes = line.as_bytes();
    out.clear();
    out.reserve(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

fn contains_ident(code: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = code.as_bytes();
    let ib = ident.as_bytes();
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i + ib.len() <= bytes.len() {
        if &bytes[i..i + ib.len()] == ib {
            let before_ok = i == 0 || !is_id(bytes[i - 1]);
            let after_ok = i + ib.len() == bytes.len() || !is_id(bytes[i + ib.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn analyze_script(script: &ScriptUnit, graph: &ProjectGraph, findings: &mut Vec<Finding>) {
    // Parse once, on the first finding. Drop the AST before a large report
    // accumulates, and never construct one for scripts without findings.
    let verified = std::cell::LazyCell::new(|| full_moon::parse(&script.source).is_ok());
    let ast_verified = || *verified;
    let cleaned;
    let clean_script = if script.source.contains("--") {
        cleaned = ScriptUnit {
            source: strip_comments_preserving_lines(&script.source),
            id: script.id.clone(),
            name: script.name.clone(),
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.clone(),
            exec_context: script.exec_context,
            top_service: script.top_service.clone(),
            disabled: script.disabled,
            is_in_workspace: script.is_in_workspace,
        };
        &cleaned
    } else {
        script
    };
    let lines: Vec<&str> = clean_script.source.lines().collect();

    // ARB-005: Backdoors (checked in ALL scripts, especially Workspace free models)
    check_backdoors(clean_script, &lines, ast_verified, findings);

    // ARB-010: Secrets leaked in ReplicatedStorage or Client scripts
    if clean_script.top_service.eq_ignore_ascii_case("ReplicatedStorage")
        || clean_script.exec_context == ExecContext::Client
    {
        check_replicated_secrets(clean_script, &lines, ast_verified, findings);
    }

    // Server & shared module checks
    if clean_script.exec_context != ExecContext::Client {
        let src = &clean_script.source;
        let remote = has_remote_entry(src);
        if remote {
            if !has_custom_sanitizer(src, &graph.config.sanitizers) {
                check_economy_nan(clean_script, &lines, ast_verified, findings);
                check_utf8_datastore(clean_script, &lines, ast_verified, findings);
            }
            check_race_condition(clean_script, &lines, ast_verified, findings);
            check_missing_distance(clean_script, &lines, ast_verified, findings);
        }
        if src.contains("ProcessReceipt") {
            check_process_receipt(clean_script, &lines, ast_verified, findings);
        }
        if src.contains(":InvokeClient(") {
            check_invoke_client(clean_script, &lines, ast_verified, findings);
        }
        if src.contains("TeleportData") {
            check_teleport_data(clean_script, &lines, ast_verified, findings);
        }
        if remote {
            check_network_owner(clean_script, &lines, ast_verified, findings);
            check_buffer_bounds(clean_script, &lines, ast_verified, findings);
            check_cframe_nan(clean_script, &lines, ast_verified, findings);
        }
        check_shared_table_race(clean_script, &lines, ast_verified, findings);
        check_memory_store_race(clean_script, &lines, ast_verified, findings);
        if remote {
            check_datastore_pcall(clean_script, &lines, ast_verified, findings);
        }
        check_workspace_server_script(clean_script, &lines, ast_verified, findings);
        if remote {
            if !graph.server_authority {
                check_humanoid_trust(clean_script, &lines, ast_verified, findings);
            }
            check_yield_hazard_toctou(clean_script, &lines, ast_verified, findings);
        }
    }
}

fn has_remote_entry(src: &str) -> bool {
    src.contains(".OnServerEvent")
        || src.contains(".OnServerInvoke")
        || src.contains(".Client:")
        || src.contains(".listen(")
        || src.contains(".SetCallback(")
}

fn mask_to_labels(mask: TaintMask) -> Vec<String> {
    let mut out = Vec::new();
    if mask.contains(TaintMask::UNTRUSTED_TYPE) {
        out.push("UNTRUSTED_TYPE".into());
    }
    if mask.contains(TaintMask::MAY_BE_NAN) {
        out.push("MAY_BE_NAN".into());
    }
    if mask.contains(TaintMask::MAY_BE_INF) {
        out.push("MAY_BE_INF".into());
    }
    if mask.contains(TaintMask::MAY_BE_NEGATIVE) {
        out.push("MAY_BE_NEGATIVE".into());
    }
    if mask.contains(TaintMask::MAY_BE_FRACTIONAL) {
        out.push("MAY_BE_FRACTIONAL".into());
    }
    if mask.contains(TaintMask::INVALID_UTF8) {
        out.push("INVALID_UTF8".into());
    }
    if mask.contains(TaintMask::UNVERIFIED_DIST) {
        out.push("UNVERIFIED_DIST".into());
    }
    out
}

fn has_custom_sanitizer(src: &str, custom_sanitizers: &[String]) -> bool {
    custom_sanitizers
        .iter()
        .any(|s| !s.is_empty() && src.contains(&format!("{}(", s)))
}

fn check_economy_nan(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;

    let sink_line = lines.iter().position(|l| {
        let low = l.to_ascii_lowercase();
        (low.contains("coins") || low.contains("gems") || low.contains("cash") || low.contains("gold") || low.contains("inventory.grant") || low.contains("price *"))
            && (low.contains("-=") || low.contains("+=") || low.contains("*") || low.contains("grant"))
    });
    let Some(idx) = sink_line else { return };

    let cparams = extract_enclosing_handler_client_params(lines, idx);
    let strip_brackets = |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        let mut depth = 0usize;
        for ch in s.chars() {
            match ch {
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(ch),
                _ => {}
            }
        }
        out
    };
    let sink_no_idx = strip_brackets(lines[idx]);
    let target_param: Option<String> = cparams
        .iter()
        .find(|p| contains_ident(&sink_no_idx, p))
        .or_else(|| {
            cparams.iter().find(|p| {
                lines.iter().any(|l| {
                    let clean_l = strip_brackets(l);
                    contains_ident(&clean_l, p)
                        && (clean_l.contains('*')
                            || clean_l.contains("-=")
                            || clean_l.contains("+=")
                            || clean_l.contains("<= 0")
                            || clean_l.contains("< 1"))
                })
            })
        })
        .or_else(|| cparams.last())
        .cloned();

    let mut mask = TaintMask::UNTRUSTED_TYPE
        | TaintMask::MAY_BE_NAN
        | TaintMask::MAY_BE_INF
        | TaintMask::MAY_BE_NEGATIVE
        | TaintMask::MAY_BE_FRACTIONAL;

    if src.contains("typeof(") && src.contains("\"number\"") {
        mask.remove(TaintMask::UNTRUSTED_TYPE);
    }
    let compact: String = src.chars().filter(|c| !c.is_whitespace()).collect();
    let has_param_nan = target_param
        .as_deref()
        .map(|p| compact.contains(&format!("{p}~={p}")) || compact.contains(&format!("{p}=={p}")))
        .unwrap_or(false);
    if has_param_nan
        || src.contains("~= qty")
        || src.contains("~= amount")
        || src.contains("~= count")
        || src.contains("math.isnan")
        || src.contains("math.isfinite")
        || src.contains("x ~= x")
    {
        mask.remove(TaintMask::MAY_BE_NAN);
    }
    if src.contains("math.huge")
        || src.contains("math.isfinite")
        || src.contains("math.clamp")
        || src.contains("> 99")
        || src.contains("> 100")
    {
        mask.remove(TaintMask::MAY_BE_INF);
    }
    if src.contains("<= 0") || src.contains("< 1") {
        mask.remove(TaintMask::MAY_BE_NEGATIVE);
    }
    if src.contains("math.floor(") {
        mask.remove(TaintMask::MAY_BE_FRACTIONAL);
    }

    if mask.contains(TaintMask::MAY_BE_NAN) || mask.contains(TaintMask::UNTRUSTED_TYPE) {
        // Point to the naive guard line ONLY within the enclosing handler, else the sink line
        let handler_start = find_enclosing_handler_start(lines, idx);
        let report_idx = lines[handler_start..=idx]
            .iter()
            .position(|l| l.contains("<= 0") && !l.contains("typeof("))
            .map(|rel| handler_start + rel)
            .unwrap_or(idx);
        findings.push(Finding {
            rule_id: "ARB-001".into(),
            title: "NaN / math.huge shop quantity bypass".into(),
            category: "Economy".into(),
            severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: report_idx + 1,
            target_param: target_param.clone(),
            code_excerpt: lines[report_idx].trim().to_string(),
            message: "Untrusted numeric argument reaches currency/inventory math without NaN (qty ~= qty) and typeof(qty) == \"number\" checks.".into(),
            remediation: "Guard with: if typeof(qty) ~= \"number\" or qty ~= qty or qty <= 0 or qty > 99 or math.floor(qty) ~= qty then return end".into(),
            remaining_taint: mask_to_labels(mask),
            ast_verified: ast_verified(),
        });
    }
}

fn check_utf8_datastore(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let has_ds_write = lines.iter().position(|l| {
        l.contains(":SetAsync(")
            || l.contains(":UpdateAsync(")
            || (l.contains("Profile.Data") && l.contains('='))
            || (l.contains("profile.Data") && l.contains(".Name"))
    });
    let Some(idx) = has_ds_write else { return };

    let cparams = extract_enclosing_handler_client_params(lines, idx);
    let is_likely_string_param = |p: &str| -> bool {
        let lp = p.to_ascii_lowercase();
        let typed_string = src.contains(&format!("{p}: string")) || src.contains(&format!("{p} : string"));
        let typeof_string = (src.contains(&format!("typeof({p})")) || src.contains(&format!("type({p})")))
            && src.contains("\"string\"");
        let name_hint = lp.contains("name")
            || lp.contains("bio")
            || lp.contains("title")
            || lp.contains("label")
            || lp.contains("text")
            || lp.contains("msg")
            || lp.contains("message")
            || lp.contains("desc")
            || lp.contains("note")
            || lp.contains("str")
            || lp.contains("chat")
            || lp.contains("tag")
            || lp.contains("nick")
            || lp.contains("pet");
        typed_string || typeof_string || name_hint
    };
    let target_param = cparams
        .iter()
        .rev()
        .find(|p| contains_ident(lines[idx], p) && is_likely_string_param(p))
        .cloned();

    let handles_string = target_param.is_some()
        || src.contains("\"string\"")
        || src.to_ascii_lowercase().contains("name")
        || src.to_ascii_lowercase().contains("bio")
        || src.to_ascii_lowercase().contains("title");

    if handles_string && !src.contains("utf8.len(") {
        findings.push(Finding {
            rule_id: "ARB-002".into(),
            title: "Invalid UTF-8 DataStore rollback duplication".into(),
            category: "DataStore".into(),
            severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param,
            message: "Client-controlled string reaches DataStore persistence without utf8.len() validation; invalid bytes force SetAsync to fail and can roll back traded items.".into(),
            remediation: "Validate strings before saving: if typeof(str) ~= \"string\" or not utf8.len(str) or #str > 24 then return end".into(),
            remaining_taint: mask_to_labels(TaintMask::INVALID_UTF8 | TaintMask::UNBOUNDED_LEN),
            ast_verified: ast_verified(),
        });
    }
}

// The script-wide hint also sees UI names and copy. Discount only the exact
// words "disclaimer" and "disclaimers", never another hint in the same script.
// Keep compound reward names such as reclaim, ClaimReward and daily_claim.
fn has_claim_hint(lower: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    lower.match_indices("claim").any(|(start, hint)| {
        let Some(left) = lower[..start].strip_suffix("dis") else {
            return true;
        };
        let Some(right) = lower[start + hint.len()..].strip_prefix("er") else {
            return true;
        };
        left.ends_with(word) || right.strip_prefix('s').unwrap_or(right).starts_with(word)
    })
}

fn check_race_condition(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let low = src.to_ascii_lowercase();
    let is_trade_or_claim = low.contains("trade") || low.contains("redeem") || has_claim_hint(&low);
    let yield_line = lines
        .iter()
        .position(|l| l.contains("task.wait(") || l.contains(":UpdateAsync(") || l.contains(":SetAsync("));
    let has_lock = low.contains("debounce")
        || low.contains("inflight")
        || low.contains("in_flight")
        || low.contains("locks[")
        || low.contains("processing[")
        || low.contains("locked");

    if is_trade_or_claim && !has_lock {
        if let Some(idx) = yield_line {
            findings.push(Finding {
                rule_id: "ARB-003".into(),
                title: "Concurrent trade or reward race condition".into(),
                category: "Trading".into(),
                severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
                message: "Trade/reward remote yields without a per-player atomic lock, allowing 20x concurrent bursts inside one Heartbeat to duplicate grants.".into(),
                remediation: "Acquire a per-player lock before yielding and release it in a protected block after completion.".into(),
                remaining_taint: vec!["UNSYNCHRONIZED_YIELD".into()],
                ast_verified: ast_verified(),
            });
        }
    }
}

fn check_missing_distance(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let low = src.to_ascii_lowercase();
    let is_world_action = low.contains("chest") || low.contains("pickup") || low.contains("collect") || low.contains("harvest");
    let has_dist_check = low.contains(".magnitude") || low.contains("distance") || low.contains("getpivot");

    if is_world_action && !has_dist_check {
        let idx = lines
            .iter()
            .position(|l| l.contains("OnServerEvent") || l.contains(".Client:"))
            .unwrap_or(0);
        findings.push(Finding {
            rule_id: "ARB-004".into(),
            title: "Missing server-side distance check".into(),
            category: "Authorization".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "World pickup/chest remote grants rewards without verifying server-side HumanoidRootPart distance.".into(),
            remediation: "Compute (root.Position - target.Position).Magnitude <= MAX_INTERACT_STUDS on the server before granting rewards.".into(),
            remaining_taint: mask_to_labels(TaintMask::UNVERIFIED_DIST),
            ast_verified: ast_verified(),
        });
    }
}

fn check_backdoors(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    // Reuse scratch buffers within this script, never between requests.
    let mut code_only = String::new();
    let mut code_compact = String::new();
    let mut low = String::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") {
            continue;
        }
        // All signatures below require a call, bracket access or escape sequence.
        if !trimmed.contains(['(', '[', '\\']) {
            continue;
        }
        // Keep both gates in sync with new signatures and add a positive test.
        // String stripping and whitespace removal cannot introduce any of
        // these bytes: f/F for env access, g for string/loadstring, : for
        // LoadAsset, q for require, and a backslash for either byte escape.
        if !trimmed
            .bytes()
            .any(|b| matches!(b, b'f' | b'F' | b'g' | b':' | b'q' | b'\\'))
        {
            continue;
        }
        strip_string_literals_for_code_scan(trimmed, &mut code_only);
        code_compact.clear();
        code_compact.extend(code_only.chars().filter(|c| !c.is_whitespace()));
        low.clear();
        low.extend(trimmed.chars().filter(|c| !c.is_whitespace()));
        low.make_ascii_lowercase();
        let suspicious_getfenv = code_compact.contains("getfenv(")
            || code_compact.contains("setfenv(")
            || low.contains("[\"getfenv\"]")
            || low.contains("['getfenv']");
        let suspicious_loadstring = code_compact.contains("loadstring(");
        let suspicious_byte_escape = trimmed.contains("\\114\\101\\113")
            || low.contains("\\x72\\x65\\x71")
            || code_compact.contains("string.char(114,101,113");
        let suspicious_insert =
            code_compact.contains("InsertService:LoadAsset(") || code_compact.contains(":LoadAsset(");
        let suspicious_numeric_require = has_numeric_require(&code_only);

        if suspicious_getfenv
            || suspicious_loadstring
            || suspicious_byte_escape
            || suspicious_insert
            || suspicious_numeric_require
        {
            let reason = if suspicious_byte_escape || suspicious_getfenv {
                "Obfuscated getfenv/byte-escape dynamic loader detected (classic Roblox free-model backdoor)."
            } else if suspicious_numeric_require {
                "Dynamic require(<numericAssetId>) loads external third-party code at runtime."
            } else if suspicious_loadstring {
                "Dynamic loadstring() execution detected."
            } else {
                "Dynamic InsertService:LoadAsset() detected."
            };
            findings.push(Finding {
                rule_id: "ARB-005".into(),
                title: "Obfuscated backdoor or external asset loader".into(),
                category: "Supply Chain".into(),
                severity: Severity::Critical,
                confidence: Confidence::HighStatic,
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                target_param: None,
                code_excerpt: trimmed.to_string(),
                message: reason.into(),
                remediation: "Quarantine and remove the script or replace external numeric require() with a vendored ModuleScript.".into(),
                remaining_taint: vec!["UNTRUSTED_CODE_EXEC".into()],
                ast_verified: ast_verified(),
            });
        }
    }
}

fn has_numeric_require(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("require(") {
        let after = rest[pos + "require(".len()..].trim_start();
        let digits: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(|c| c.is_ascii_digit())
            .collect();
        if digits.len() >= 5 {
            return true;
        }
        rest = after;
    }
    false
}

fn check_process_receipt(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let Some(idx) = lines.iter().position(|l| l.contains("ProcessReceipt")) else {
        return;
    };
    let has_purchase_id = src.contains("PurchaseId");
    if !has_purchase_id {
        findings.push(Finding {
            rule_id: "ARB-006".into(),
            title: "ProcessReceipt missing PurchaseId idempotency".into(),
            category: "Economy".into(),
            severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "MarketplaceService.ProcessReceipt does not record or check receiptInfo.PurchaseId, allowing duplicate Developer Product grants across retries.".into(),
            remediation: "Persist receiptInfo.PurchaseId atomically via UpdateAsync before returning Enum.ProductPurchaseDecision.PurchaseGranted.".into(),
            remaining_taint: vec!["NON_IDEMPOTENT_RECEIPT".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_invoke_client(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    if let Some(idx) = lines.iter().position(|l| !l.trim().starts_with("--") && l.contains(":InvokeClient(")) {
        findings.push(Finding {
            rule_id: "ARB-007".into(),
            title: "RemoteFunction:InvokeClient infinite-yield DoS".into(),
            category: "Availability".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "Calling InvokeClient from the server lets a modified client yield forever, leaking server threads or deadlocking game loops.".into(),
            remediation: "Replace server-to-client InvokeClient with asynchronous RemoteEvent:FireClient + server-side timeout tracking.".into(),
            remaining_taint: vec!["UNBOUNDED_CLIENT_YIELD".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_teleport_data(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    // False-positive avoidance: suppress when TeleportData is only a token verified via GetAsync
    if src.contains(":GetAsync(") && (src.contains("TransferStore") || src.contains("MemoryStore")) {
        return;
    }
    if let Some(idx) = lines.iter().position(|l| !l.trim().starts_with("--") && l.contains("TeleportData")) {
        findings.push(Finding {
            rule_id: "ARB-008".into(),
            title: "Client-spoofable TeleportData trust".into(),
            category: "Authorization".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "GetJoinData().TeleportData is transmitted through the client and can be forged; never trust it for items, currency, or permissions.".into(),
            remediation: "Store cross-place state in MemoryStoreService or DataStoreService keyed by player.UserId instead of TeleportData.".into(),
            remaining_taint: vec!["CLIENT_CONTROLLED_JOIN_DATA".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_network_owner(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if let Some(idx) = lines.iter().position(|l| !l.trim().starts_with("--") && l.contains(":SetNetworkOwner(")) {
        // Strip the method name `SetNetworkOwner` so `"Owner"` inside the call doesn't make ARB-009 dead code!
        let without_method = src.replace("SetNetworkOwner", "");
        let low = without_method.to_ascii_lowercase();
        let has_guard = low.contains(".magnitude")
            || low.contains("distance")
            || low.contains("ownerid")
            || low.contains("getattribute(")
            || low.contains("isdescendantof(")
            || low.contains("owner ==")
            || low.contains("owner ~=");
        if !has_guard {
            findings.push(Finding {
                rule_id: "ARB-009".into(),
                title: "Unvalidated SetNetworkOwner authority transfer".into(),
                category: "Physics".into(),
                severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
                message: "Transferring BasePart network ownership inside a remote handler without distance/ownership checks enables fling and teleport abuse.".into(),
                remediation: "Verify player ownership and server-side distance before calling SetNetworkOwner, or keep physics under Server Authority.".into(),
                remaining_taint: vec!["UNVERIFIED_OWNER".into()],
                ast_verified: ast_verified(),
            });
        }
    }
}

fn check_replicated_secrets(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.contains("discord.com/api/webhooks/")
            || low.contains("x-api-key")
            || low.contains("rbx-api-key")
            || low.contains("bearer ")
        {
            findings.push(Finding {
                rule_id: "ARB-010".into(),
                title: "Server secret or webhook exposed in ReplicatedStorage".into(),
                category: "Secrets".into(),
                severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                target_param: None,
                code_excerpt: trimmed.to_string(),
                message: "Credential or webhook URL is stored in client-replicated storage where any player can decompile and abuse it.".into(),
                remediation: "Move secrets into ServerStorage or HttpService:GetSecret() in server-only scripts.".into(),
                remaining_taint: vec!["CLIENT_VISIBLE_SECRET".into()],
                ast_verified: ast_verified(),
            });
            break;
        }
    }
}

fn check_buffer_bounds(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if let Some(idx) = lines.iter().position(|l| !l.trim().starts_with("--") && l.contains("buffer.read")) {
        if !src.contains("buffer.len(") {
            let buf_param = extract_first_call_arg(lines[idx], "buffer.read");
            findings.push(Finding {
                rule_id: "ARB-011".into(),
                title: "Unvalidated binary buffer read on remote payload".into(),
                category: "Networking".into(),
                severity: Severity::High,
                confidence: Confidence::HighStatic,
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                code_excerpt: lines[idx].trim().to_string(),
                target_param: buf_param,
                message: "Handler calls buffer.read* on a client payload without verifying typeof(buf) == \"buffer\" and buffer.len(buf), enabling OOB server errors.".into(),
                remediation: "Validate typeof(buf) == \"buffer\" and buffer.len(buf) >= expectedBytes before reading.".into(),
                remaining_taint: vec!["UNBOUNDED_BUFFER".into()],
                ast_verified: ast_verified(),
            });
        }
    }
}

fn check_cframe_nan(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if let Some(idx) = lines.iter().position(|l| {
        !l.trim().starts_with("--") && (l.contains(":PivotTo(") || l.contains(".CFrame ="))
    }) {
        let checks_finite = src.contains("~= ") && (src.contains(".X") || src.contains("math.huge"));
        if !checks_finite && (src.contains("targetPos") || src.contains("targetCFrame") || src.contains("pos")) {
            findings.push(Finding {
                rule_id: "ARB-012".into(),
                title: "Unvalidated CFrame/Vector3 NaN propagation".into(),
                category: "Physics".into(),
                severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
                message: "Client-supplied Vector3/CFrame is applied to server transforms without verifying all components are finite (non-NaN, non-Inf).".into(),
                remediation: "Validate typeof(pos) == \"Vector3\" and pos == pos and math.abs(pos.X) < 1e4 before applying transforms.".into(),
                remaining_taint: mask_to_labels(TaintMask::MAY_BE_NAN | TaintMask::MAY_BE_INF),
                ast_verified: ast_verified(),
            });
        }
    }
}

fn check_shared_table_race(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !src.contains("task.desynchronize") {
        return;
    }
    let uses_shared = src.contains("SharedTable") || src.to_ascii_lowercase().contains("sharedbalances");
    let atomic_guard = src.contains("SharedTable.update") || src.contains("SharedTable.increment");
    if uses_shared && !atomic_guard {
        let idx = lines
            .iter()
            .position(|l| l.contains("task.desynchronize"))
            .unwrap_or(0);
        findings.push(Finding {
            rule_id: "ARB-013".into(),
            title: "SharedTable / Parallel Luau TOCTOU race".into(),
            category: "Concurrency".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "Desynchronized Parallel Luau code mutates SharedTable without SharedTable.update() or SharedTable.increment(), enabling OS-thread TOCTOU races.".into(),
            remediation: "Use SharedTable.update(tbl, key, function(current) ... end) or synchronize via task.synchronize() before mutating.".into(),
            remaining_taint: vec!["PARALLEL_TOCTOU".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_memory_store_race(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !src.contains("MemoryStoreService") {
        return;
    }
    let has_get_and_set = src.contains(":GetAsync(") && src.contains(":SetAsync(");
    let has_atomic = src.contains(":UpdateAsync(");
    if has_get_and_set && !has_atomic {
        let idx = lines
            .iter()
            .position(|l| l.contains(":SetAsync("))
            .unwrap_or(0);
        findings.push(Finding {
            rule_id: "ARB-014".into(),
            title: "MemoryStoreService lockless cross-server transfer".into(),
            category: "Concurrency".into(),
            severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "MemoryStoreService read-then-write (GetAsync + SetAsync) is not atomic across servers and can duplicate cross-server transfers.".into(),
            remediation: "Replace GetAsync + SetAsync with atomic MemoryStore:UpdateAsync() with a bounded TTL.".into(),
            remaining_taint: vec!["CROSS_SERVER_RACE".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_datastore_pcall(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let uses_datastore = src.contains("DataStoreService")
        || src.contains("GetDataStore")
        || src.contains("GetOrderedDataStore")
        || src.contains("DataStore:SetAsync(");
    if !uses_datastore {
        return;
    }
    if let Some(idx) = lines
        .iter()
        .position(|l| !l.trim().starts_with("--") && l.contains(":SetAsync("))
    {
        if !src.contains("pcall(") && !src.contains("xpcall(") {
            findings.push(Finding {
                rule_id: "ARB-015".into(),
                title: "Unguarded DataStore:SetAsync without pcall".into(),
                category: "DataStore".into(),
                severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
                message: "DataStore:SetAsync is called without pcall(), so throttles or invalid payloads throw unhandled errors and leave partial economy state.".into(),
                remediation: "Wrap DataStore writes in pcall() with retry/backoff or use ProfileStore/UpdateAsync.".into(),
                remaining_taint: vec!["UNHANDLED_DATASTORE_ERROR".into()],
                ast_verified: ast_verified(),
            });
        }
    }
}

fn check_workspace_server_script(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    if script.is_in_workspace && script.exec_context == ExecContext::Server {
        findings.push(Finding {
            rule_id: "ARB-016".into(),
            title: "Active server script embedded inside Workspace".into(),
            category: "Supply Chain".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: 1,
            target_param: None,
            code_excerpt: lines.first().copied().unwrap_or("").trim().to_string(),
            message: "Executable Server Script lives inside Workspace (a common hiding spot for free-model backdoors) instead of ServerScriptService.".into(),
            remediation: "Audit the script source and move legitimate server logic into ServerScriptService.".into(),
            remaining_taint: vec!["WORKSPACE_SERVER_SCRIPT".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_humanoid_trust(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    if let Some(idx) = lines.iter().position(|l| {
        !l.trim().starts_with("--")
            && (l.contains("Humanoid.WalkSpeed") || l.contains("Humanoid.JumpPower"))
            && (l.contains(">") || l.contains("<") || l.contains("=="))
    }) {
        findings.push(Finding {
            rule_id: "ARB-017".into(),
            title: "Client-replicated Humanoid property trust".into(),
            category: "Trust Boundary".into(),
            severity: Severity::Medium,
            confidence: Confidence::Advisory,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: idx + 1,
            code_excerpt: lines[idx].trim().to_string(),
            target_param: None,
            message: "Server checks Humanoid.WalkSpeed/JumpPower inside a remote handler; clients can spoof physics state locally without replicating changes.".into(),
            remediation: "Track authoritative player stats on the server instead of reading Humanoid properties.".into(),
            remaining_taint: vec!["CLIENT_OWNED_HUMANOID".into()],
            ast_verified: ast_verified(),
        });
    }
}

fn check_yield_hazard_toctou(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: impl Fn() -> bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let yield_idx = lines.iter().position(|l| {
        !l.trim().starts_with("--")
            && (l.contains(":GetAsync(")
                || l.contains(":UpdateAsync(")
                || l.contains(":SetAsync(")
                || l.contains(":InvokeClient(")
                || l.contains("TeleportAsync(")
                || l.contains("task.wait("))
    });
    let Some(y_idx) = yield_idx else { return };

    // Only flag when state is mutated AFTER or around the yield
    let mutates_after_yield = lines[y_idx..].iter().any(|l| {
        let low = l.to_ascii_lowercase();
        low.contains("profile.data")
            || low.contains("coins")
            || low.contains("gems")
            || low.contains("inventory.")
            || low.contains("grant(")
            || low.contains("transfer(")
    });
    if !mutates_after_yield {
        return;
    }

    let low = src.to_ascii_lowercase();
    let has_lock = low.contains("inflight")
        || low.contains("in_flight")
        || low.contains("debounce")
        || low.contains("locks[")
        || low.contains("processing[");
    let has_post_yield_liveness = lines[y_idx..].iter().any(|l| {
        l.contains(":IsActive()") || l.contains("player.Parent") || l.contains("Players:GetPlayerByUserId")
    });

    if !has_lock || !has_post_yield_liveness {
        findings.push(Finding {
            rule_id: "ARB-018".into(),
            title: "Async yield-hazard TOCTOU without lock or post-yield liveness check".into(),
            category: "Concurrency".into(),
            severity: Severity::Critical,
            confidence: Confidence::HighStatic,
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line: y_idx + 1,
            target_param: None,
            code_excerpt: lines[y_idx].trim().to_string(),
            message: "Handler mutates economy/profile state across a yielding call without both a per-player inFlight lock and a post-yield Profile:IsActive()/player.Parent check, enabling trade-then-leave and coroutine re-entrancy dupes.".into(),
            remediation: "Guard entry with inFlight[player] and immediately re-verify `if not player.Parent or not profile:IsActive() then return end` after every yielding call.".into(),
            remaining_taint: vec!["YIELD_HAZARD_TOCTOU".into()],
            ast_verified: ast_verified(),
        });
    }
}

pub fn to_sarif_json(report: &ScanReport) -> serde_json::Value {
    let rules: Vec<_> = all_rules()
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.name },
                "fullDescription": { "text": r.summary },
            })
        })
        .collect();

    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.disk_path.as_deref().unwrap_or(&f.roblox_path)
                        },
                        "region": { "startLine": f.line }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Arbiter",
                    "version": "0.1.0",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::write_demo_vulnerable_rbxl;

    #[test]
    fn loader_prefilter_keeps_every_signature_and_resets_between_lines() {
        let script = ScriptUnit {
            id: "test".into(),
            name: "test".into(),
            roblox_path: "test.luau".into(),
            disk_path: None,
            exec_context: ExecContext::Module,
            source: String::new(),
            top_service: "ServerStorage".into(),
            disabled: false,
            is_in_workspace: false,
        };
        let positives = [
            "getfenv()",
            "se\u{2003}tfenv ()",
            r#"x [ "GETFENV" ]"#,
            "x['GetFenv']",
            "load\tstring ()",
            r#"x = "\114\101\113""#,
            r#"x = "\X72 \X65 \X71""#,
            "string . char (114, 101, 113)",
            "service: LoadAsset ()",
            "require(\u{2002}1_23_45)",
        ];
        // Each short negative still has the markers needed to reach
        // normalization. Any previous match left in scratch would be visible.
        let mut lines = Vec::new();
        for positive in positives {
            lines.extend([positive, "f()", "g('猫')", r#"f("require(12345)")"#]);
        }
        lines.extend(["require(1234)", "require (12345)", r#"f("loadstring()")"#]);
        let mut findings = Vec::new();
        check_backdoors(&script, &lines, || false, &mut findings);
        assert_eq!(findings.len(), positives.len());
        for (i, (finding, expected)) in findings.iter().zip(positives).enumerate() {
            assert_eq!(finding.line, 4 * i + 1);
            assert_eq!(finding.code_excerpt, expected);
        }
    }

    #[test]
    fn detects_all_three_demo_rbxl_exploits() {
        let tmp = std::env::temp_dir().join("arbiter_taint_demo.rbxl");
        write_demo_vulnerable_rbxl(&tmp).expect("write demo");
        let graph = ProjectGraph::load(&tmp).expect("load demo");
        let _ = std::fs::remove_file(&tmp);

        let report = scan_project(&graph);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"ARB-001"), "expected ARB-001 in {:?}", ids);
        assert!(ids.contains(&"ARB-002"), "expected ARB-002 in {:?}", ids);
        assert!(ids.contains(&"ARB-005"), "expected ARB-005 in {:?}", ids);
    }

    #[test]
    fn detects_niche_invoke_client_and_teleport_data() {
        let graph = ProjectGraph {
            target_name: "niche".into(),
            source_format: "test".into(),
            scripts: vec![ScriptUnit {
                id: "1".into(),
                name: "Niche.server.luau".into(),
                roblox_path: "ServerScriptService/Niche.server.luau".into(),
                disk_path: None,
                exec_context: ExecContext::Server,
                source: r#"
local data = player:GetJoinData().TeleportData
local ok = CheckRemote:InvokeClient(player)
"#
                .into(),
                top_service: "ServerScriptService".into(),
                disabled: false,
                is_in_workspace: false,
            }],
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: Default::default(),
        };
        let report = scan_project(&graph);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"ARB-007"));
        assert!(ids.contains(&"ARB-008"));
        assert!(report.coverage_ledger.total_surfaces >= 1);
    }

    #[test]
    fn inline_waivers_respect_expiry_and_arb018_yield_toctou() {
        let graph = ProjectGraph {
            target_name: "waivers".into(),
            source_format: "test".into(),
            scripts: vec![ScriptUnit {
                id: "1".into(),
                name: "Trade.server.luau".into(),
                roblox_path: "ServerScriptService/Trade.server.luau".into(),
                disk_path: None,
                exec_context: ExecContext::Server,
                source: r#"
ConfirmTrade.OnServerEvent:Connect(function(player, tradeId)
    -- arbiter-ignore ARB-007: legacy lobby prompt expires=9999-06-01
    local ack = PromptRemote:InvokeClient(player)
    local data = Store:GetAsync(player.UserId)
    profile.Data.Coins += 500
end)
"#
                .into(),
                top_service: "ServerScriptService".into(),
                disabled: false,
                is_in_workspace: false,
            }],
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: true,
            config: Default::default(),
        };
        let report = scan_project(&graph);
        assert!(report.waived_findings.iter().any(|w| w.rule_id == "ARB-007"));
        assert!(!report.findings.iter().any(|f| f.rule_id == "ARB-007"));
        assert!(report.findings.iter().any(|f| f.rule_id == "ARB-018"));
    }
}
