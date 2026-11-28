use bitflags::bitflags;
use arbiter_adapters::{discover_remotes, DiscoveredRemote};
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

const TODAY_ISO: &str = "2026-11-27";

pub fn scan_project(graph: &ProjectGraph) -> ScanReport {
    scan_project_with_diff(graph, None, None)
}

pub fn scan_project_with_diff(
    graph: &ProjectGraph,
    diff_base: Option<String>,
    changed_files: Option<&[String]>,
) -> ScanReport {
    let remotes = discover_remotes(graph);
    let mut raw_findings = Vec::new();

    for script in &graph.scripts {
        if script.disabled {
            continue;
        }
        analyze_script(script, graph, &mut raw_findings);
    }

    // Apply auditable inline waivers (`-- arbiter-ignore ARB-XXX: reason expires=YYYY-MM-DD`)
    let mut findings = Vec::new();
    let mut waived_findings = Vec::new();
    for mut f in raw_findings {
        if let Some(script) = graph.scripts.iter().find(|s| s.roblox_path == f.roblox_path) {
            if let Some((reason, expires)) = find_inline_waiver(&script.source, f.line, &f.rule_id) {
                let is_expired = expires
                    .as_deref()
                    .map(|exp| exp < TODAY_ISO)
                    .unwrap_or(false);
                if !is_expired {
                    waived_findings.push(WaivedFinding {
                        rule_id: f.rule_id,
                        roblox_path: f.roblox_path,
                        line: f.line,
                        reason,
                        expires,
                    });
                    continue;
                } else {
                    f.message.push_str(&format!(
                        " [EXPIRED WAIVER: expired {}]",
                        expires.unwrap_or_default()
                    ));
                }
            }
        }
        findings.push(f);
    }

    // Optional differential filter (--diff <base-ref>)
    if let Some(changed) = changed_files {
        findings.retain(|f| {
            let candidate = f.disk_path.as_deref().unwrap_or(&f.roblox_path);
            let norm = candidate.replace('\\', "/");
            changed.iter().any(|c| {
                let c_norm = c.replace('\\', "/");
                norm.ends_with(&c_norm) || c_norm.ends_with(&norm)
            })
        });
    }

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

fn find_inline_waiver(source: &str, line: usize, rule_id: &str) -> Option<(String, Option<String>)> {
    let lines: Vec<&str> = source.lines().collect();
    let idx = line.saturating_sub(1);
    let check_indices = if idx > 0 { vec![idx, idx - 1] } else { vec![idx] };
    for i in check_indices {
        let Some(l) = lines.get(i) else { continue };
        let Some(pos) = l.find("arbiter-ignore") else { continue };
        let rest = l[pos + "arbiter-ignore".len()..].trim();
        if !rest.starts_with(rule_id) {
            continue;
        }
        let after_id = rest[rule_id.len()..].trim().trim_start_matches(':').trim();
        let (reason, expires) = if let Some(exp_pos) = after_id.find("expires=") {
            let r = after_id[..exp_pos].trim().to_string();
            let e = after_id[exp_pos + "expires=".len()..]
                .split_whitespace()
                .next()
                .map(|s| s.to_string());
            (r, e)
        } else {
            (after_id.to_string(), None)
        };
        return Some((
            if reason.is_empty() {
                "Inline waiver".to_string()
            } else {
                reason
            },
            expires,
        ));
    }
    None
}

fn build_coverage_ledger(
    remotes: &[DiscoveredRemote],
    findings: &[Finding],
    waived: &[WaivedFinding],
) -> CoverageLedger {
    let mut entries = Vec::new();
    let mut verified_safe = 0;
    let mut vulnerable = 0;
    let mut waived_count = 0;

    // Group remote start lines per source_path so multi-handler scripts attribute
    // findings to the specific handler whose line span contains the finding.
    let mut lines_by_script: std::collections::HashMap<&str, Vec<usize>> =
        std::collections::HashMap::new();
    for r in remotes {
        lines_by_script
            .entry(r.source_path.as_str())
            .or_default()
            .push(r.line);
    }
    for v in lines_by_script.values_mut() {
        v.sort_unstable();
        v.dedup();
    }

    for r in remotes {
        let same_script_lines = lines_by_script.get(r.source_path.as_str());
        let is_multi_handler = same_script_lines.map(|v| v.len() > 1).unwrap_or(false);
        let first_handler_line = same_script_lines.and_then(|v| v.first().copied());
        let next_handler_line = same_script_lines.and_then(|v| {
            v.iter().copied().find(|&l| l > r.line)
        });
        let matches_span = |line: usize| -> bool {
            if !is_multi_handler {
                return true;
            }
            // Script-level findings reported before the first handler (e.g. line 1 ARB-016/ARB-005)
            // apply to the script's surfaces so `ledger --strict` never drops them.
            if let Some(first) = first_handler_line {
                if line < first {
                    return true;
                }
            }
            if line < r.line {
                return false;
            }
            match next_handler_line {
                Some(next) => line < next,
                None => true,
            }
        };

        let matching_findings: Vec<String> = findings
            .iter()
            .filter(|f| {
                (f.roblox_path == r.source_path || f.roblox_path.ends_with(&r.source_path))
                    && matches_span(f.line)
            })
            .map(|f| f.rule_id.clone())
            .collect();
        let matching_waived = waived.iter().any(|w| {
            (w.roblox_path == r.source_path || w.roblox_path.ends_with(&r.source_path))
                && matches_span(w.line)
        });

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
    let params_slice = if let Some(pos) = src.find("function(") {
        let rest = &src[pos + "function(".len()..];
        rest.find(')').map(|end| &rest[..end])
    } else if let Some(pos) = src.find("function ") {
        // Named methods such as Knit `function ShopService.Client:BuyItem(player, itemId, qty)`
        let after_fn = &src[pos + "function ".len()..];
        let first_line = after_fn.lines().next().unwrap_or(after_fn);
        first_line.find('(').and_then(|open| {
            let rest = &first_line[open + 1..];
            rest.find(')').map(|end| &rest[..end])
        })
    } else {
        None
    };

    if let Some(raw_params) = params_slice {
        let all_params: Vec<String> = raw_params
            .split(',')
            .filter_map(|p| {
                let name = p.split(':').next()?.trim();
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();
        // ByteNet `.listen(function(data, player))` passes client payload first and `player` second.
        if src.contains(".listen(") {
            return match all_params.len() {
                0 => Vec::new(),
                1 => all_params,
                _ => all_params[..1].to_vec(),
            };
        }
        // Skip sender (`player`), or both `self` and `player` for dot-defined methods `fn Svc.Client.Foo(self, player, ...)`
        let skip_count = if all_params.first().map(String::as_str) == Some("self") {
            2
        } else {
            1
        };
        return all_params.into_iter().skip(skip_count).collect();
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

fn extract_enclosing_handler_client_params(lines: &[&str], target_idx: usize) -> Vec<String> {
    let start = target_idx.min(lines.len().saturating_sub(1));
    for i in (0..=start).rev() {
        let line = lines[i];
        let is_handler = !line.contains(":Wait()")
            && (line.contains(".OnServerEvent")
                || line.contains(".OnServerInvoke")
                || line.contains(".Triggered:Connect")
                || line.contains(".MouseClick:Connect")
                || line.contains(".listen(")
                || line.contains(".SetCallback(")
                || line.contains(".Client:"));
        if is_handler {
            let slice = lines[i..=start].join("\n");
            return extract_first_handler_client_params(&slice);
        }
    }
    extract_first_handler_client_params(&lines.join("\n"))
}

fn strip_string_literals_for_code_scan(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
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
    out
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

/// Returns true if `code` accesses a field on standalone identifier `ident` (e.g. `data.quantity`),
/// ignoring suffix matches like `limits.default_units.step` for `units`.
fn contains_field_access(code: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = code.as_bytes();
    let ib = ident.as_bytes();
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i + ib.len() < bytes.len() {
        if &bytes[i..i + ib.len()] == ib && bytes[i + ib.len()] == b'.' {
            let before_ok = i == 0 || (!is_id(bytes[i - 1]) && bytes[i - 1] != b'.');
            if before_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn analyze_script(script: &ScriptUnit, graph: &ProjectGraph, findings: &mut Vec<Finding>) {
    let ast_verified = full_moon::parse(&script.source).is_ok();
    let clean_source = strip_comments_preserving_lines(&script.source);
    let mut clean_script = script.clone();
    clean_script.source = clean_source;
    let lines: Vec<&str> = clean_script.source.lines().collect();

    // ARB-005: Backdoors (checked in ALL scripts, especially Workspace free models)
    check_backdoors(&clean_script, &lines, ast_verified, findings);

    // ARB-010: Secrets leaked in ReplicatedStorage or Client scripts
    if clean_script.top_service.eq_ignore_ascii_case("ReplicatedStorage")
        || clean_script.exec_context == ExecContext::Client
    {
        check_replicated_secrets(&clean_script, &lines, ast_verified, findings);
    }

    // Server & shared module checks
    if clean_script.exec_context != ExecContext::Client {
        check_economy_nan(&clean_script, &lines, ast_verified, &graph.config.sanitizers, findings);
        check_utf8_datastore(&clean_script, &lines, ast_verified, &graph.config.sanitizers, findings);
        check_race_condition(&clean_script, &lines, ast_verified, findings);
        check_missing_distance(&clean_script, &lines, ast_verified, findings);
        check_process_receipt(&clean_script, &lines, ast_verified, findings);
        check_invoke_client(&clean_script, &lines, ast_verified, findings);
        check_teleport_data(&clean_script, &lines, ast_verified, findings);
        check_network_owner(&clean_script, &lines, ast_verified, findings);
        check_buffer_bounds(&clean_script, &lines, ast_verified, findings);
        check_cframe_nan(&clean_script, &lines, ast_verified, findings);
        check_shared_table_race(&clean_script, &lines, ast_verified, findings);
        check_memory_store_race(&clean_script, &lines, ast_verified, findings);
        check_datastore_pcall(&clean_script, &lines, ast_verified, findings);
        check_workspace_server_script(&clean_script, &lines, ast_verified, findings);
        if !graph.server_authority {
            check_humanoid_trust(&clean_script, &lines, ast_verified, findings);
        }
        check_yield_hazard_toctou(&clean_script, &lines, ast_verified, findings);
    }
}

fn is_handler_start_line(line: &str) -> bool {
    line.contains(".OnServerEvent")
        || line.contains(".OnServerInvoke")
        || line.contains(".Triggered")
        || line.contains(".MouseClick")
        || line.contains(".listen(")
        || line.contains(".SetCallback(")
        || line.contains(".Client:")
}

fn extract_handler_blocks(lines: &[&str]) -> Vec<(usize, usize)> {
    if lines.is_empty() {
        return Vec::new();
    }
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| if is_handler_start_line(l) { Some(i) } else { None })
        .collect();
    if starts.is_empty() {
        return vec![(0, lines.len() - 1)];
    }
    let mut blocks = Vec::with_capacity(starts.len());
    for (idx, &start) in starts.iter().enumerate() {
        let end = starts
            .get(idx + 1)
            .map(|&next| next.saturating_sub(1))
            .unwrap_or(lines.len() - 1);
        blocks.push((start, end.max(start)));
    }
    blocks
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
    ast_verified: bool,
    custom_sanitizers: &[String],
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) || has_custom_sanitizer(src, custom_sanitizers) {
        return;
    }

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

    for (block_start, block_end) in extract_handler_blocks(lines) {
        let block_lines = &lines[block_start..=block_end];
        let block_src = block_lines.join("\n");
        if has_custom_sanitizer(&block_src, custom_sanitizers) {
            continue;
        }
        let rel_sink = block_lines.iter().position(|l| {
            let low = l.to_ascii_lowercase();
            (low.contains("coins")
                || low.contains("gems")
                || low.contains("cash")
                || low.contains("gold")
                || low.contains("inventory.grant")
                || low.contains("price *"))
                && (low.contains("-=") || low.contains("+=") || low.contains('*') || low.contains("grant"))
        });
        let Some(rel_idx) = rel_sink else { continue };
        let idx = block_start + rel_idx;

        let cparams = extract_enclosing_handler_client_params(lines, idx);
        // Skip handlers with no client parameters at all (e.g. ClaimDaily(player))
        // unless the script has no handler header (single-function module).
        if cparams.is_empty() && is_handler_start_line(lines[block_start]) {
            continue;
        }
        let sink_no_idx = strip_brackets(lines[idx]);
        // Map each tainted identifier (client param or local alias) back to its root client parameter.
        // Bracketed table lookups (e.g. `REWARD_TABLE[itemId]`) are stripped so server catalogs stay safe.
        let mut tainted_map: Vec<(String, String)> = cparams
            .iter()
            .map(|p| (p.clone(), p.clone()))
            .collect();
        for l in block_lines {
            let trimmed = l.trim();
            if let Some(rest) = trimmed.strip_prefix("local ") {
                if let Some((lhs, rhs)) = rest.split_once('=') {
                    let alias = lhs.split(':').next().unwrap_or("").trim();
                    let clean_rhs = strip_brackets(rhs);
                    if !alias.is_empty()
                        && alias.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !tainted_map.iter().any(|(id, _)| id == alias)
                    {
                        if let Some((_, root)) = tainted_map
                            .iter()
                            .find(|(id, _)| contains_ident(&clean_rhs, id))
                            .cloned()
                        {
                            tainted_map.push((alias.to_string(), root));
                        }
                    }
                }
            }
        }

        // Resolve target_param via the sink line or arithmetic lines (including aliases),
        // and omit target_param when the parameter is a struct/table (e.g. ByteNet `data.quantity`)
        // so `arbiter-patcher` never inserts a scalar `typeof(data) ~= "number"` guard on a table.
        let target_param: Option<String> = tainted_map
            .iter()
            .find(|(id, _)| contains_ident(&sink_no_idx, id))
            .map(|(_, root)| root)
            .or_else(|| {
                tainted_map
                    .iter()
                    .find(|(id, _)| {
                        block_lines.iter().any(|l| {
                            let clean_l = strip_brackets(l);
                            contains_ident(&clean_l, id)
                                && (clean_l.contains('*')
                                    || clean_l.contains("-=")
                                    || clean_l.contains("+=")
                                    || clean_l.contains("<= 0")
                                    || clean_l.contains("< 1"))
                        })
                    })
                    .map(|(_, root)| root)
            })
            .or_else(|| cparams.last())
            .filter(|p| !contains_field_access(&block_src, p))
            .cloned();

        let param_used_in_math = if tainted_map.is_empty() {
            true
        } else {
            block_lines.iter().any(|l| {
                let clean_l = strip_brackets(l);
                tainted_map.iter().any(|(id, _)| contains_ident(&clean_l, id))
                    && (clean_l.contains('*')
                        || clean_l.contains("-=")
                        || clean_l.contains("+=")
                        || clean_l.contains('/')
                        || clean_l.contains("grant"))
            })
        };
        if !param_used_in_math && is_handler_start_line(lines[block_start]) {
            continue;
        }

        let mut mask = TaintMask::UNTRUSTED_TYPE
            | TaintMask::MAY_BE_NAN
            | TaintMask::MAY_BE_INF
            | TaintMask::MAY_BE_NEGATIVE
            | TaintMask::MAY_BE_FRACTIONAL;

        if (block_src.contains("typeof(") || block_src.contains("type("))
            && block_src.contains("\"number\"")
        {
            mask.remove(TaintMask::UNTRUSTED_TYPE);
        }
        let compact: String = block_src.chars().filter(|c| !c.is_whitespace()).collect();
        let has_param_nan = target_param
            .as_deref()
            .map(|p| compact.contains(&format!("{p}~={p}")) || compact.contains(&format!("{p}=={p}")))
            .unwrap_or(false);
        if has_param_nan
            || block_src.contains("~= qty")
            || block_src.contains("~= amount")
            || block_src.contains("~= count")
            || block_src.contains("math.isnan")
            || block_src.contains("math.isfinite")
            || block_src.contains("x ~= x")
        {
            mask.remove(TaintMask::MAY_BE_NAN);
        }
        if block_src.contains("math.huge")
            || block_src.contains("math.isfinite")
            || block_src.contains("math.clamp")
            || block_src.contains("> 99")
            || block_src.contains("> 100")
        {
            mask.remove(TaintMask::MAY_BE_INF);
        }
        if block_src.contains("<= 0") || block_src.contains("< 1") {
            mask.remove(TaintMask::MAY_BE_NEGATIVE);
        }
        if block_src.contains("math.floor(") {
            mask.remove(TaintMask::MAY_BE_FRACTIONAL);
        }

        if mask.contains(TaintMask::MAY_BE_NAN) || mask.contains(TaintMask::UNTRUSTED_TYPE) {
            let report_idx = lines[block_start..=idx]
                .iter()
                .position(|l| l.contains("<= 0") && !l.contains("typeof("))
                .map(|rel| block_start + rel)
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
                ast_verified,
            });
        }
    }
}

fn check_utf8_datastore(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    custom_sanitizers: &[String],
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) || has_custom_sanitizer(src, custom_sanitizers) {
        return;
    }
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
            ast_verified,
        });
    }
}

fn check_race_condition(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
    for (block_start, block_end) in extract_handler_blocks(lines) {
        let block_lines = &lines[block_start..=block_end];
        let block_low = block_lines.join("\n").to_ascii_lowercase();
        let is_trade_or_claim =
            block_low.contains("trade") || block_low.contains("claim") || block_low.contains("redeem");
        let yield_rel = block_lines.iter().position(|l| {
            l.contains("task.wait(") || l.contains(":UpdateAsync(") || l.contains(":SetAsync(")
        });
        let has_lock = block_low.contains("debounce")
            || block_low.contains("inflight")
            || block_low.contains("in_flight")
            || block_low.contains("locks[")
            || block_low.contains("processing[")
            || block_low.contains("locked");

        if is_trade_or_claim && !has_lock {
            if let Some(rel) = yield_rel {
                let idx = block_start + rel;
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
                    ast_verified,
                });
            }
        }
    }
}

fn check_missing_distance(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    let has_interaction = has_remote_entry(src)
        || src.contains(".Triggered")
        || src.contains(".MouseClick");
    if !has_interaction {
        return;
    }
    for (block_start, block_end) in extract_handler_blocks(lines) {
        let block_lines = &lines[block_start..=block_end];
        let block_low = block_lines.join("\n").to_ascii_lowercase();
        let mutates_state = block_low.contains("coins")
            || block_low.contains("gems")
            || block_low.contains("cash")
            || block_low.contains("gold")
            || block_low.contains("pets")
            || block_low.contains("leaderstats")
            || block_low.contains("inventory")
            || block_low.contains("grant")
            || block_low.contains("reward")
            || block_low.contains("+=")
            || block_low.contains("-=");
        let is_world_action = block_low.contains("chest")
            || block_low.contains("pickup")
            || block_low.contains("collect")
            || block_low.contains("harvest")
            || ((block_low.contains(".triggered") || block_low.contains(".mouseclick"))
                && mutates_state);
        let has_dist_check = block_low.contains(".magnitude")
            || block_low.contains("distance")
            || block_low.contains("getpivot");

        if is_world_action && !has_dist_check {
            findings.push(Finding {
                rule_id: "ARB-004".into(),
                title: "Missing server-side distance check".into(),
                category: "Authorization".into(),
                severity: Severity::High,
                confidence: Confidence::HighStatic,
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: block_start + 1,
                code_excerpt: lines[block_start].trim().to_string(),
                target_param: None,
                message: "World pickup/chest/prompt handler grants rewards without verifying server-side HumanoidRootPart distance.".into(),
                remediation: "Compute (root.Position - target.Position).Magnitude <= MAX_INTERACT_STUDS on the server before granting rewards.".into(),
                remaining_taint: mask_to_labels(TaintMask::UNVERIFIED_DIST),
                ast_verified,
            });
        }
    }
}

fn check_backdoors(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") {
            continue;
        }
        let code_only = strip_string_literals_for_code_scan(trimmed);
        let code_compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let low = compact.to_ascii_lowercase();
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
                ast_verified,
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
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_invoke_client(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_teleport_data(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_network_owner(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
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
                ast_verified,
            });
        }
    }
}

fn check_replicated_secrets(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
                ast_verified,
            });
            break;
        }
    }
}

fn check_buffer_bounds(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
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
                ast_verified,
            });
        }
    }
}

fn check_cframe_nan(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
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
                ast_verified,
            });
        }
    }
}

fn check_shared_table_race(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_memory_store_race(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_datastore_pcall(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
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
                ast_verified,
            });
        }
    }
}

fn check_workspace_server_script(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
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
            ast_verified,
        });
    }
}

fn check_humanoid_trust(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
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
            ast_verified,
        });
    }
}

fn check_yield_hazard_toctou(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
    for (block_start, block_end) in extract_handler_blocks(lines) {
        let block_lines = &lines[block_start..=block_end];
        let yield_rel = block_lines.iter().position(|l| {
            !l.trim().starts_with("--")
                && (l.contains(":GetAsync(")
                    || l.contains(":UpdateAsync(")
                    || l.contains(":SetAsync(")
                    || l.contains(":InvokeClient(")
                    || l.contains("TeleportAsync(")
                    || l.contains("task.wait("))
        });
        let Some(y_rel) = yield_rel else { continue };
        let y_idx = block_start + y_rel;

        // Only flag when state is mutated AFTER or around the yield within THIS handler
        let mutates_after_yield = block_lines[y_rel..].iter().any(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("profile.data")
                || low.contains("coins")
                || low.contains("gems")
                || low.contains("inventory.")
                || low.contains("grant(")
                || low.contains("transfer(")
        });
        if !mutates_after_yield {
            continue;
        }

        let block_low = block_lines.join("\n").to_ascii_lowercase();
        let has_lock = block_low.contains("inflight")
            || block_low.contains("in_flight")
            || block_low.contains("debounce")
            || block_low.contains("locks[")
            || block_low.contains("processing[");
        let has_post_yield_liveness = block_lines[y_rel..].iter().any(|l| {
            l.contains(":IsActive()")
                || l.contains("player.Parent")
                || l.contains("Players:GetPlayerByUserId")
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
                ast_verified,
            });
        }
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
    -- arbiter-ignore ARB-007: legacy lobby prompt expires=2027-06-01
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
