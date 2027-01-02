use arbiter_adapters::{discover_remotes, AdapterKind, DiscoveredRemote, SurfaceOrigin};
use arbiter_dom::{ExecContext, ProjectGraph, ScriptUnit};
mod asset_provenance;
mod ast_taint;
use ast_rules::{Receipt, StructRule};
use ast_taint::{AstRule, HandlerSpan};
mod ast_load;
mod ast_outcome;
mod ast_rules;
mod directory;
mod gates;
mod parse_guard;
mod waivers;

pub use directory::DirectoryCache;

use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};

pub use parse_guard::{estimate_nesting_depth, luau_parses, MAX_PARSE_NESTING};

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
    /// Worth a look but not a vulnerability: for example ARB-005 on an
    /// `InsertService:LoadAsset` whose ids are all the game's own constants. Info
    /// findings never mark a surface vulnerable, never fail `--fail-on-critical`, and
    /// are never auto-patched.
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Info => "Info",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Info => "note",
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
    /// Stable id of the [`ScriptUnit`] this finding belongs to. Unlike `roblox_path`,
    /// it stays unique when sibling instances share a name.
    #[serde(default)]
    pub script_id: String,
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
    #[serde(default)]
    pub script_id: String,
    pub roblox_path: String,
    pub line: usize,
    pub reason: String,
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SurfaceStatus {
    /// A handler was found and analyzed, and no finding falls inside it.
    VerifiedSafe,
    /// At least one unwaived finding falls inside the handler.
    Vulnerable,
    /// Every finding inside the handler is covered by a valid waiver.
    Waived,
    /// The surface exists (place instance, IDL event, packet definition) but no server
    /// handler for it was found in the scanned sources, so nothing was verified. Either
    /// it is unused, or it is handled by code Arbiter cannot see.
    NoHandlerFound,
    /// The handler forwards client input to a function looked up by a client-chosen
    /// key (`handlers[action](player, payload)`), and none of the functions in that
    /// table were found, so what the client can reach was not verified.
    DispatcherUnresolved,
    /// The runtime (`arbiter confirm`) ran the game and reproduced an exploit through
    /// this surface; the entry's `replay` names the file that shows it again.
    Confirmed,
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
    #[serde(default)]
    pub origin: SurfaceOrigin,
    /// Lines of the handler code the status was derived from, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_lines: Option<(usize, usize)>,
    /// For [`SurfaceStatus::Confirmed`]: the replay file of the exploit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub total_surfaces: usize,
    pub verified_safe: usize,
    pub vulnerable: usize,
    pub waived: usize,
    /// Surfaces with status [`SurfaceStatus::NoHandlerFound`].
    #[serde(default)]
    pub no_handler: usize,
    /// Surfaces with status [`SurfaceStatus::DispatcherUnresolved`].
    #[serde(default)]
    pub dispatcher_unresolved: usize,
    /// Surfaces with status [`SurfaceStatus::Confirmed`].
    #[serde(default)]
    pub confirmed: usize,
    /// Findings in scripts that host handlers but outside every handler's code (for
    /// example in module-level code). They cannot be pinned to one surface.
    #[serde(default)]
    pub unattributed_findings: usize,
    /// `true` when no surface is vulnerable or an unresolved dispatcher and no finding
    /// is unattributed. Surfaces without a handler do not count against it; see
    /// `no_handler`.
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
            summary: "World interaction remote trusts client pickup/chest/hit trigger without checking HumanoidRootPart Magnitude on the server; ClickDetector, prompt-hold, DragDetector and Touched rewards too, since the engine checks distance only for ProximityPrompt.Triggered. Sell/buy/claim remotes tied to a stall, NPC or pad get a Medium advisory variant.",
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
            summary: "A ProcessReceipt or BindReceiptHandler callback grants Developer Product rewards without checking PurchaseId deduplication.",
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
        RuleMetadata {
            id: "ARB-019",
            name: "Client-authoritative outcome",
            category: "Economy",
            severity: Severity::Medium,
            summary: "A client-reported result (timing cursor, hits, score, accuracy) picks a reward tier, multiplier or luck roll, even when clamped, with no server-side recompute.",
        },
        RuleMetadata {
            id: "ARB-020",
            name: "Client text used as a Lua pattern",
            category: "Availability",
            severity: Severity::High,
            summary: "A client string is the pattern of string.find/match/gmatch/gsub without plain = true or escaping; a short backtracking pattern freezes the server for every player.",
        },
        RuleMetadata {
            id: "ARB-021",
            name: "Client-sized allocation or loop",
            category: "Availability",
            severity: Severity::Medium,
            summary: "A client number sizes string.rep, table.create, buffer.create or a numeric for loop with no upper bound, or a client table is walked recursively with no depth limit, so one request can exhaust server memory or time.",
        },
        RuleMetadata {
            id: "ARB-022",
            name: "Purchase granted from a prompt-finished signal",
            category: "Economy",
            severity: Severity::Critical,
            summary: "A PromptProductPurchaseFinished or PromptPurchaseFinished handler grants rewards (Critical; the client can fake these events), or a PromptGamePassPurchaseFinished handler grants without UserOwnsGamePassAsync (High).",
        },
        RuleMetadata {
            id: "ARB-023",
            name: "Client value can break the player's save",
            category: "DataStore",
            severity: Severity::High,
            summary: "A client value or table key goes into saved data without a type check (or a client number without NaN and infinity checks), so an Instance, a table with NaN or nil keys, or a non-finite number can make the save fail or corrupt the data; or a client picks any key to add to saved data, so it can grow past the DataStore size limit.",
        },
        RuleMetadata {
            id: "ARB-024",
            name: "Client-authoritative damage or health change",
            category: "Combat",
            severity: Severity::High,
            summary: "A client value sets the amount of Humanoid:TakeDamage or a Health write, or a client-chosen Humanoid takes damage with no server-side distance or raycast check in the handler.",
        },
        RuleMetadata {
            id: "ARB-025",
            name: "Remote acts on an unverified client-supplied Instance",
            category: "Authorization",
            severity: Severity::High,
            summary: "A handler destroys, kicks, reparents or edits an Instance the client chose (or found from a client value) without checking where it lives (IsDescendantOf, Parent ==, GetPlayerFromCharacter) or the sender's permission.",
        },
        RuleMetadata {
            id: "ARB-026",
            name: "Competing ProcessReceipt or OnServerInvoke callbacks",
            category: "Monetization",
            severity: Severity::High,
            summary: "MarketplaceService.ProcessReceipt is assigned in more than one server script, or a RemoteFunction's OnServerInvoke is assigned more than once; only the last assignment runs, so purchases handled by the others are never granted, or the checks in the replaced callback never run.",
        },
        RuleMetadata {
            id: "ARB-027",
            name: "Unvalidated client data relayed with FireAllClients",
            category: "Trust Boundary",
            severity: Severity::Medium,
            summary: "Advisory: a client value is rebroadcast to every client with no type check, so the server relays crafted tables, huge strings or NaN to every player.",
        },
        RuleMetadata {
            id: "ARB-028",
            name: "Client-chosen DataStore key",
            category: "DataStore",
            severity: Severity::High,
            summary: "A client value picks the key of a DataStore or MemoryStore read or write, and the key is not built from the sender's UserId or checked against keys the sender owns, so one player can read, overwrite or wipe another's data.",
        },
        RuleMetadata {
            id: "ARB-029",
            name: "Client text shown to other players without filtering",
            category: "Compliance",
            severity: Severity::High,
            summary: "A client string reaches FireAllClients, MessagingService:PublishAsync or a .Text write without TextService:FilterStringAsync; Roblox removes experiences that show unfiltered user text.",
        },
        RuleMetadata {
            id: "ARB-030",
            name: "Client-chosen URL in a server HTTP request",
            category: "Networking",
            severity: Severity::High,
            summary: "A client value sets the URL of HttpService:GetAsync, PostAsync or RequestAsync, so a client can send the game's servers' requests to any host or spend the shared HTTP budget.",
        },
        RuleMetadata {
            id: "ARB-031",
            name: "Purchase check not repeated in the receipt",
            category: "Monetization",
            severity: Severity::Medium,
            summary: "A same-script check (blockReason, canBuy) gates PromptProductPurchase but ProcessReceipt grants without running it, so a second prompt or changed state lets a player buy past a one-time or per-period limit.",
        },
        RuleMetadata {
            id: "ARB-032",
            name: "Timed step ended on the client's word",
            category: "Economy",
            severity: Severity::Medium,
            summary: "A handler for a client message such as CinematicDone or RaceFinished moves the player on without checking how much time has passed, in a script that times the step elsewhere, so a client can send it at once and skip the wait.",
        },
        RuleMetadata {
            id: "ARB-033",
            name: "Default data used after a failed load",
            category: "DataStore",
            severity: Severity::High,
            summary: "A pcall'd GetAsync or UpdateAsync falls back to default data on failure as well as for new players, in a script that saves, so an outage makes the next save overwrite the player's real data with defaults.",
        },
        RuleMetadata {
            id: "ARB-034",
            name: "Text filter call outside pcall",
            category: "Compliance",
            severity: Severity::Medium,
            summary: "TextService:FilterStringAsync or a TextFilterResult getter runs outside pcall in a handler; a filter failure stops the handler, and showing the text anyway breaks Roblox's filtering rules.",
        },
        RuleMetadata {
            id: "ARB-035",
            name: "JSONDecode of client text after a state change",
            category: "Availability",
            severity: Severity::Medium,
            summary: "A remote handler changes state and then calls HttpService:JSONDecode outside pcall, so malformed client text stops it halfway through.",
        },
        RuleMetadata {
            id: "ARB-036",
            name: "HTTP request on every remote call with no rate limit",
            category: "Availability",
            severity: Severity::Medium,
            summary: "A remote handler calls HttpService:GetAsync, PostAsync or RequestAsync each time it fires, with no cooldown or budget, so one client can use up the 500 requests per minute that every HTTP feature shares.",
        },
        RuleMetadata {
            id: "ARB-037",
            name: "Chat message metadata trusted on the server",
            category: "Trust Boundary",
            severity: Severity::Medium,
            summary: "A TextChannel.ShouldDeliverCallback reads TextChatMessage.Metadata, which the sender's client sets, to decide delivery.",
        },
    ]
}

/// Today's date as `YYYY-MM-DD` (UTC), used to expire inline waivers.
///
/// `ARBITER_TODAY=YYYY-MM-DD` overrides the clock for reproducible CI runs.
pub fn today_utc_iso() -> String {
    if let Ok(v) = std::env::var("ARBITER_TODAY") {
        if is_iso_date(v.trim()) {
            return v.trim().to_string();
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Converts days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Strict `YYYY-MM-DD` check, so lexicographic comparison of dates is valid.
fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b
        .iter()
        .enumerate()
        .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let year: u32 = s[..4].parse().unwrap_or(0);
    let month: u32 = s[5..7].parse().unwrap_or(0);
    let day: u32 = s[8..10].parse().unwrap_or(0);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days_in_month).contains(&day)
}

/// Normalizes a path for comparison: forward slashes, no leading `./`, no trailing `/`.
fn normalize_path(p: &str) -> String {
    let s = p.replace('\\', "/");
    let mut s = s.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_end_matches('/').to_string()
}

/// True when `suffix` names `full` exactly or is a whole-segment suffix of it
/// (`src/a.luau` matches `/repo/src/a.luau` but not `/repo/src/data.luau`).
fn path_has_suffix(full: &str, suffix: &str) -> bool {
    !suffix.is_empty()
        && (full == suffix
            || (full.len() > suffix.len()
                && full.ends_with(suffix)
                && full.as_bytes()[full.len() - suffix.len() - 1] == b'/'))
}

fn paths_refer_to_same_file(a: &str, b: &str) -> bool {
    path_has_suffix(a, b) || path_has_suffix(b, a)
}

/// Best-effort canonical, normalized form of an on-disk path.
fn canonical_or_normalized(p: &str) -> String {
    std::fs::canonicalize(p)
        .map(|c| normalize_path(&c.to_string_lossy()))
        .unwrap_or_else(|_| normalize_path(p))
}

pub fn scan_project(graph: &ProjectGraph) -> ScanReport {
    scan_project_with_diff(graph, None, None)
}

/// Scans `graph`. When `changed_files` is given, only findings in those files are
/// reported. Entries may be absolute or relative paths; they are matched against
/// each finding's disk path (or Roblox path for place files) on whole path segments.
pub fn scan_project_with_diff(
    graph: &ProjectGraph,
    diff_base: Option<String>,
    changed_files: Option<&[String]>,
) -> ScanReport {
    let mut remotes = discover_remotes(graph);
    let mut raw_findings = Vec::new();

    // Action-dispatch tables first, so every script knows which calls register actions.
    let mut registrars: Vec<ast_taint::Registrar> = Vec::new();
    for script in &graph.scripts {
        if script.disabled || script.exec_context == ExecContext::Client {
            continue;
        }
        for r in ast_taint::find_registrars(&script.source, &script.roblox_path) {
            if !registrars.contains(&r) {
                registrars.push(r);
            }
        }
    }

    let mut handler_spans: HashMap<String, Vec<HandlerSpan>> = HashMap::new();
    for script in &graph.scripts {
        if script.disabled {
            continue;
        }
        let spans = analyze_script(script, graph, &registrars, &mut raw_findings);
        handler_spans.insert(script.id.clone(), spans);
    }
    demote_unlisted_actions(graph, &handler_spans, &mut raw_findings);
    let unresolved_dispatchers = add_action_surfaces(graph, &handler_spans, &mut remotes);
    check_competing_receipts(graph, &mut raw_findings);
    check_competing_invoke_callbacks(graph, &mut raw_findings);

    // Apply auditable inline waivers (`-- arbiter-ignore ARB-XXX: reason expires=YYYY-MM-DD`)
    let today = today_utc_iso();
    let directives_by_id: HashMap<&str, HashMap<usize, waivers::Directive>> = graph
        .scripts
        .iter()
        .map(|s| (s.id.as_str(), waivers::directives(&s.source)))
        .collect();
    let mut findings = Vec::new();
    let mut waived_findings = Vec::new();
    for mut f in raw_findings {
        let directives = directives_by_id.get(f.script_id.as_str());
        if let Some(waiver) = directives.and_then(|d| find_inline_waiver(d, f.line, &f.rule_id)) {
            match waiver.expires.as_deref() {
                Some(exp) if !is_iso_date(exp) => f.message.push_str(&format!(
                    " [INVALID WAIVER IGNORED: expires={exp} is not YYYY-MM-DD]"
                )),
                Some(exp) if exp < today.as_str() => {
                    f.message
                        .push_str(&format!(" [EXPIRED WAIVER: expired {exp}]"));
                }
                _ => {
                    waived_findings.push(WaivedFinding {
                        rule_id: f.rule_id,
                        script_id: f.script_id,
                        roblox_path: f.roblox_path,
                        line: f.line,
                        reason: waiver.reason,
                        expires: waiver.expires,
                    });
                    continue;
                }
            }
        }
        findings.push(f);
    }

    // Optional differential filter (--diff <base-ref>)
    if let Some(changed) = changed_files {
        let changed: Vec<String> = changed.iter().map(|c| canonical_or_normalized(c)).collect();
        findings.retain(|f| {
            let candidate = match f.disk_path.as_deref() {
                Some(p) => canonical_or_normalized(p),
                None => normalize_path(&f.roblox_path),
            };
            changed
                .iter()
                .any(|c| paths_refer_to_same_file(&candidate, c))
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

    let coverage_ledger = build_coverage_ledger(
        &remotes,
        &findings,
        &waived_findings,
        &handler_spans,
        &unresolved_dispatchers,
    );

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

/// ARB-026 for RemoteFunctions: "only the last definition executes" when a
/// RemoteFunction's `OnServerInvoke` is assigned more than once, so a later handler
/// (often a debug or unvalidated one) silently replaces the checked one. Remotes are
/// matched by instance name, and only names the project spells out (a place instance,
/// or a quoted name in the script) count, so two unrelated locals called `rf` do not.
fn check_competing_invoke_callbacks(graph: &ProjectGraph, findings: &mut Vec<Finding>) {
    let mut by_name: HashMap<String, Vec<(&ScriptUnit, usize, String)>> = HashMap::new();
    for script in &graph.scripts {
        if script.disabled
            || script.exec_context == ExecContext::Client
            || !script.source.contains("OnServerInvoke")
        {
            continue;
        }
        let clean = strip_comments_preserving_lines(&script.source);
        for (idx, line) in clean.lines().enumerate() {
            let code = strip_string_literals_for_code_scan(line);
            let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            let Some(pos) = compact.find(".OnServerInvoke=") else {
                continue;
            };
            if compact[pos + ".OnServerInvoke=".len()..].starts_with('=') {
                continue;
            }
            let owner = &compact[..pos];
            let name = owner
                .rsplit(['.', ':', '('])
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == '"' || c == '\'' || c == ')');
            if name.is_empty() {
                continue;
            }
            let spelled = graph.remotes.iter().any(|r| r.name == name)
                || script.source.contains(&format!("\"{name}\""))
                || script.source.contains(&format!("'{name}'"));
            if !spelled {
                continue;
            }
            by_name.entry(name.to_string()).or_default().push((
                script,
                idx + 1,
                line.trim().to_string(),
            ));
        }
    }
    let mut names: Vec<_> = by_name.into_iter().filter(|(_, v)| v.len() > 1).collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, sites) in names {
        let count = sites.len();
        for (script, line, excerpt) in sites {
            findings.push(Finding {
                rule_id: "ARB-026".into(),
                title: "Competing OnServerInvoke callbacks".into(),
                category: "Networking".into(),
                severity: Severity::High,
                confidence: Confidence::HighStatic,
                script_id: script.id.clone(),
                roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line,
                target_param: None,
                code_excerpt: excerpt,
                message: format!("{name}.OnServerInvoke is assigned {count} times; only the last assignment to run handles calls, so the checks in the other callbacks never run."),
                remediation: "Assign OnServerInvoke once per RemoteFunction and route on the arguments inside that one callback.".into(),
                remaining_taint: vec!["REPLACED_CALLBACK".into()],
                ast_verified: false,
            });
        }
    }
}

/// Reports findings in an action that the dispatcher's allow-list leaves out as Info:
/// the dispatcher returns before looking the action up, so no client can reach it.
/// Only lists that resolve to string literals count (see `gates`).
fn demote_unlisted_actions(
    graph: &ProjectGraph,
    handler_spans: &HashMap<String, Vec<HandlerSpan>>,
    findings: &mut [Finding],
) {
    // remote -> (list name, entries)
    let mut allowed: HashMap<String, (String, HashSet<String>)> = HashMap::new();
    for script in &graph.scripts {
        let Some(spans) = handler_spans.get(&script.id) else {
            continue;
        };
        for d in spans.iter().filter_map(|s| s.dispatch.as_ref()) {
            let Some((list, module)) = &d.gate else {
                continue;
            };
            let module_of = |_: &str| module.as_deref().and_then(|m| module_source(graph, m));
            if let Some(entries) = gates::resolve_list(&script.source, list, &module_of) {
                allowed.insert(
                    d.remote.clone(),
                    (list.clone(), entries.into_iter().collect()),
                );
            }
        }
    }
    if allowed.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        if f.severity == Severity::Info {
            continue;
        }
        let Some(action) = handler_spans.get(&f.script_id).and_then(|spans| {
            spans
                .iter()
                .filter(|s| s.start_line <= f.line && f.line <= s.end_line)
                .find_map(|s| s.action.as_deref())
        }) else {
            continue;
        };
        let Some((remote, name)) = action.split_once(':') else {
            continue;
        };
        let Some((list, entries)) = allowed.get(remote) else {
            continue;
        };
        if entries.contains(name) {
            continue;
        }
        f.message = format!(
            "Unreachable today: the {remote} dispatcher only runs actions listed in {list}, and {name} is not on it. {} It becomes {} if {name} is added to {list}.",
            f.message,
            f.severity.as_str(),
        );
        f.severity = Severity::Info;
        f.remaining_taint.push("NOT_ON_ALLOW_LIST".into());
    }
}

/// ARB-026: Roblox keeps only the last `MarketplaceService.ProcessReceipt` assignment,
/// so with two or more, the products the other callbacks handle are charged but never
/// granted (or granted by the wrong callback). One finding per assignment.
fn check_competing_receipts(graph: &ProjectGraph, findings: &mut Vec<Finding>) {
    let mut sites: Vec<(&ScriptUnit, usize, String)> = Vec::new();
    for script in &graph.scripts {
        if script.disabled
            || script.exec_context == ExecContext::Client
            || !script.source.contains("ProcessReceipt")
        {
            continue;
        }
        let clean = strip_comments_preserving_lines(&script.source);
        for (idx, line) in clean.lines().enumerate() {
            let code = strip_string_literals_for_code_scan(line);
            let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(pos) = compact.find(".ProcessReceipt=") {
                if !compact[pos + ".ProcessReceipt=".len()..].starts_with('=') {
                    sites.push((script, idx + 1, line.trim().to_string()));
                }
            }
        }
    }
    if sites.len() < 2 {
        return;
    }
    let count = sites.len();
    for (script, line, excerpt) in sites {
        findings.push(Finding {
            rule_id: "ARB-026".into(),
            title: "Competing ProcessReceipt callbacks".into(),
            category: "Monetization".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            script_id: script.id.clone(),
            roblox_path: script.roblox_path.clone(),
            disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
            line,
            target_param: None,
            code_excerpt: excerpt,
            message: format!("MarketplaceService.ProcessReceipt is assigned {count} times in the scanned project; only the last assignment to run is kept, so products handled by the other callbacks are charged but never granted."),
            remediation: "Keep exactly one ProcessReceipt callback on the server and dispatch on receiptInfo.ProductId to per-product grant functions.".into(),
            remaining_taint: vec!["LOST_RECEIPT_HANDLER".into()],
            ast_verified: false,
        });
    }
}

/// Adds one surface per dispatcher action (`Intent:BuyHook`) at its registration, and
/// returns the dispatchers (script id, line) none of whose actions were found: their
/// handler forwards client input to code Arbiter did not see.
fn add_action_surfaces(
    graph: &ProjectGraph,
    handler_spans: &HashMap<String, Vec<HandlerSpan>>,
    remotes: &mut Vec<DiscoveredRemote>,
) -> HashSet<(String, usize)> {
    let mut labels: Vec<&str> = Vec::new();
    for script in &graph.scripts {
        let Some(spans) = handler_spans.get(&script.id) else {
            continue;
        };
        for span in spans {
            let Some(action) = &span.action else {
                continue;
            };
            labels.push(action);
            if remotes.iter().any(|r| {
                r.script_id == script.id && r.line == span.anchor_line && r.name == *action
            }) {
                continue;
            }
            remotes.push(DiscoveredRemote {
                name: action.clone(),
                adapter: AdapterKind::RawRemoteEvent,
                source_path: script.roblox_path.clone(),
                line: span.anchor_line,
                params: Vec::new(),
                uses_binary_buffer: false,
                schema_fields: Vec::new(),
                origin: SurfaceOrigin::Handler,
                script_id: script.id.clone(),
            });
        }
    }
    let mut unresolved = HashSet::new();
    for (script_id, spans) in handler_spans {
        for span in spans {
            let Some(d) = &span.dispatch else {
                continue;
            };
            let prefix = format!("{}:", d.remote);
            let resolved =
                d.local_actions > 0 || labels.iter().any(|l| l.starts_with(prefix.as_str()));
            if !resolved {
                unresolved.insert((script_id.clone(), span.anchor_line));
            }
        }
    }
    unresolved
}

struct InlineWaiver {
    reason: String,
    expires: Option<String>,
}

/// Looks for a `-- arbiter-ignore <RULE>[, <RULE>...][:] [reason] [expires=YYYY-MM-DD]`
/// line comment on the finding's line, or standing alone on the line directly above it.
/// Text inside strings and block comments never counts.
fn find_inline_waiver(
    directives: &HashMap<usize, waivers::Directive>,
    line: usize,
    rule_id: &str,
) -> Option<InlineWaiver> {
    for at in [line, line.checked_sub(1)?] {
        let Some(d) = directives.get(&at) else {
            continue;
        };
        if at != line && !d.standalone {
            continue;
        }
        let mut rest = d.text.as_str();
        let mut matched = false;
        // Consume a comma/space separated list of rule ids.
        loop {
            let token_len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(rest.len());
            let token = &rest[..token_len];
            if !token.starts_with("ARB-") {
                break;
            }
            matched |= token == rule_id;
            rest = rest[token_len..].trim_start();
            match rest.strip_prefix(',') {
                Some(r) => rest = r.trim_start(),
                None => break,
            }
        }
        if !matched {
            continue;
        }
        let after_ids = rest.trim_start_matches(':').trim();
        let (reason, expires) = match after_ids.find("expires=") {
            Some(exp_pos) => (
                after_ids[..exp_pos].trim().to_string(),
                // An empty `expires=` is malformed, not permanent.
                Some(
                    after_ids[exp_pos + "expires=".len()..]
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                ),
            ),
            None => (after_ids.to_string(), None),
        };
        return Some(InlineWaiver {
            reason: if reason.is_empty() {
                "Inline waiver".to_string()
            } else {
                reason
            },
            expires,
        });
    }
    None
}

/// Judges every discovered surface from the findings inside its handler's code.
///
/// Handler surfaces are matched to the handler span (AST or heuristic) registered on
/// their line, and only findings of the same script (by script id) whose line falls
/// inside that span count against them. Definition and instance surfaces take the worst status of the
/// handlers with the same name, or [`SurfaceStatus::NoHandlerFound`] when none exists.
fn build_coverage_ledger(
    remotes: &[DiscoveredRemote],
    findings: &[Finding],
    waived: &[WaivedFinding],
    handler_spans: &HashMap<String, Vec<HandlerSpan>>,
    unresolved_dispatchers: &HashSet<(String, usize)>,
) -> CoverageLedger {
    fn rank(s: SurfaceStatus) -> u8 {
        match s {
            SurfaceStatus::Confirmed => 5,
            SurfaceStatus::Vulnerable => 4,
            SurfaceStatus::DispatcherUnresolved => 3,
            SurfaceStatus::Waived => 2,
            SurfaceStatus::VerifiedSafe => 1,
            SurfaceStatus::NoHandlerFound => 0,
        }
    }

    // Handler span of each surface: the span registered on its line, else the span
    // containing it. `None` (e.g. TeleportData reads) means the whole script.
    let spans: Vec<Option<(usize, usize)>> = remotes
        .iter()
        .map(|r| {
            let spans = handler_spans.get(&r.script_id)?;
            spans
                .iter()
                .find(|h| h.anchor_line == r.line)
                .or_else(|| {
                    spans
                        .iter()
                        .find(|h| (h.start_line..=h.end_line).contains(&r.line))
                })
                .map(|h| (h.start_line, h.end_line))
        })
        .collect();
    // A finding on the surface's own line belongs to it too: an action registered with
    // a function name (`onIntent("SellCar", YardService.sell)`) is reported there, and
    // its handler body is elsewhere in the script.
    let covers = |span: Option<(usize, usize)>, anchor: usize, line: usize| {
        line == anchor || span.is_none_or(|(a, b)| (a..=b).contains(&line))
    };
    let mut findings_by_script: HashMap<&str, Vec<&Finding>> = HashMap::new();
    for f in findings {
        findings_by_script
            .entry(f.script_id.as_str())
            .or_default()
            .push(f);
    }
    let mut waived_by_script: HashMap<&str, Vec<&WaivedFinding>> = HashMap::new();
    for w in waived {
        waived_by_script
            .entry(w.script_id.as_str())
            .or_default()
            .push(w);
    }

    // Pass 1: surfaces backed by handler code.
    let mut entries: Vec<SurfaceLedgerEntry> = remotes
        .iter()
        .zip(&spans)
        .map(|(r, &span)| {
            let (status, finding_ids, handler_lines) = if r.origin == SurfaceOrigin::Handler {
                let ids: Vec<String> = findings_by_script
                    .get(r.script_id.as_str())
                    .into_iter()
                    .flatten()
                    .filter(|f| f.severity != Severity::Info && covers(span, r.line, f.line))
                    .map(|f| f.rule_id.clone())
                    .collect();
                let any_waived = waived_by_script
                    .get(r.script_id.as_str())
                    .into_iter()
                    .flatten()
                    .any(|w| covers(span, r.line, w.line));
                let status = if !ids.is_empty() {
                    SurfaceStatus::Vulnerable
                } else if unresolved_dispatchers.contains(&(r.script_id.clone(), r.line)) {
                    SurfaceStatus::DispatcherUnresolved
                } else if any_waived {
                    SurfaceStatus::Waived
                } else {
                    SurfaceStatus::VerifiedSafe
                };
                (status, ids, span)
            } else {
                (SurfaceStatus::NoHandlerFound, Vec::new(), None)
            };
            SurfaceLedgerEntry {
                name: r.name.clone(),
                adapter: format!("{:?}", r.adapter),
                source_path: r.source_path.clone(),
                line: r.line,
                uses_binary_buffer: r.uses_binary_buffer,
                status,
                finding_ids,
                origin: r.origin,
                handler_lines,
                replay: None,
            }
        })
        .collect();

    // Pass 2: definitions and instances inherit from same-named handlers.
    let mut by_name: HashMap<String, (SurfaceStatus, Vec<String>)> = HashMap::new();
    for e in entries
        .iter()
        .filter(|e| e.origin == SurfaceOrigin::Handler)
    {
        let slot = by_name
            .entry(e.name.clone())
            .or_insert((SurfaceStatus::NoHandlerFound, Vec::new()));
        if rank(e.status) > rank(slot.0) {
            slot.0 = e.status;
        }
        slot.1.extend(e.finding_ids.iter().cloned());
    }
    for e in entries
        .iter_mut()
        .filter(|e| e.origin != SurfaceOrigin::Handler)
    {
        if let Some((status, ids)) = by_name.get(&e.name) {
            e.status = *status;
            e.finding_ids = ids.clone();
        }
    }

    // Findings in handler-hosting scripts that no handler span contains.
    // Each handler surface's span and its own line.
    type SpanAndAnchor = (Option<(usize, usize)>, usize);
    let mut spans_by_script: HashMap<&str, Vec<SpanAndAnchor>> = HashMap::new();
    for (r, &span) in remotes.iter().zip(&spans) {
        if r.origin == SurfaceOrigin::Handler {
            spans_by_script
                .entry(r.script_id.as_str())
                .or_default()
                .push((span, r.line));
        }
    }
    let unattributed_findings = findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .filter(|f| {
            spans_by_script
                .get(f.script_id.as_str())
                .is_some_and(|spans| !spans.iter().any(|&(s, anchor)| covers(s, anchor, f.line)))
        })
        .count();

    let count = |s: SurfaceStatus| entries.iter().filter(|e| e.status == s).count();
    let vulnerable = count(SurfaceStatus::Vulnerable);
    let dispatcher_unresolved = count(SurfaceStatus::DispatcherUnresolved);
    CoverageLedger {
        total_surfaces: entries.len(),
        verified_safe: count(SurfaceStatus::VerifiedSafe),
        vulnerable,
        waived: count(SurfaceStatus::Waived),
        no_handler: count(SurfaceStatus::NoHandlerFound),
        dispatcher_unresolved,
        confirmed: 0,
        unattributed_findings,
        all_resolved: vulnerable == 0 && dispatcher_unresolved == 0 && unattributed_findings == 0,
        entries,
    }
}

impl CoverageLedger {
    /// Marks `surface` as [`SurfaceStatus::Confirmed`] by the runtime, with the replay
    /// file that reproduces the exploit and the runtime finding's id. A surface the
    /// static ledger does not list (a purchase callback, say) gets a new entry.
    pub fn mark_confirmed(&mut self, surface: &str, finding_id: &str, replay: &str, adapter: &str) {
        let mut hit = false;
        for e in self.entries.iter_mut().filter(|e| e.name == surface) {
            hit = true;
            e.status = SurfaceStatus::Confirmed;
            if !e.finding_ids.iter().any(|f| f == finding_id) {
                e.finding_ids.push(finding_id.to_string());
            }
            if e.replay.is_none() {
                e.replay = Some(replay.to_string());
            }
        }
        if !hit {
            self.entries.push(SurfaceLedgerEntry {
                name: surface.to_string(),
                adapter: adapter.to_string(),
                source_path: String::new(),
                line: 0,
                uses_binary_buffer: false,
                status: SurfaceStatus::Confirmed,
                finding_ids: vec![finding_id.to_string()],
                origin: SurfaceOrigin::Handler,
                handler_lines: None,
                replay: Some(replay.to_string()),
            });
        }
        self.recount();
    }

    fn recount(&mut self) {
        let count = |s: SurfaceStatus| self.entries.iter().filter(|e| e.status == s).count();
        self.total_surfaces = self.entries.len();
        self.verified_safe = count(SurfaceStatus::VerifiedSafe);
        self.vulnerable = count(SurfaceStatus::Vulnerable);
        self.waived = count(SurfaceStatus::Waived);
        self.no_handler = count(SurfaceStatus::NoHandlerFound);
        self.dispatcher_unresolved = count(SurfaceStatus::DispatcherUnresolved);
        self.confirmed = count(SurfaceStatus::Confirmed);
        self.all_resolved = self.vulnerable == 0
            && self.dispatcher_unresolved == 0
            && self.confirmed == 0
            && self.unattributed_findings == 0;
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
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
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

/// Line markers that open a client-triggerable server handler.
const HANDLER_MARKERS: [&str; 12] = [
    ".OnServerEvent",
    ".OnServerInvoke",
    ".Triggered",
    ".MouseClick",
    ".RightMouseClick",
    ".PromptButtonHoldBegan",
    ".PromptButtonHoldEnded",
    ".TriggerEnded",
    ".Touched:",
    ".listen(",
    ".SetCallback(",
    ".Client:",
];

/// Handler signatures may wrap; read at most this many lines past the marker line.
const HANDLER_SIGNATURE_LINES: usize = 8;

fn is_handler_line(line: &str) -> bool {
    HANDLER_MARKERS.iter().any(|m| line.contains(m))
}

fn is_luau_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(is_ident_byte)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extracts the client-controlled parameters of the first function signature in `src`
/// (`function(player, a, b)` or `function Svc.Client:Method(player, a, b)`).
///
/// The player parameter is dropped: it is first for remotes/Knit/Zap, but last for
/// ByteNet's `packet.listen(function(data, player))` (`player_last`).
fn extract_first_handler_client_params(src: &str, player_last: bool) -> Vec<String> {
    let bytes = src.as_bytes();
    let mut search = 0;
    while let Some(rel) = src[search..].find("function") {
        let fpos = search + rel;
        let fend = fpos + "function".len();
        search = fend;
        let bounded = (fpos == 0 || !is_ident_byte(bytes[fpos - 1]))
            && bytes.get(fend).is_none_or(|b| !is_ident_byte(*b));
        if !bounded {
            continue;
        }
        let after = &src[fend..];
        let Some(open) = after.find('(') else {
            return Vec::new();
        };
        // Only a (possibly qualified) function name may sit between `function` and `(`.
        if !after[..open]
            .bytes()
            .all(|b| is_ident_byte(b) || b == b'.' || b == b':' || b.is_ascii_whitespace())
        {
            continue;
        }
        let Some(close) = after[open + 1..].find(')') else {
            return Vec::new();
        };
        let mut params: Vec<String> = after[open + 1..open + 1 + close]
            .split(',')
            .map(|p| p.split(':').next().unwrap_or("").trim().to_string())
            .collect();
        if player_last {
            params.pop();
        } else if !params.is_empty() {
            params.remove(0);
        }
        return params
            .into_iter()
            .filter(|name| !name.is_empty() && name.bytes().all(is_ident_byte))
            .collect();
    }
    Vec::new()
}

fn extract_first_call_arg(line: &str, call_prefix: &str) -> Option<String> {
    let pos = line.find(call_prefix)?;
    let after = &line[pos + call_prefix.len()..];
    let open = after.find('(')?;
    let arg_part = &after[open + 1..];
    let first = arg_part.split([',', ')']).next()?.trim();
    if !first.is_empty()
        && first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Some(first.to_string())
    } else {
        None
    }
}

fn find_enclosing_handler_start(lines: &[&str], target_idx: usize) -> usize {
    if lines.is_empty() {
        return 0;
    }
    let start = target_idx.min(lines.len() - 1);
    (0..=start)
        .rev()
        .find(|&i| is_handler_line(lines[i]))
        .unwrap_or(0)
}

/// Client-controlled parameters of the handler that most closely encloses `target_idx`.
///
/// Only the nearest handler is consulted: borrowing parameter names from an unrelated
/// earlier handler would point findings (and generated guards) at unbound variables.
fn extract_enclosing_handler_client_params(lines: &[&str], target_idx: usize) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let start = target_idx.min(lines.len() - 1);
    match (0..=start).rev().find(|&i| is_handler_line(lines[i])) {
        Some(i) => {
            let end = (i + HANDLER_SIGNATURE_LINES).min(start).max(i);
            let player_last = lines[i].contains(".listen(");
            extract_first_handler_client_params(&lines[i..=end].join("\n"), player_last)
        }
        None => extract_first_handler_client_params(&lines.join("\n"), false),
    }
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

/// Whether `src` compares `p` against an upper cap: `p > N` / `p >= N` with a literal
/// above 1, `p > MAX_QTY` (a name with max, limit or cap), or the mirrored `N < p`.
/// `p > 0` and `p >= 1` are lower bounds and do not count.
fn caps_param_above(src: &str, p: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    let mut toks: Vec<String> = Vec::new();
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        let mut tok = c.to_string();
        if is_word(c) {
            while let Some(&n) = chars.peek().filter(|&&n| is_word(n)) {
                tok.push(n);
                chars.next();
            }
        } else if matches!(c, '<' | '>' | '=' | '~') && chars.peek() == Some(&'=') {
            tok.push('=');
            chars.next();
        }
        toks.push(tok);
    }
    let is_cap = |tok: &str| {
        if let Ok(n) = tok.parse::<f64>() {
            return n > 1.0;
        }
        let low = tok.to_ascii_lowercase();
        low.contains("max") || low.contains("limit") || low.contains("cap")
    };
    toks.windows(3).any(|w| {
        (w[0] == p && matches!(w[1].as_str(), ">" | ">=") && is_cap(&w[2]))
            || (w[2] == p && matches!(w[1].as_str(), "<" | "<=") && is_cap(&w[0]))
    })
}

/// Source of the ModuleScript a `require` resolves to (`ServerStorage/Modules/Shop`).
/// Rojo and folder projects key scripts by file path, so when no module has that exact
/// path, a module whose name matches the last segment is used if it is the only one.
fn module_source(graph: &ProjectGraph, path: &str) -> Option<String> {
    module_script(graph, path).map(|m| m.source.clone())
}

/// The ModuleScript a `require` of `path` resolves to; see [`module_source`].
fn module_script<'g>(graph: &'g ProjectGraph, path: &str) -> Option<&'g ScriptUnit> {
    module_script_where(graph, path, |s| s.exec_context == ExecContext::Module)
}

/// Like [`module_script`] over the scripts `is_module` accepts.
fn module_script_where<'g>(
    graph: &'g ProjectGraph,
    path: &str,
    is_module: impl Fn(&ScriptUnit) -> bool,
) -> Option<&'g ScriptUnit> {
    let modules = || graph.scripts.iter().filter(|s| is_module(s));
    if let Some(m) = modules().find(|s| s.roblox_path == path) {
        return Some(m);
    }
    let wanted = path.rsplit('/').next()?;
    let named: Vec<&ScriptUnit> = modules()
        .filter(|s| module_name(&s.roblox_path) == wanted)
        .collect();
    if let [m] = named.as_slice() {
        return Some(m);
    }
    // Several modules share the name (`src/server/Shop.luau`, `src/shared/Shop.luau`):
    // prefer the one whose folders match the required path's (`ReplicatedStorage/
    // Shared/Shop`), and give up when that does not single one out.
    let parents: Vec<&str> = path.rsplit('/').skip(1).collect();
    let score = |s: &ScriptUnit| {
        module_folders(&s.roblox_path)
            .zip(&parents)
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .count()
    };
    let best = named.iter().map(|s| score(s)).max()?;
    let mut top = named.iter().filter(|s| score(s) == best);
    let m = top.next()?;
    (best > 0 && top.next().is_none()).then_some(*m)
}

/// Project lookups for the ARB-005 asset id tracer.
struct GraphProject<'g>(&'g ProjectGraph);

fn unit_src(s: &ScriptUnit) -> asset_provenance::UnitSrc {
    asset_provenance::UnitSrc {
        id: s.id.clone(),
        path: s.roblox_path.clone(),
        source: s.source.clone(),
    }
}

impl asset_provenance::Project for GraphProject<'_> {
    fn module(&self, required_path: &str) -> Option<asset_provenance::UnitSrc> {
        // Folder projects guess a script's class from its folder, so a ModuleScript in
        // `src/server/` can be labelled a server script. A file whose name doesn't say
        // `.server` / `.client` is still a ModuleScript to Rojo, and only those can be
        // required.
        let folder_mode = matches!(
            self.0.source_format.as_str(),
            "Rojo project" | "Luau directory"
        );
        let requirable = |s: &ScriptUnit| {
            if s.exec_context == ExecContext::Module {
                return true;
            }
            let file = s
                .roblox_path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            folder_mode
                && !file.contains(".server.")
                && !file.contains(".client.")
                && (file.ends_with(".luau") || file.ends_with(".lua"))
        };
        module_script_where(self.0, required_path, requirable).map(unit_src)
    }

    fn callers_of(&self, own: &asset_provenance::UnitSrc) -> Vec<asset_provenance::UnitSrc> {
        let name = module_name(&own.path);
        if name.is_empty() {
            return Vec::new();
        }
        self.0
            .scripts
            .iter()
            .filter(|s| s.id != own.id && s.source.contains(name))
            .map(unit_src)
            .collect()
    }
}

/// Folders a ModuleScript sits in, innermost first: `src/shared/Shop.luau` ->
/// `shared`, `src`; `src/shared/Shop/init.luau` -> `shared`, `src`.
fn module_folders(path: &str) -> impl Iterator<Item = &str> {
    let mut segs = path.rsplit('/');
    let last = segs.next().unwrap_or(path);
    let is_init = matches!(
        last,
        "init.luau" | "init.lua" | "init.server.luau" | "init.client.luau"
    );
    if is_init {
        segs.next();
    }
    segs
}

/// Server scripts other than `own_path` that may define the cross-script `key`: a
/// bindable path (`ServerStorage/Events/Spend`) or a `_G.Name` / `shared.Name` global.
/// Only scripts whose source names it are returned; the AST engine does the matching.
fn peer_sources(graph: &ProjectGraph, own_path: &str, key: &str) -> Vec<(String, String)> {
    let needle = key.rsplit('/').next().unwrap_or(key);
    let needle = needle
        .strip_prefix("_G.")
        .or_else(|| needle.strip_prefix("shared."))
        .unwrap_or(needle);
    if needle.is_empty() {
        return Vec::new();
    }
    graph
        .scripts
        .iter()
        .filter(|s| {
            s.exec_context == ExecContext::Server
                && !s.disabled
                && s.roblox_path != own_path
                && s.source.contains(needle)
        })
        .map(|s| (s.roblox_path.clone(), s.source.clone()))
        .collect()
}

/// Instance name of a ModuleScript from its path: `src/shared/Shop.luau` -> `Shop`,
/// `src/shared/Shop/init.lua` -> `Shop`.
fn module_name(path: &str) -> &str {
    let mut segs = path.rsplit('/');
    let last = segs.next().unwrap_or(path);
    let stem = last
        .strip_suffix(".luau")
        .or_else(|| last.strip_suffix(".lua"))
        .unwrap_or(last);
    if stem == "init" {
        return segs.next().unwrap_or(stem);
    }
    stem
}

/// Analyzes one script and returns the spans of its client-triggerable handlers
/// (used by the Coverage Ledger to attribute findings to surfaces).
fn analyze_script(
    script: &ScriptUnit,
    graph: &ProjectGraph,
    registrars: &[ast_taint::Registrar],
    findings: &mut Vec<Finding>,
) -> Vec<HandlerSpan> {
    let clean_source = strip_comments_preserving_lines(&script.source);
    let mut clean_script = script.clone();
    clean_script.source = clean_source;
    let lines: Vec<&str> = clean_script.source.lines().collect();

    let modules = |path: &str| module_source(graph, path);
    let peers = |key: &str| peer_sources(graph, &script.roblox_path, key);
    let ast = ast_taint::analyze_in_project(
        &script.source,
        &script.roblox_path,
        &graph.config.sanitizers,
        &modules,
        &peers,
        registrars,
    );
    // `ast_verified` marks findings computed by the AST engine. The line heuristics
    // below report with `false` even when the script parses.
    let ast_verified = false;
    let marker_lines: Vec<usize> = (0..lines.len())
        .filter(|&i| is_handler_line(lines[i]))
        .map(|i| i + 1)
        .collect();
    // The AST engine replaces the heuristics for ARB-001/002/011/012 only when it
    // resolved every handler registration and accounts for every line the heuristics
    // would treat as a handler; otherwise this script falls back to the heuristics.
    let authoritative = ast.as_ref().filter(|a| {
        a.complete
            && !a.handlers.is_empty()
            && marker_lines.iter().all(|&l| {
                a.handlers
                    .iter()
                    .any(|h| h.anchor_line == l || (h.start_line..=h.end_line).contains(&l))
            })
    });

    // ARB-005: Backdoors (checked in ALL scripts, especially Workspace free models)
    check_backdoors(&clean_script, graph, &lines, ast_verified, findings);

    // ARB-010: Secrets leaked in ReplicatedStorage or Client scripts
    if clean_script
        .top_service
        .eq_ignore_ascii_case("ReplicatedStorage")
        || clean_script.exec_context == ExecContext::Client
    {
        check_replicated_secrets(&clean_script, &lines, ast_verified, findings);
    }
    check_session_cookie(&clean_script, &lines, ast_verified, findings);

    // Server & shared module checks
    if clean_script.exec_context != ExecContext::Client {
        match authoritative {
            Some(analysis) => {
                for f in &analysis.findings {
                    let rule_id = match f.rule {
                        AstRule::Economy => "ARB-001",
                        AstRule::Utf8DataStore => "ARB-002",
                        AstRule::BufferRead => "ARB-011",
                        AstRule::Transform => "ARB-012",
                        AstRule::Pattern => "ARB-020",
                        AstRule::Allocation => "ARB-021",
                        AstRule::SaveValue => "ARB-023",
                        AstRule::Damage => "ARB-024",
                        AstRule::ClientInstance => "ARB-025",
                        AstRule::CodeLoad => "ARB-005",
                        AstRule::Relay => "ARB-027",
                        AstRule::StoreKey => "ARB-028",
                        AstRule::UnfilteredText => "ARB-029",
                        AstRule::HttpUrl => "ARB-030",
                    };
                    // ARB-005 provenance already reports a client-chosen LoadAsset id.
                    if f.rule == AstRule::CodeLoad
                        && findings.iter().any(|g| {
                            g.rule_id == "ARB-005" && g.script_id == script.id && g.line == f.line
                        })
                    {
                        continue;
                    }
                    findings.push(taint_rule_finding(
                        rule_id,
                        &clean_script,
                        &lines,
                        f.line,
                        Some(f.target.clone()),
                        f.remaining_taint.clone(),
                        true,
                    ));
                }
            }
            None => {
                check_economy_nan(
                    &clean_script,
                    &lines,
                    ast_verified,
                    &graph.config.sanitizers,
                    findings,
                );
                check_utf8_datastore(
                    &clean_script,
                    &lines,
                    ast_verified,
                    &graph.config.sanitizers,
                    findings,
                );
                check_buffer_bounds(&clean_script, &lines, ast_verified, findings);
                check_cframe_nan(&clean_script, &lines, ast_verified, findings);
            }
        }
        // ARB-003/004/015 come from the AST walk of each handler under the same
        // conditions as the taint rules; ARB-006 whenever every ProcessReceipt
        // callback resolved. Otherwise the line heuristics run.
        let structural = ast_rules::analyze(&script.source, &script.roblox_path, registrars);
        match structural
            .as_ref()
            .filter(|s| authoritative.is_some() && s.handlers_complete)
        {
            Some(s) => {
                for f in &s.findings {
                    let key = match f.rule {
                        StructRule::Race => "ARB-003",
                        StructRule::Distance => "ARB-004",
                        StructRule::EconomyDistance => "ARB-004/economy",
                        StructRule::InstanceDistance => "ARB-004/instance",
                        StructRule::DataStorePcall => "ARB-015",
                        StructRule::ClientOutcome => "ARB-019",
                        StructRule::TimedStep => "ARB-032",
                        StructRule::FilterPcall => "ARB-034",
                        StructRule::DecodeAfterChange => "ARB-035",
                        StructRule::HttpRate => "ARB-036",
                        StructRule::ChatMetadata => "ARB-037",
                        StructRule::PromptPurchaseGrant
                        | StructRule::GamePassGrant
                        | StructRule::ReceiptRecheck => continue,
                    };
                    let mut finding = structural_rule_finding(
                        key,
                        &clean_script,
                        &lines,
                        f.line,
                        f.method.as_deref(),
                        true,
                    );
                    finding.target_param = f.target.clone();
                    findings.push(finding);
                }
            }
            None => {
                check_race_condition(&clean_script, &lines, ast_verified, findings);
                check_missing_distance(&clean_script, &lines, ast_verified, findings);
                check_datastore_pcall(&clean_script, &lines, ast_verified, findings);
            }
        }
        match structural.as_ref().map(|s| &s.receipt) {
            Some(Receipt::Checked(missing)) => {
                for &line in missing {
                    findings.push(structural_rule_finding(
                        "ARB-006",
                        &clean_script,
                        &lines,
                        line,
                        None,
                        true,
                    ));
                }
            }
            _ => check_process_receipt(&clean_script, &lines, ast_verified, findings),
        }
        for &line in structural.iter().flat_map(|s| &s.granted_unsaved) {
            findings.push(structural_rule_finding(
                "ARB-006/save",
                &clean_script,
                &lines,
                line,
                None,
                true,
            ));
        }
        // ARB-022: grants in MarketplaceService purchase-finished handlers.
        for f in structural.iter().flat_map(|s| &s.purchase) {
            let key = match f.rule {
                StructRule::GamePassGrant => "ARB-022/gamepass",
                _ => "ARB-022",
            };
            findings.push(structural_rule_finding(
                key,
                &clean_script,
                &lines,
                f.line,
                None,
                true,
            ));
        }
        // ARB-033: default data after a failed load, in a script that saves.
        for line in ast_load::failed_load_defaults(&script.source) {
            findings.push(structural_rule_finding(
                "ARB-033",
                &clean_script,
                &lines,
                line,
                None,
                true,
            ));
        }
        // ARB-031: checks run before the prompt but not in the receipt.
        for f in structural.iter().flat_map(|s| &s.receipt_rechecks) {
            findings.push(structural_rule_finding(
                "ARB-031",
                &clean_script,
                &lines,
                f.line,
                f.method.as_deref(),
                true,
            ));
        }
        check_invoke_client(&clean_script, &lines, ast_verified, findings);
        check_teleport_data(&clean_script, &lines, ast_verified, findings);
        check_network_owner(&clean_script, &lines, ast_verified, findings);
        check_shared_table_race(&clean_script, &lines, ast_verified, findings);
        check_memory_store_race(&clean_script, &lines, ast_verified, findings);
        check_workspace_server_script(&clean_script, &lines, ast_verified, findings);
        if !graph.server_authority {
            check_humanoid_trust(&clean_script, &lines, ast_verified, findings);
        }
        check_yield_hazard_toctou(&clean_script, &lines, ast_verified, findings);
    }

    match authoritative {
        Some(analysis) => analysis.handlers.clone(),
        // Heuristic spans: each handler runs from its marker line to the next one.
        None => marker_lines
            .iter()
            .enumerate()
            .map(|(k, &line)| HandlerSpan {
                anchor_line: line,
                start_line: line,
                end_line: marker_lines
                    .get(k + 1)
                    .map(|next| next - 1)
                    .unwrap_or(lines.len().max(line)),
                ..HandlerSpan::default()
            })
            .collect(),
    }
}

/// Builds an ARB-001/002/011/012/020/021/023 finding; shared by the AST engine and the heuristics
/// so both report identical titles, messages and remediation.
fn taint_rule_finding(
    rule_id: &str,
    script: &ScriptUnit,
    lines: &[&str],
    line: usize,
    target_param: Option<String>,
    remaining_taint: Vec<String>,
    ast_verified: bool,
) -> Finding {
    let (title, category, severity, message, remediation) = match rule_id {
        "ARB-001" => (
            "NaN / math.huge shop quantity bypass",
            "Economy",
            Severity::Critical,
            "Untrusted numeric argument reaches currency/inventory math without proving it is a number, not NaN, not negative and finite or capped; a negative or math.huge amount passes type and NaN checks.",
            "Guard with: if typeof(qty) ~= \"number\" or qty ~= qty or qty <= 0 or qty > MAX_QTY or math.floor(qty) ~= qty then return end (set max_quantity in arbiter.toml to have Arbiter generate the cap)",
        ),
        "ARB-002" => (
            "Invalid UTF-8 DataStore rollback duplication",
            "DataStore",
            Severity::Critical,
            "Client-controlled string reaches DataStore persistence without utf8.len() validation; invalid bytes force SetAsync to fail and can roll back traded items.",
            "Validate strings before saving: if typeof(str) ~= \"string\" or not utf8.len(str) or #str > MAX_LEN then return end",
        ),
        "ARB-011" => (
            "Unvalidated binary buffer read on remote payload",
            "Networking",
            Severity::High,
            "Handler calls buffer.read* on a client payload without verifying typeof(buf) == \"buffer\" and buffer.len(buf), enabling OOB server errors.",
            "Validate typeof(buf) == \"buffer\" and buffer.len(buf) >= expectedBytes before reading.",
        ),
        "ARB-012" => (
            "Unvalidated CFrame/Vector3 NaN propagation",
            "Physics",
            Severity::High,
            "Client-supplied Vector3/CFrame is applied to server transforms without verifying all components are finite (non-NaN, non-Inf).",
            "Validate typeof(pos) == \"Vector3\" and pos == pos and math.abs(pos.X) < 1e4 before applying transforms.",
        ),
        "ARB-020" => (
            "Client text used as a Lua pattern",
            "Availability",
            Severity::High,
            "Client-controlled string is used as a Lua pattern; patterns backtrack, so a short pattern such as string.rep(\".-\", 8) .. \"Z\" can stall the server for tens of seconds. A length limit does not prevent this.",
            "Search literally with string.find(text, query, 1, true), or escape the pattern first: query = query:gsub(\"%p\", \"%%%0\")",
        ),
        "ARB-021" => (
            "Client-sized allocation or loop",
            "Availability",
            Severity::Medium,
            "Client-controlled number sets the size of string.rep / table.create / buffer.create or the limit of a numeric for loop with no upper bound, or a client table is walked by a recursive function with no depth limit; one request can allocate hundreds of megabytes or keep the server busy for seconds.",
            "Cap the size before using it: if typeof(n) ~= \"number\" or n ~= n or n < 0 or n > MAX then return end. For recursive walks, pass a depth counter and stop past a small limit.",
        ),
        "ARB-023" => (
            "Client value can break the player's save",
            "DataStore",
            Severity::High,
            "A client value or table key goes into saved data without a type check. An Instance, a table with NaN or nil keys, or an over-deep table makes the next save fail so the older save wins (trade an item away, then rejoin with it), and a NaN or infinite number stays in the data for good. A client that can add any key it likes can also grow the data until it no longer fits in the DataStore.",
            "Check the type before storing: numbers with typeof(v) == \"number\" and v == v and v > -math.huge and v < math.huge (or a cap), strings with utf8.len and a length cap, booleans with typeof; build saved tables from checked fields instead of storing a client table, and only use keys found in a server table (if not Catalog[itemId] then return end) so a client cannot add keys of its own.",
        ),
        "ARB-024" => (
            "Client-authoritative damage or health change",
            "Combat",
            Severity::High,
            "A client value sets how much health changes, or which Humanoid takes damage with no server-side distance or raycast check in this handler; an exploiter can send any amount (including NaN or -math.huge) or hit any player from anywhere.",
            "Have the client send intent (aim, the part it believes it hit); compute damage from server-side weapon data and verify the hit with a distance check or a server raycast before calling TakeDamage.",
        ),
        "ARB-025" => (
            "Remote acts on an unverified client-supplied Instance",
            "Authorization",
            Severity::High,
            "Handler destroys, kicks, reparents or edits an Instance the client chose without checking where it lives or whether the sender may touch it; an exploiter can pass any replicated Instance, including other players and their characters.",
            "Resolve targets on the server, or check target:IsDescendantOf(expectedFolder) (or Players:GetPlayerFromCharacter / an ownership check) before acting, and gate privileged actions behind a server-side permission check.",
        ),
        "ARB-005" => (
            "Remote-controlled require or asset load",
            "Supply Chain",
            Severity::Critical,
            "A client value chooses the module or asset the server loads (require, InsertService:LoadAsset, loadstring or GetObjects), letting an exploiter run any published code with server authority.",
            "Map client choices to a fixed server table of ModuleScripts (local m = Modules:FindFirstChild(name)); never pass a remote argument to require, LoadAsset or loadstring.",
        ),
        "ARB-027" => (
            "Unvalidated client data relayed with FireAllClients",
            "Trust Boundary",
            Severity::Medium,
            "A client value is rebroadcast to every client with no type or content check; the server relays crafted tables, huge strings or NaN to every player.",
            "Check the type, size and content on the server (and filter text with TextService) before rebroadcasting; send server-derived values where possible.",
        ),
        "ARB-028" => (
            "Client-chosen DataStore key",
            "DataStore",
            Severity::High,
            "A client value picks which DataStore or MemoryStore key is read or written, and the key is not tied to the sender's UserId, so one player can load, overwrite or wipe another player's (or a guild's) data.",
            "Build keys on the server from the sender (\"Player_\" .. player.UserId), or check that the client's key is one the sender owns (a server table lookup) before using it.",
        ),
        "ARB-029" => (
            "Client text shown to other players without filtering",
            "Compliance",
            Severity::High,
            "A client string reaches other players (FireAllClients, MessagingService:PublishAsync or a .Text write) without passing through TextService:FilterStringAsync. Roblox requires filtering any text the developer does not control and removes experiences where it finds unfiltered text.",
            "Filter on the server first: local ok, result = pcall(TextService.FilterStringAsync, TextService, text, player.UserId) and send result:GetNonChatStringForBroadcastAsync(); show nothing if the call fails.",
        ),
        "ARB-030" => (
            "Client-chosen URL in a server HTTP request",
            "Networking",
            Severity::High,
            "A client value sets the URL of HttpService:GetAsync, PostAsync or RequestAsync, so any client can make the game's servers send requests (with any headers the request adds) to a host of its choice, abuse the experience's shared 500 requests per minute budget, or reach the game's own webhooks.",
            "Never take a URL from the client. Let the client send a key and look the URL up in a server table, or build the URL on the server from a fixed host.",
        ),
        other => unreachable!("not a taint rule: {other}"),
    };
    Finding {
        rule_id: rule_id.into(),
        title: title.into(),
        category: category.into(),
        severity,
        confidence: if rule_id == "ARB-027" {
            Confidence::Advisory
        } else {
            Confidence::HighStatic
        },
        script_id: script.id.clone(),
        roblox_path: script.roblox_path.clone(),
        disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
        line,
        target_param,
        code_excerpt: lines
            .get(line.saturating_sub(1))
            .map(|l| l.trim().to_string())
            .unwrap_or_default(),
        message: message.into(),
        remediation: remediation.into(),
        remaining_taint,
        ast_verified,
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
    if mask.contains(TaintMask::UNBOUNDED_LEN) {
        out.push("UNBOUNDED_LEN".into());
    }
    if mask.contains(TaintMask::UNVERIFIED_DIST) {
        out.push("UNVERIFIED_DIST".into());
    }
    out
}

/// Whether a sanitizer from `arbiter.toml` is called on `param` (on any client value
/// when the parameter is unknown). A sanitizer called on some other value, or only
/// named somewhere in the script, does not protect this one. Checks from the `t`
/// and `Guard` libraries never count as full sanitizers here: none of them proves a
/// number finite and non-negative, or a string short and valid UTF-8 (the AST
/// engine credits exactly what each one checks).
fn has_custom_sanitizer(src: &str, custom_sanitizers: &[String], param: Option<&str>) -> bool {
    let compact: String = src.chars().filter(|c| !c.is_whitespace()).collect();
    custom_sanitizers
        .iter()
        .filter(|s| !s.is_empty() && !is_library_check(s))
        .any(|s| match param {
            Some(p) => {
                compact.contains(&format!("{s}({p})")) || compact.contains(&format!("{s}({p},"))
            }
            None => compact.contains(&format!("{s}(")),
        })
}

fn is_library_check(name: &str) -> bool {
    let mut it = name.rsplit('.');
    it.next();
    matches!(it.next(), Some("t" | "Guard"))
}

fn check_economy_nan(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    custom_sanitizers: &[String],
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }

    let sink_line = lines.iter().position(|l| {
        let low = l.to_ascii_lowercase();
        (low.contains("coins")
            || low.contains("gems")
            || low.contains("cash")
            || low.contains("gold")
            || low.contains("inventory.grant")
            || low.contains("price *"))
            && (low.contains("-=")
                || low.contains("+=")
                || low.contains("*")
                || low.contains("grant"))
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
    if has_custom_sanitizer(src, custom_sanitizers, target_param.as_deref()) {
        return;
    }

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
    // Without a known parameter, fall back to common quantity names.
    let named_nan = target_param.is_none()
        && (src.contains("~= qty") || src.contains("~= amount") || src.contains("~= count"));
    if has_param_nan
        || named_nan
        || src.contains("math.isnan")
        || src.contains("math.isfinite")
        || src.contains("x ~= x")
    {
        mask.remove(TaintMask::MAY_BE_NAN);
    }
    let capped = target_param
        .as_deref()
        .is_some_and(|p| caps_param_above(src, p));
    if src.contains("math.huge")
        || src.contains("math.isfinite")
        || src.contains("math.clamp")
        || capped
    {
        mask.remove(TaintMask::MAY_BE_INF);
    }
    if src.contains("<= 0") || src.contains("< 1") {
        mask.remove(TaintMask::MAY_BE_NEGATIVE);
    }
    if src.contains("math.floor(") {
        mask.remove(TaintMask::MAY_BE_FRACTIONAL);
    }

    // Same requirement as the AST engine: a type check and a NaN check are not
    // enough when a negative or infinite amount still reaches the currency.
    if mask.intersects(
        TaintMask::MAY_BE_NAN
            | TaintMask::UNTRUSTED_TYPE
            | TaintMask::MAY_BE_NEGATIVE
            | TaintMask::MAY_BE_INF,
    ) {
        // Point to the naive guard line ONLY within the enclosing handler, else the sink line
        let handler_start = find_enclosing_handler_start(lines, idx);
        let report_idx = lines[handler_start..=idx]
            .iter()
            .position(|l| l.contains("<= 0") && !l.contains("typeof("))
            .map(|rel| handler_start + rel)
            .unwrap_or(idx);
        findings.push(taint_rule_finding(
            "ARB-001",
            script,
            lines,
            report_idx + 1,
            target_param.clone(),
            mask_to_labels(mask),
            ast_verified,
        ));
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
    if !has_remote_entry(src) {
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
        let typed_string =
            src.contains(&format!("{p}: string")) || src.contains(&format!("{p} : string"));
        let typeof_string = (src.contains(&format!("typeof({p})"))
            || src.contains(&format!("type({p})")))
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

    // Require an actual client parameter on the persistence line: string-ish *file*
    // contents alone (e.g. any `player.Name`) say nothing about taint reaching the sink.
    if has_custom_sanitizer(src, custom_sanitizers, target_param.as_deref()) {
        return;
    }
    let client_param_on_sink = cparams.iter().any(|p| contains_ident(lines[idx], p));
    let declares_string = src.contains("\"string\"") || src.contains(": string");
    let handles_string = target_param.is_some() || (client_param_on_sink && declares_string);

    if handles_string && !src.contains("utf8.len(") {
        findings.push(taint_rule_finding(
            "ARB-002",
            script,
            lines,
            idx + 1,
            target_param,
            mask_to_labels(TaintMask::INVALID_UTF8 | TaintMask::UNBOUNDED_LEN),
            ast_verified,
        ));
    }
}

// The script-wide hint also sees UI names and copy. Discount only the exact
// words "disclaimer" and "disclaimers", never another hint in the same script.
// Keep compound reward names such as reclaim, ClaimReward and daily_claim.
pub(crate) fn has_claim_hint(lower: &str) -> bool {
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
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    let src = &script.source;
    if !has_remote_entry(src) {
        return;
    }
    let low = src.to_ascii_lowercase();
    let is_trade_or_claim = low.contains("trade") || low.contains("redeem") || has_claim_hint(&low);
    let yield_line = lines.iter().position(|l| {
        l.contains("task.wait(") || l.contains(":UpdateAsync(") || l.contains(":SetAsync(")
    });
    let has_lock = low.contains("debounce")
        || low.contains("inflight")
        || low.contains("in_flight")
        || low.contains("locks[")
        || low.contains("processing[")
        || low.contains("locked");

    if is_trade_or_claim && !has_lock {
        if let Some(idx) = yield_line {
            findings.push(structural_rule_finding(
                "ARB-003",
                script,
                lines,
                idx + 1,
                None,
                ast_verified,
            ));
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
    if !has_remote_entry(src) {
        return;
    }
    let low = src.to_ascii_lowercase();
    let is_world_action = low.contains("chest")
        || low.contains("pickup")
        || low.contains("collect")
        || low.contains("harvest");
    let has_dist_check =
        low.contains(".magnitude") || low.contains("distance") || low.contains("getpivot");

    if is_world_action && !has_dist_check {
        let idx = lines
            .iter()
            .position(|l| l.contains("OnServerEvent") || l.contains(".Client:"))
            .unwrap_or(0);
        findings.push(structural_rule_finding(
            "ARB-004",
            script,
            lines,
            idx + 1,
            None,
            ast_verified,
        ));
    }
}

fn check_backdoors(
    script: &ScriptUnit,
    graph: &ProjectGraph,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    struct Hit {
        idx: usize,
        getfenv: bool,
        loadstring: bool,
        byte_escape: bool,
        insert: bool,
        numeric_require: bool,
    }
    // `local id = 4891230123` followed by `require(id)` hides the asset id.
    let numeric_locals: Vec<String> = if script.source.contains("require(") {
        lines
            .iter()
            .filter_map(|l| {
                let rest = l.trim().strip_prefix("local ")?;
                let (name, value) = rest.split_once('=')?;
                let digits = value.trim().trim_end_matches(';');
                (digits.len() >= 5 && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_'))
                    .then(|| name.split(':').next().unwrap_or("").trim().to_string())
            })
            .filter(|n| !n.is_empty() && is_luau_ident(n))
            .collect()
    } else {
        Vec::new()
    };
    let mut hits = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") {
            continue;
        }
        let code_only = strip_string_literals_for_code_scan(trimmed);
        let code_compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let low = compact.to_ascii_lowercase();
        let hit = Hit {
            idx,
            // A bare reference (`local f = getfenv`) is the same environment access as
            // a call; free-model backdoors alias it to dodge `getfenv(` searches.
            getfenv: contains_ident(&code_only, "getfenv")
                || contains_ident(&code_only, "setfenv")
                || code_compact.contains("getfenv(")
                || code_compact.contains("setfenv(")
                || low.contains("[\"getfenv\"]")
                || low.contains("['getfenv']"),
            loadstring: contains_ident(&code_only, "loadstring")
                || code_compact.contains("loadstring("),
            // Byte escapes of "req", and reversed names (`("gnirtsdaol"):reverse()`).
            byte_escape: trimmed.contains("\\114\\101\\113")
                || low.contains("\\x72\\x65\\x71")
                || code_compact.contains("string.char(114,101,113")
                || ["gnirtsdaol", "vnefteg", "vneftes", "eriuqer"]
                    .iter()
                    .any(|r| low.contains(r)),
            insert: code_compact.contains("InsertService:LoadAsset(")
                || code_compact.contains(":LoadAsset("),
            numeric_require: has_numeric_require(&code_only)
                || numeric_locals
                    .iter()
                    .any(|n| code_compact.contains(&format!("require({n})"))),
        };
        if hit.getfenv || hit.loadstring || hit.byte_escape || hit.insert || hit.numeric_require {
            hits.push(hit);
        }
    }
    if hits.is_empty() {
        return;
    }

    // Where each `LoadAsset` id comes from. Free models (anything under Workspace) and
    // scripts that also use an obfuscated loader keep the Critical finding regardless.
    let other_markers = hits
        .iter()
        .any(|h| h.getfenv || h.loadstring || h.byte_escape || h.numeric_require);
    let id_sources = if hits.iter().any(|h| h.insert) && !script.is_in_workspace && !other_markers {
        asset_provenance::trace_load_asset_ids(&unit_src(script), &GraphProject(graph))
    } else {
        HashMap::new()
    };

    for h in hits {
        let only_insert =
            h.insert && !(h.getfenv || h.loadstring || h.byte_escape || h.numeric_require);
        let id_source = if only_insert {
            id_sources.get(&(h.idx + 1))
        } else {
            None
        };
        let base =
            |severity, confidence, message: String, remediation: &str, taint: Vec<String>, ast| {
                Finding {
                    rule_id: "ARB-005".into(),
                    title: match id_source {
                        Some(asset_provenance::IdSource::GameConstant { .. }) => {
                            "Asset loader with game-owned ids"
                        }
                        Some(asset_provenance::IdSource::ClientSupplied) => {
                            "Client-chosen asset loaded on the server"
                        }
                        _ => "Obfuscated backdoor or external asset loader",
                    }
                    .into(),
                    category: "Supply Chain".into(),
                    severity,
                    confidence,
                    script_id: script.id.clone(),
                    roblox_path: script.roblox_path.clone(),
                    disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                    line: h.idx + 1,
                    target_param: None,
                    code_excerpt: lines[h.idx].trim().to_string(),
                    message,
                    remediation: remediation.into(),
                    remaining_taint: taint,
                    ast_verified: ast,
                }
            };
        let finding = match id_source {
            Some(asset_provenance::IdSource::GameConstant { from }) => {
                let mut from: Vec<&str> = from.iter().map(String::as_str).collect();
                let more = from.len().saturating_sub(3);
                from.truncate(3);
                let mut origin = from.join(", ");
                if more > 0 {
                    origin.push_str(&format!(" and {more} more"));
                }
                base(
                    Severity::Info,
                    Confidence::Advisory,
                    format!(
                        "InsertService:LoadAsset() only loads asset ids that are constants in this game's own scripts ({origin}). Not a backdoor pattern; listed so you can confirm you own these assets."
                    ),
                    "No change needed if these are your own assets. Keep the id table frozen with table.freeze so no other code can swap an id at runtime.",
                    Vec::new(),
                    true,
                )
            }
            Some(asset_provenance::IdSource::ClientSupplied) => base(
                Severity::Critical,
                Confidence::HighStatic,
                "InsertService:LoadAsset() is called with an asset id that comes from a remote's arguments, so any client can make the server insert any public model, including the scripts inside it.".into(),
                "Never take an asset id from the client. Let the client send a name or key and look the id up in a server-side table (`local id = AssetIds.Cars[carName]`), rejecting unknown keys.",
                vec!["UNTRUSTED_CODE_EXEC".into(), "CLIENT_ASSET_ID".into()],
                true,
            ),
            _ => {
                let reason = if h.byte_escape || h.getfenv {
                    "Obfuscated getfenv/byte-escape dynamic loader detected (classic Roblox free-model backdoor)."
                } else if h.numeric_require {
                    "Dynamic require(<numericAssetId>) loads external third-party code at runtime."
                } else if h.loadstring {
                    "Dynamic loadstring() execution detected."
                } else if id_source.is_some() {
                    "Dynamic InsertService:LoadAsset() detected; Arbiter could not trace the asset id to the game's own constants."
                } else {
                    "Dynamic InsertService:LoadAsset() detected."
                };
                base(
                    Severity::Critical,
                    Confidence::HighStatic,
                    reason.into(),
                    "Quarantine and remove the script or replace external numeric require() with a vendored ModuleScript.",
                    vec!["UNTRUSTED_CODE_EXEC".into()],
                    ast_verified,
                )
            }
        };
        findings.push(finding);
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
    let Some(idx) = lines
        .iter()
        .position(|l| l.contains("ProcessReceipt") || l.contains(":BindReceiptHandler("))
    else {
        return;
    };
    if !src.contains("PurchaseId") && !src.contains("TransferRequestId") {
        findings.push(structural_rule_finding(
            "ARB-006",
            script,
            lines,
            idx + 1,
            None,
            ast_verified,
        ));
    }
}

fn check_invoke_client(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    if let Some(idx) = lines
        .iter()
        .position(|l| !l.trim().starts_with("--") && l.contains(":InvokeClient("))
    {
        findings.push(Finding {
            rule_id: "ARB-007".into(),
            title: "RemoteFunction:InvokeClient infinite-yield DoS".into(),
            category: "Availability".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            script_id: script.id.clone(),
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
    if src.contains(":GetAsync(") && (src.contains("TransferStore") || src.contains("MemoryStore"))
    {
        return;
    }
    // Only the receiving side is spoofable: the server reads it via `player:GetJoinData()`.
    // `TeleportOptions:SetTeleportData()` is the sending side and is not a trust issue.
    if !src.contains("GetJoinData") {
        return;
    }
    if let Some(idx) = lines.iter().position(|l| {
        !l.trim().starts_with("--") && l.replace("SetTeleportData", "").contains("TeleportData")
    }) {
        findings.push(Finding {
            rule_id: "ARB-008".into(),
            title: "Client-spoofable TeleportData trust".into(),
            category: "Authorization".into(),
            severity: Severity::High,
            confidence: Confidence::HighStatic,
            script_id: script.id.clone(),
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
    if let Some(idx) = lines
        .iter()
        .position(|l| !l.trim().starts_with("--") && l.contains(":SetNetworkOwner("))
    {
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
            script_id: script.id.clone(),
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

/// Every `.ROBLOSECURITY` cookie value starts with this warning banner.
const ROBLOSECURITY_MARKER: &str = "_|warning:-do-not-share-this.";

/// The line with its secret replaced, so reports, SARIF and CI logs never copy it.
fn redacted_secret_line(line: &str) -> String {
    let low = line.to_ascii_lowercase();
    let start = [
        "_|warning",
        "https://",
        "http://",
        "bearer ",
        "x-api-key",
        "rbx-api-key",
    ]
    .iter()
    .filter_map(|m| low.find(m))
    .min()
    .unwrap_or(0);
    format!("{}<redacted secret>", &line[..start])
}

/// ARB-010 in any script: an account session cookie in source is a full account
/// takeover for anyone who can read the place file, server scripts included.
fn check_session_cookie(
    script: &ScriptUnit,
    lines: &[&str],
    ast_verified: bool,
    findings: &mut Vec<Finding>,
) {
    if !script.source.contains("DO-NOT-SHARE-THIS") && !script.source.contains("do-not-share-this")
    {
        return;
    }
    let Some(idx) = lines
        .iter()
        .position(|l| l.to_ascii_lowercase().contains(ROBLOSECURITY_MARKER))
    else {
        return;
    };
    findings.push(Finding {
        rule_id: "ARB-010".into(),
        title: "Roblox account session cookie embedded in a script".into(),
        category: "Secrets".into(),
        severity: Severity::Critical,
        confidence: Confidence::HighStatic,
        script_id: script.id.clone(),
        roblox_path: script.roblox_path.clone(),
        disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
        line: idx + 1,
        target_param: None,
        code_excerpt: redacted_secret_line(lines[idx].trim()),
        message: "A .ROBLOSECURITY cookie grants full access to the account that issued it; anyone with the place file or a collaborator seat can read it.".into(),
        remediation: "Sign out of all sessions to revoke the cookie, remove it, and call Roblox APIs from outside the game with an Open Cloud API key (or HttpService:GetSecret() on the server) instead.".into(),
        remaining_taint: vec!["CLIENT_VISIBLE_SECRET".into()],
        ast_verified,
    });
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
        // The session cookie is reported for every script by `check_session_cookie`.
        if low.contains(ROBLOSECURITY_MARKER) {
            continue;
        }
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
            script_id: script.id.clone(),
            roblox_path: script.roblox_path.clone(),
                disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
                line: idx + 1,
                target_param: None,
                code_excerpt: redacted_secret_line(trimmed),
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
    if let Some(idx) = lines
        .iter()
        .position(|l| !l.trim().starts_with("--") && l.contains("buffer.read"))
    {
        if !src.contains("buffer.len(") {
            let buf_param = extract_first_call_arg(lines[idx], "buffer.read");
            findings.push(taint_rule_finding(
                "ARB-011",
                script,
                lines,
                idx + 1,
                buf_param,
                vec!["UNBOUNDED_BUFFER".into()],
                ast_verified,
            ));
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
        let checks_finite =
            src.contains("~= ") && (src.contains(".X") || src.contains("math.huge"));
        if !checks_finite
            && (src.contains("targetPos") || src.contains("targetCFrame") || src.contains("pos"))
        {
            findings.push(taint_rule_finding(
                "ARB-012",
                script,
                lines,
                idx + 1,
                None,
                mask_to_labels(TaintMask::MAY_BE_NAN | TaintMask::MAY_BE_INF),
                ast_verified,
            ));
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
    let uses_shared =
        src.contains("SharedTable") || src.to_ascii_lowercase().contains("sharedbalances");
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
            script_id: script.id.clone(),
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
            script_id: script.id.clone(),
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
            findings.push(structural_rule_finding(
                "ARB-015",
                script,
                lines,
                idx + 1,
                Some("SetAsync"),
                ast_verified,
            ));
        }
    }
}

/// Builds an ARB-003/004/006/015 finding; shared by `ast_rules` and the heuristics so
/// both report identical titles, messages and remediation. `method` names the
/// DataStore method for ARB-015 (defaults to `SetAsync`).
fn structural_rule_finding(
    key: &str,
    script: &ScriptUnit,
    lines: &[&str],
    line: usize,
    method: Option<&str>,
    ast_verified: bool,
) -> Finding {
    let method = method.unwrap_or("SetAsync");
    let rule = key.split('/').next().unwrap_or(key);
    let confidence = match key {
        "ARB-004/economy" => Confidence::Advisory,
        _ => Confidence::HighStatic,
    };
    let (title, category, severity, message, remediation, taint): (
        String,
        &str,
        Severity,
        String,
        &str,
        Vec<String>,
    ) = match key {
        "ARB-003" => (
            "Concurrent trade or reward race condition".into(),
            "Trading",
            Severity::Critical,
            "Trade/reward remote yields without a per-player atomic lock, allowing 20x concurrent bursts inside one Heartbeat to duplicate grants.".into(),
            "Acquire a per-player lock before yielding and release it in a protected block after completion.",
            vec!["UNSYNCHRONIZED_YIELD".into()],
        ),
        "ARB-004" => (
            "Missing server-side distance check".into(),
            "Authorization",
            Severity::High,
            "World pickup/chest remote grants rewards without verifying server-side HumanoidRootPart distance.".into(),
            "Compute (root.Position - target.Position).Magnitude <= MAX_INTERACT_STUDS on the server before granting rewards.",
            mask_to_labels(TaintMask::UNVERIFIED_DIST),
        ),
        "ARB-004/instance" => (
            "Click, prompt-hold or touch reward without a distance check".into(),
            "Authorization",
            Severity::High,
            "This ClickDetector, ProximityPrompt hold, DragDetector or Touched handler grants value without checking on the server that the player is near the object. Roblox checks distance only for ProximityPrompt.Triggered; an exploiting client can fire the other events from anywhere, even with MaxActivationDistance or Enabled set.".into(),
            "Check (root.Position - part.Position).Magnitude <= MAX_INTERACT_STUDS on the server before granting (for Touched, use the touching character's HumanoidRootPart), and add a per-player cooldown.",
            mask_to_labels(TaintMask::UNVERIFIED_DIST),
        ),
        "ARB-004/economy" => (
            "Economy action without a location check".into(),
            "Authorization",
            Severity::Medium,
            "Sell/buy/claim remote moves currency at a world location (stall, NPC, pad) but never checks on the server that the player is near it, so it can be fired from anywhere.".into(),
            "Check (root.Position - stall.Position).Magnitude <= MAX_INTERACT_STUDS before the transaction, or waive this line if the action is meant to work from a menu anywhere.",
            mask_to_labels(TaintMask::UNVERIFIED_DIST),
        ),
        "ARB-006" => (
            "ProcessReceipt missing PurchaseId idempotency".into(),
            "Economy",
            Severity::Critical,
            "This ProcessReceipt or BindReceiptHandler callback never records or checks the receipt's PurchaseId (TransferRequestId for Robux transfers). Roblox can deliver the same receipt again, even to two servers at once, so the grant repeats.".into(),
            "Record the PurchaseId in saved data (UpdateAsync or a session-locked profile) and skip receipts already recorded; return PurchaseGranted (or Enum.ReceiptDecision.Processed) only after that save succeeds.",
            vec!["NON_IDEMPOTENT_RECEIPT".into()],
        ),
        "ARB-006/save" => (
            "Receipt granted after a failed save".into(),
            "Economy",
            Severity::High,
            "This receipt callback returns PurchaseGranted (or Processed) on a path where its save failed or its result was never checked. Roblox then closes the receipt and never sends it again, so the player paid and loses what was granted when they leave.".into(),
            "Check the save's result and return Enum.ProductPurchaseDecision.NotProcessedYet (Enum.ReceiptDecision.NotProcessedYet for BindReceiptHandler) when it failed; return PurchaseGranted only after the save succeeded.",
            vec!["GRANTED_UNSAVED".into()],
        ),
        "ARB-022" => (
            "Purchase granted from a prompt-finished signal".into(),
            "Economy",
            Severity::Critical,
            "This PromptProductPurchaseFinished or PromptPurchaseFinished handler grants items, currency or access. Roblox documents that the event firing does not mean the purchase succeeded, and exploiters fire it for items they never bought.".into(),
            "Grant developer products only in ProcessReceipt or BindReceiptHandler, keyed on the receipt's PurchaseId. For assets, check ownership on the server (PlayerOwnsAssetAsync) before unlocking. Use these events only for UI.",
            vec!["CLIENT_FAKEABLE_PURCHASE".into()],
        ),
        "ARB-022/gamepass" => (
            "Game pass granted without an ownership check".into(),
            "Economy",
            Severity::High,
            "This PromptGamePassPurchaseFinished handler grants the pass's benefits on the event's purchased flag without calling UserOwnsGamePassAsync, so a faked or repeated event can unlock the pass or repeat its one-time rewards.".into(),
            "Call MarketplaceService:UserOwnsGamePassAsync(player.UserId, passId) in a pcall in the handler and grant only when it returns true, and make the grant idempotent (set a flag) so a repeated event changes nothing.",
            vec!["UNVERIFIED_GAMEPASS".into()],
        ),
        "ARB-031" => (
            "Purchase check not repeated in the receipt".into(),
            "Monetization",
            Severity::Medium,
            format!("{method} runs before PromptProductPurchase, but ProcessReceipt grants without running it again. A player can open a second prompt, or buy after the state {method} checked has changed, and the receipt grants past the limit."),
            "Run the same check in the receipt callback before granting. The player has already paid, so when it fails grant a fallback (currency of equal value, or a refund item) and return PurchaseGranted, rather than dropping the purchase.",
            vec!["UNCHECKED_RECEIPT".into()],
        ),
        "ARB-032" => (
            "Timed step ended on the client's word".into(),
            "Economy",
            Severity::Medium,
            format!("{method} ends a step that this script otherwise times (os.clock, task.delay), but its handler never checks how long the step took. A client can send {method} at once and skip the wait, finishing the step, and whatever it rewards, faster than intended."),
            "Record on the server when the step started (os.clock()) and ignore, or hold until the minimum time, a completion that arrives too early. Treat the client's message as a hint, not as proof that the time has passed.",
            vec!["CLIENT_TIMED_STEP".into()],
        ),
        "ARB-033" => (
            "Default data used after a failed load".into(),
            "DataStore",
            Severity::High,
            "This DataStore load falls back to default data when the pcall fails, not only when the player is new, and the script saves later. During an outage or a throttle, the player plays on defaults and the next save writes them over their real progress.".into(),
            "On failure do not use defaults: retry with a backoff, then kick the player or mark the session as not loaded and skip every save for it. Use defaults only when the load succeeded and returned nil. Session-locking libraries such as ProfileStore do this for you.",
            vec!["FAILED_LOAD_OVERWRITE".into()],
        ),
        "ARB-034" => (
            format!("Text filter call {method} outside pcall"),
            "Compliance",
            Severity::Medium,
            format!("TextService:{method} is a web call that can fail, and it runs here outside pcall. When it fails the handler stops with an error, and code that works around that by showing the text anyway sends unfiltered text, which Roblox does not allow."),
            "Wrap the filter and the getter in pcall. When either fails, show nothing (or a placeholder such as \"[message not sent]\"); never fall back to the raw text.",
            vec!["UNGUARDED_FILTER".into()],
        ),
        "ARB-035" => (
            "JSONDecode of client text after a state change".into(),
            "Availability",
            Severity::Medium,
            "This handler changes state and then calls HttpService:JSONDecode outside pcall. A client string that is not valid JSON makes JSONDecode throw, so the handler stops with the first half of its work done and the rest never run.".into(),
            "Decode first, inside pcall, and return early if it fails or the result is not the shape you expect; change state only after the input is known to be good.",
            vec!["PARTIAL_UPDATE_ON_ERROR".into()],
        ),
        "ARB-036" => (
            format!("HTTP request on every remote call ({method}) with no rate limit"),
            "Availability",
            Severity::Medium,
            format!("This remote handler makes an HttpService:{method} request each time a client fires it, with no cooldown. Roblox caps HttpService at 500 requests per minute, shared by every HTTP feature of the game, so one client can use the budget up and break the others (and spend the quota of the service being called)."),
            "Keep a per-player cooldown (compare os.clock() with the player's last request) and a server-wide budget, cache results where you can, and queue or drop requests past the limit.",
            vec!["UNBOUNDED_HTTP".into()],
        ),
        "ARB-037" => (
            "Chat message metadata trusted on the server".into(),
            "Trust Boundary",
            Severity::Medium,
            "This ShouldDeliverCallback reads TextChatMessage.Metadata. The sender's client sets Metadata (TextChannel:SendAsync(text, metadata)), so a client can send any value, for example one that claims a staff role or a team, and change who receives the message.".into(),
            "Decide delivery from server state only: the sender's TextSource.UserId, their team or attributes the server set. Use Metadata only for display on the client.",
            vec!["CLIENT_METADATA".into()],
        ),
        "ARB-015" => (
            format!("Unguarded DataStore:{method} without pcall"),
            "DataStore",
            Severity::High,
            format!("DataStore:{method} is called without pcall(), so throttles or invalid payloads throw unhandled errors and leave partial economy state."),
            "Wrap DataStore writes in pcall() with retry/backoff or use ProfileStore/UpdateAsync.",
            vec!["UNHANDLED_DATASTORE_ERROR".into()],
        ),
        "ARB-019" => (
            "Client-authoritative outcome".into(),
            "Economy",
            Severity::Medium,
            "A client-reported result (timing, hits, score, accuracy) decides a reward tier, multiplier or roll. Clamping keeps it in range, but the client can always send the best value.".into(),
            "Recompute the result on the server (from server timestamps, server-side hit detection or a server-seeded roll), or treat the client's value only as a hint checked against the server's own.",
            vec!["CLIENT_REPORTED_OUTCOME".into()],
        ),
        other => unreachable!("not a structural rule: {other}"),
    };
    Finding {
        rule_id: rule.into(),
        title,
        category: category.into(),
        severity,
        confidence,
        script_id: script.id.clone(),
        roblox_path: script.roblox_path.clone(),
        disk_path: script.disk_path.as_ref().map(|p| p.display().to_string()),
        line,
        code_excerpt: lines
            .get(line.saturating_sub(1))
            .map(|l| l.trim().to_string())
            .unwrap_or_default(),
        target_param: None,
        message,
        remediation: remediation.into(),
        remaining_taint: taint,
        ast_verified,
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
            script_id: script.id.clone(),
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
            script_id: script.id.clone(),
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
            script_id: script.id.clone(),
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

/// GitHub code scanning maps this 0.0-10.0 score onto Critical/High/Medium alerts.
fn security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Info => "1.0",
    }
}

/// Renders a finding location as a SARIF artifact URI: relative to the working
/// directory when possible, forward slashes, percent-encoded.
fn sarif_uri(path: &str) -> String {
    let mut rel = path.to_string();
    if std::path::Path::new(path).is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            if let Ok(stripped) = std::path::Path::new(path).strip_prefix(&cwd) {
                rel = stripped.to_string_lossy().into_owned();
            }
        }
    }
    let rel = normalize_path(&rel);
    let mut out = String::with_capacity(rel.len());
    for b in rel.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn to_sarif_json(report: &ScanReport) -> serde_json::Value {
    let rule_meta = all_rules();
    let rules: Vec<_> = rule_meta
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.name },
                "fullDescription": { "text": r.summary },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "tags": ["security", r.category],
                    "security-severity": security_severity(r.severity),
                },
            })
        })
        .collect();

    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let mut result = json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} Fix: {}", f.message, f.remediation) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": sarif_uri(f.disk_path.as_deref().unwrap_or(&f.roblox_path))
                        },
                        "region": {
                            "startLine": f.line.max(1),
                            "snippet": { "text": f.code_excerpt },
                        }
                    },
                    "logicalLocations": [{ "fullyQualifiedName": f.roblox_path }],
                }],
                "partialFingerprints": {
                    "arbiterFinding/v1": format!("{}:{}:{}", f.rule_id, f.roblox_path, f.code_excerpt.trim()),
                },
                "properties": { "confidence": f.confidence.as_str() },
            });
            if let Some(idx) = rule_meta.iter().position(|r| r.id == f.rule_id) {
                result["ruleIndex"] = json!(idx);
            }
            result
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Arbiter",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/userchrispo/arbiter-cli",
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
    fn a_sanitizer_only_protects_the_value_it_is_called_on() {
        let src = "local a = Validate(other)\nprofile.Data.Coins -= qty\n";
        let names = vec!["Validate".to_string()];
        assert!(!has_custom_sanitizer(src, &names, Some("qty")));
        assert!(has_custom_sanitizer(
            "local q = Validate( qty )\n",
            &names,
            Some("qty")
        ));
        assert!(has_custom_sanitizer(
            "Validate(qty, 5)",
            &names,
            Some("qty")
        ));
        // Library checks prove less than a full sanitizer, so they never skip.
        let lib = vec!["t.number".to_string(), "Guard.String".to_string()];
        assert!(!has_custom_sanitizer("t.number(qty)", &lib, Some("qty")));
        assert!(!has_custom_sanitizer("Guard.String(name)", &lib, None));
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
        assert!(report
            .waived_findings
            .iter()
            .any(|w| w.rule_id == "ARB-007"));
        assert!(!report.findings.iter().any(|f| f.rule_id == "ARB-007"));
        assert!(report.findings.iter().any(|f| f.rule_id == "ARB-018"));
    }

    fn server_script(id: &str, path: &str, source: &str) -> ScriptUnit {
        ScriptUnit {
            id: id.into(),
            name: path.rsplit('/').next().unwrap_or(path).into(),
            roblox_path: path.into(),
            disk_path: None,
            exec_context: ExecContext::Server,
            source: source.into(),
            top_service: "ServerScriptService".into(),
            disabled: false,
            is_in_workspace: false,
        }
    }

    fn graph_of(scripts: Vec<ScriptUnit>) -> ProjectGraph {
        ProjectGraph {
            target_name: "t".into(),
            source_format: "test".into(),
            scripts,
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: Default::default(),
        }
    }

    #[test]
    fn scan_follows_handlers_into_project_module_scripts() {
        let handler = server_script(
            "h",
            "ServerScriptService/ShopHandler",
            "local Shop = require(game:GetService(\"ServerStorage\").Shop)\n\
             Remote.OnServerEvent:Connect(function(player, qty)\n\
             \x20   Shop.Process(player, qty)\n\
             end)\n",
        );
        let mut module = server_script(
            "m",
            "ServerStorage/Shop",
            "local Shop = {}\nfunction Shop.Process(p, n) p.Data.Coins -= n end\nreturn Shop\n",
        );
        module.exec_context = ExecContext::Module;
        let report = scan_project(&graph_of(vec![handler.clone(), module.clone()]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-001")
            .expect("ARB-001 through the module");
        assert_eq!(
            (f.roblox_path.as_str(), f.line, f.target_param.as_deref()),
            ("ServerScriptService/ShopHandler", 3, Some("qty"))
        );

        // Folder projects key scripts by file path: the module is found by name.
        module.roblox_path = "src/server/Shop/init.luau".into();
        let report = scan_project(&graph_of(vec![handler.clone(), module.clone()]));
        assert!(report.findings.iter().any(|f| f.rule_id == "ARB-001"));

        // Two modules with that name: ambiguous, so the call stays opaque.
        let mut twin = module.clone();
        twin.id = "m2".into();
        twin.roblox_path = "src/shared/Shop.luau".into();
        twin.source = "local Shop = {}\nfunction Shop.Process() end\nreturn Shop\n".into();
        let report = scan_project(&graph_of(vec![
            handler.clone(),
            module.clone(),
            twin.clone(),
        ]));
        assert!(!report.findings.iter().any(|f| f.rule_id == "ARB-001"));

        // A require whose folders match one of them picks that one.
        let mut shared_handler = handler.clone();
        shared_handler.source = shared_handler.source.replace(
            "game:GetService(\"ServerStorage\").Shop",
            "game:GetService(\"ReplicatedStorage\").Shared.Shop",
        );
        module.roblox_path = "src/shared/Shop/init.luau".into();
        twin.roblox_path = "src/server/Shop.luau".into();
        let report = scan_project(&graph_of(vec![
            shared_handler.clone(),
            module.clone(),
            twin.clone(),
        ]));
        assert!(report.findings.iter().any(|f| f.rule_id == "ARB-001"));
        // ... and the other way round, the harmless one.
        module.roblox_path = "src/server/Shop/init.luau".into();
        twin.roblox_path = "src/shared/Shop.luau".into();
        let report = scan_project(&graph_of(vec![shared_handler, module, twin]));
        assert!(!report.findings.iter().any(|f| f.rule_id == "ARB-001"));
    }

    #[test]
    fn scan_follows_bindables_and_globals_into_other_server_scripts() {
        let arb001 = |scripts: Vec<ScriptUnit>| {
            scan_project(&graph_of(scripts))
                .findings
                .into_iter()
                .filter(|f| f.rule_id == "ARB-001")
                .map(|f| (f.roblox_path, f.line, f.target_param))
                .collect::<Vec<_>>()
        };
        let expected = vec![(
            "ServerScriptService/ShopHandler".to_string(),
            4,
            Some("qty".to_string()),
        )];

        // BindableEvent fired from the handler, listened to in another script.
        let handler = server_script(
            "h",
            "ServerScriptService/ShopHandler",
            "local SS = game:GetService(\"ServerStorage\")\n\
             local Grant = SS:WaitForChild(\"Events\"):WaitForChild(\"Grant\")\n\
             Remote.OnServerEvent:Connect(function(player, qty)\n\
             \x20   Grant:Fire(player, qty)\n\
             end)\n",
        );
        let listener = server_script(
            "l",
            "ServerScriptService/Wallet",
            "local Events = game:GetService(\"ServerStorage\").Events\n\
             Events.Grant.Event:Connect(function(player, amount)\n\
             \x20   player.leaderstats.Coins.Value += amount\n\
             end)\n",
        );
        assert_eq!(arb001(vec![handler.clone(), listener.clone()]), expected);
        // Without the listener, `Grant` reads like nothing and is not reported.
        assert!(arb001(vec![handler.clone()]).is_empty());
        // A guarded listener keeps the handler clean.
        let mut guarded = listener.clone();
        guarded.source = guarded.source.replace(
            "    player.leaderstats",
            "    if typeof(amount) ~= \"number\" or amount ~= amount or amount < 1 or amount > 10 or amount % 1 ~= 0 then return end\n    player.leaderstats",
        );
        assert!(arb001(vec![handler, guarded]).is_empty());

        // BindableFunction invoked from the handler.
        let handler = server_script(
            "h",
            "ServerScriptService/ShopHandler",
            "local Bank = game:GetService(\"ServerStorage\").Bank\n\
             \n\
             Remote.OnServerEvent:Connect(function(player, qty)\n\
             \x20   local ok = Bank:Invoke(player, qty)\n\
             end)\n",
        );
        let bank = server_script(
            "b",
            "ServerScriptService/BankService",
            "local Bank = game:GetService(\"ServerStorage\").Bank\n\
             local function deposit(player, n) player:SetAttribute(\"Gold\", n) return true end\n\
             Bank.OnInvoke = deposit\n",
        );
        assert_eq!(arb001(vec![handler, bank]), expected);

        // `_G` function defined in another script.
        let handler = server_script(
            "h",
            "ServerScriptService/ShopHandler",
            "\n\n\
             Remote.OnServerEvent:Connect(function(player, qty)\n\
             \x20   _G.Payout(player, qty)\n\
             end)\n",
        );
        let globals = server_script(
            "g",
            "ServerScriptService/Globals",
            "function _G.Payout(player, n)\n    player.Data.Coins -= n\nend\n",
        );
        assert_eq!(arb001(vec![handler.clone(), globals.clone()]), expected);
        // A client script that happens to define it does not count.
        let mut client = globals;
        client.exec_context = ExecContext::Client;
        assert!(arb001(vec![handler, client]).is_empty());
    }

    #[test]
    fn civil_date_conversion_matches_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_513), (2026, 3, 1));
        assert!(is_iso_date(&today_utc_iso()));
        assert!(!is_iso_date("2026-13-01") && !is_iso_date("26-1-1") && !is_iso_date("soon"));
    }

    #[test]
    fn waivers_expire_against_the_real_clock_and_reject_bad_dates() {
        let src = "local a = R:InvokeClient(p) -- arbiter-ignore ARB-007: old expires=2001-01-01\n\
                   local b = R:InvokeClient(p) -- arbiter-ignore ARB-007: typo expires=tomorrow\n\
                   local c = R:InvokeClient(p) -- arbiter-ignore ARB-005, ARB-007: ok expires=2999-01-01\n";
        // ARB-007 only reports the first InvokeClient per script, so split into three scripts.
        let scripts = src
            .lines()
            .enumerate()
            .map(|(i, l)| server_script(&format!("s{i}"), &format!("SSS/S{i}"), l))
            .collect();
        let report = scan_project(&graph_of(scripts));
        let expired = report
            .findings
            .iter()
            .find(|f| f.roblox_path == "SSS/S0")
            .unwrap();
        assert!(expired.message.contains("EXPIRED WAIVER"));
        let invalid = report
            .findings
            .iter()
            .find(|f| f.roblox_path == "SSS/S1")
            .unwrap();
        assert!(invalid.message.contains("INVALID WAIVER"));
        assert!(report
            .waived_findings
            .iter()
            .any(|w| w.roblox_path == "SSS/S2" && w.rule_id == "ARB-007"));
    }

    #[test]
    fn waivers_use_script_identity_not_ambiguous_paths() {
        // Two sibling Scripts with the same name share a Roblox path.
        let waived = server_script(
            "dom-1",
            "SSS/Handler",
            "-- arbiter-ignore ARB-007: reviewed\nlocal a = R:InvokeClient(p)\n",
        );
        let unwaived = server_script("dom-2", "SSS/Handler", "\nlocal a = R:InvokeClient(p)\n");
        let report = scan_project(&graph_of(vec![waived, unwaived]));
        assert_eq!(report.waived_findings.len(), 1);
        let live: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ARB-007")
            .collect();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].script_id, "dom-2");
    }

    #[test]
    fn set_teleport_data_is_not_flagged_but_join_data_is() {
        let sender = server_script(
            "a",
            "SSS/Send",
            "local o = Instance.new(\"TeleportOptions\")\no:SetTeleportData({ lobby = true })\n",
        );
        let receiver = server_script(
            "b",
            "SSS/Recv",
            "local jd = player:GetJoinData()\nlocal coins = jd.TeleportData.coins\n",
        );
        let report = scan_project(&graph_of(vec![sender, receiver]));
        let hits: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ARB-008")
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].roblox_path, "SSS/Recv");
        assert_eq!(hits[0].line, 2);
    }

    #[test]
    fn handler_params_come_only_from_the_nearest_handler() {
        let lines = [
            "Buy.OnServerEvent:Connect(function(player, qty) end)",
            "Chest.Triggered:Connect(function(player)",
            "    profile.Data.Coins += 5",
            "end)",
        ];
        assert!(extract_enclosing_handler_client_params(&lines, 2).is_empty());
        assert_eq!(
            extract_enclosing_handler_client_params(&lines, 0),
            vec!["qty".to_string()]
        );

        let knit = [
            "function Trade.Client:Confirm(player, tradeId: number)",
            "  x = tradeId",
            "end",
        ];
        assert_eq!(
            extract_enclosing_handler_client_params(&knit, 1),
            vec!["tradeId"]
        );

        let bytenet = ["Move.listen(function(data, player)", "  x = data", "end)"];
        assert_eq!(
            extract_enclosing_handler_client_params(&bytenet, 1),
            vec!["data"]
        );

        // `function` embedded in an identifier is not a signature.
        assert!(extract_first_handler_client_params("myfunction(a, b)", false).is_empty());
    }

    #[test]
    fn utf8_rule_requires_a_client_param_on_the_sink() {
        let src = "Settings.OnServerEvent:Connect(function(player, volume)\n\
                   \tprint(player.Name)\n\
                   \tStore:SetAsync(player.UserId, 5)\n\
                   end)\n";
        let report = scan_project(&graph_of(vec![server_script("a", "SSS/Settings", src)]));
        assert!(!report.findings.iter().any(|f| f.rule_id == "ARB-002"));
    }

    #[test]
    fn diff_filter_matches_whole_path_segments_only() {
        assert!(path_has_suffix("/repo/src/a.luau", "src/a.luau"));
        assert!(path_has_suffix("src/a.luau", "src/a.luau"));
        assert!(!path_has_suffix("/repo/src/data.luau", "a.luau"));
        assert!(!path_has_suffix("/repo/src/a.luau", ""));
        assert_eq!(normalize_path(".\\src\\a.luau"), "src/a.luau");

        let mut a = server_script("a", "src/a.server.luau", "local r = R:InvokeClient(p)\n");
        a.disk_path = Some("/repo/src/a.server.luau".into());
        let mut b = server_script("b", "src/data.server.luau", "local r = R:InvokeClient(p)\n");
        b.disk_path = Some("/repo/src/data.server.luau".into());
        // `a.server.luau` must not match `data.server.luau` (old `ends_with` did).
        let changed = vec!["a.server.luau".to_string()];
        let report = scan_project_with_diff(&graph_of(vec![a, b]), None, Some(&changed));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].script_id, "a");
    }

    #[test]
    fn sarif_has_code_scanning_metadata_and_relative_uris() {
        let report = scan_project(&graph_of(vec![server_script(
            "a",
            "ServerScriptService/My Script",
            "local r = R:InvokeClient(p)\n",
        )]));
        let sarif = to_sarif_json(&report);
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
        let rule = &run["tool"]["driver"]["rules"][6];
        assert_eq!(rule["id"], "ARB-007");
        assert_eq!(rule["properties"]["security-severity"], "8.0");
        let result = &run["results"][0];
        assert_eq!(result["ruleIndex"], 6);
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "ServerScriptService/My%20Script"
        );
        let cwd = std::env::current_dir().unwrap();
        let abs = cwd.join("src").join("x.luau");
        assert_eq!(sarif_uri(&abs.to_string_lossy()), "src/x.luau");
    }

    #[test]
    fn interpolated_strings_do_not_start_comments() {
        let src = "local s = `a -- b {x}`\nlocal t = 1 -- real comment\n";
        let stripped = strip_comments_preserving_lines(src);
        assert!(stripped.contains("`a -- b {x}`"));
        assert!(!stripped.contains("real comment"));
        assert_eq!(stripped.lines().count(), 2);
    }

    #[test]
    fn ledger_attributes_findings_to_the_handler_that_contains_them() {
        let src = r#"local Remotes = game.ReplicatedStorage.Remotes
local buy = Remotes:WaitForChild("BuyItem")
buy.OnServerEvent:Connect(function(player, qty)
    profile.Data.Coins -= qty
end)
Remotes.Ping.OnServerEvent:Connect(function(player, n)
    print("ping")
end)
Remotes.Sell.OnServerEvent:Connect(function(player, amount)
    -- arbiter-ignore ARB-001: amount is validated by the anti-cheat middleware expires=2999-01-01
    profile.Data.Coins += amount
end)
"#;
        let mut graph = graph_of(vec![server_script("shop", "SSS/Shop", src)]);
        for name in ["BuyItem", "Ping", "Sell", "Orphan"] {
            graph.remotes.push(arbiter_dom::RemoteNode {
                name: name.into(),
                class_name: "RemoteEvent".into(),
                roblox_path: format!("ReplicatedStorage/Remotes/{name}"),
            });
        }
        graph.blink_files.push(arbiter_dom::BlinkFile {
            path: "net/x.blink".into(),
            source: "event Unused {\n  from: Client,\n  data: u8\n}\n".into(),
        });
        let report = scan_project(&graph);
        let ledger = &report.coverage_ledger;
        let status = |name: &str| {
            ledger
                .entries
                .iter()
                .find(|e| e.name == name)
                .map(|e| e.status)
                .unwrap_or_else(|| panic!("no entry {name}: {:#?}", ledger.entries))
        };
        assert_eq!(status("BuyItem"), SurfaceStatus::Vulnerable);
        assert_eq!(
            status("Ping"),
            SurfaceStatus::VerifiedSafe,
            "same file, different handler"
        );
        assert_eq!(status("Sell"), SurfaceStatus::Waived);
        assert_eq!(status("Orphan"), SurfaceStatus::NoHandlerFound);
        assert_eq!(status("Unused"), SurfaceStatus::NoHandlerFound);
        assert_eq!(
            (
                ledger.vulnerable,
                ledger.verified_safe,
                ledger.waived,
                ledger.no_handler
            ),
            (1, 1, 1, 2)
        );
        assert_eq!(ledger.unattributed_findings, 0);
        assert!(!ledger.all_resolved);
        let buy = ledger.entries.iter().find(|e| e.name == "BuyItem").unwrap();
        assert_eq!(buy.handler_lines, Some((3, 5)));
    }

    #[test]
    fn ledger_counts_findings_outside_handlers_as_unattributed() {
        let src = "local ok = Check:InvokeClient(somePlayer)\n\
                   Remotes.Ping.OnServerEvent:Connect(function(player)\n\
                   end)\n";
        let report = scan_project(&graph_of(vec![server_script("m", "SSS/M", src)]));
        let ledger = &report.coverage_ledger;
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "ARB-007" && f.line == 1));
        assert_eq!(ledger.vulnerable, 0);
        assert_eq!(ledger.unattributed_findings, 1);
        assert!(
            !ledger.all_resolved,
            "an unattributed finding keeps the ledger open"
        );
    }

    #[test]
    fn heuristics_still_run_when_the_script_does_not_parse() {
        let src = "Remote.OnServerEvent:Connect(function(player, qty)\n\
                   \x20   if qty <= 0 then return end\n\
                   \x20   profile.Data.Coins -= qty\n\
                   end) )) broken";
        let report = scan_project(&graph_of(vec![server_script("b", "SSS/B", src)]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-001")
            .expect("heuristic fallback");
        assert!(!f.ast_verified);
        assert_eq!(report.coverage_ledger.vulnerable, 1);
    }

    #[test]
    fn heuristic_infinity_guard_must_cap_the_target_parameter() {
        assert!(caps_param_above("if qty > 99 then", "qty"));
        assert!(caps_param_above("if qty>=MAX_QTY then", "qty"));
        assert!(caps_param_above("if 500 < qty then", "qty"));
        assert!(!caps_param_above("if qty > 0 then", "qty"));
        assert!(!caps_param_above("if qty >= 1 then", "qty"));
        assert!(!caps_param_above("if level > 99 then", "qty"));
        assert!(!caps_param_above("if myqty > 99 then", "qty"));

        // An unrelated `> 99` no longer clears MAY_BE_INF in the fallback.
        let src = "Remote.OnServerEvent:Connect(function(player, qty)\n\
                   \x20   if player.Level > 99 then return end\n\
                   \x20   if qty <= 0 then return end\n\
                   \x20   profile.Data.Coins -= qty\n\
                   end) )) broken";
        let report = scan_project(&graph_of(vec![server_script("b", "SSS/B", src)]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-001")
            .unwrap();
        assert!(
            f.remaining_taint.iter().any(|l| l == "MAY_BE_INF"),
            "{:?}",
            f.remaining_taint
        );
        let capped = src.replace("qty <= 0", "qty <= 0 or qty > 50");
        let report = scan_project(&graph_of(vec![server_script("b", "SSS/B", &capped)]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-001")
            .unwrap();
        assert!(
            !f.remaining_taint.iter().any(|l| l == "MAY_BE_INF"),
            "{:?}",
            f.remaining_taint
        );
    }

    #[test]
    fn only_ast_engine_findings_are_marked_ast_verified() {
        let src = "local DataStore = game:GetService(\"DataStoreService\"):GetDataStore(\"d\")\n\
                   Remote.OnServerEvent:Connect(function(player, newName)\n\
                   \x20   DataStore:SetAsync(player.UserId, newName)\n\
                   end)\n";
        let report = scan_project(&graph_of(vec![server_script("a", "SSS/A", src)]));
        let utf8 = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-002")
            .unwrap();
        let pcall = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-015")
            .unwrap();
        assert!(utf8.ast_verified, "ARB-002 comes from the AST engine");
        assert!(pcall.ast_verified, "ARB-015 comes from the AST rules");

        // A line-heuristic rule in a script that parses is still unverified.
        let backdoor = "local _ = require(1482910421)\n";
        let report = scan_project(&graph_of(vec![server_script("b", "SSS/B", backdoor)]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-005")
            .unwrap();
        assert!(!f.ast_verified, "ARB-005 is a line heuristic");
    }

    #[test]
    fn client_outcomes_and_economy_distance_are_reported() {
        // Tow That Car's two real issues and its sell handler, written as plain handlers.
        let src = "Commit.OnServerEvent:Connect(function(player, cursor01)\n\
                   \x20   if typeof(cursor01) ~= \"number\" then return end\n\
                   \x20   local timing = TowMath.timingFromCursor(math.clamp(cursor01, 0, 1))\n\
                   \x20   PlayerService.addCash(player, 50 * cashMult(timing))\n\
                   end)\n\
                   SellCar.OnServerEvent:Connect(function(player, uid)\n\
                   \x20   PlayerService.addCash(player, Yard.value(player, uid))\n\
                   \x20   WorldSetup.anchor(\"EastWing\", \"Anchor_SellFuse\")\n\
                   end)\n";
        let report = scan_project(&graph_of(vec![server_script("t", "SSS/T", src)]));
        let outcome = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-019")
            .expect("ARB-019");
        assert_eq!(outcome.line, 4);
        assert_eq!(outcome.target_param.as_deref(), Some("cursor01"));
        assert_eq!(outcome.severity, Severity::Medium);
        assert!(outcome.ast_verified);

        let sell = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-004")
            .expect("ARB-004");
        assert_eq!(sell.line, 6);
        assert_eq!(sell.title, "Economy action without a location check");
        assert_eq!(sell.confidence, Confidence::Advisory);
        assert!(all_rules().iter().any(|r| r.id == "ARB-019"));
    }

    #[test]
    fn structural_rules_are_scoped_to_their_handler() {
        // One pcall in the script no longer hides an unguarded write in a handler, and a
        // ProcessReceipt that only mentions PurchaseId elsewhere is still reported.
        let src = "local DS = game:GetService(\"DataStoreService\"):GetDataStore(\"d\")\n\
                   local MPS = game:GetService(\"MarketplaceService\")\n\
                   local ok = pcall(print, \"boot\")\n\
                   Save.OnServerEvent:Connect(function(player, v)\n\
                   \x20   DS:UpdateAsync(player.UserId, function() return 1 end)\n\
                   end)\n\
                   MPS.ProcessReceipt = function(info)\n\
                   \x20   return Enum.ProductPurchaseDecision.PurchaseGranted\n\
                   end\n\
                   local seen = { PurchaseId = true }\n";
        let report = scan_project(&graph_of(vec![server_script("c", "SSS/C", src)]));
        let got: Vec<(&str, usize, bool)> = report
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "ARB-006" | "ARB-015"))
            .map(|f| (f.rule_id.as_str(), f.line, f.ast_verified))
            .collect();
        assert_eq!(got, vec![("ARB-006", 7, true), ("ARB-015", 5, true)]);
        let ds = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-015")
            .unwrap();
        assert_eq!(ds.title, "Unguarded DataStore:UpdateAsync without pcall");

        // With an unresolvable handler the heuristics still run, unverified.
        let src = "local DS = game:GetService(\"DataStoreService\"):GetDataStore(\"d\")\n\
                   Save.OnServerEvent:Connect(Handlers.save)\n\
                   function x(p) DS:SetAsync(p, 1) end\n";
        let report = scan_project(&graph_of(vec![server_script("d", "SSS/D", src)]));
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ARB-015")
            .unwrap();
        assert!(!f.ast_verified);
    }

    fn ledger_rows(report: &ScanReport) -> Vec<(String, SurfaceStatus)> {
        report
            .coverage_ledger
            .entries
            .iter()
            .map(|e| (e.name.clone(), e.status))
            .collect()
    }

    fn intent_dispatcher() -> ScriptUnit {
        let mut m = server_script(
            "ps",
            "ServerScriptService/Server/PlayerService",
            "local Net = require(script.Parent.Net)\n\
             local PlayerService = {}\n\
             local intentHandlers = {}\n\
             function PlayerService.onIntent(action, fn)\n\
             \x20   intentHandlers[action] = fn\n\
             end\n\
             function PlayerService.init()\n\
             \x20   local intent = Net.remote(\"Intent\")\n\
             \x20   intent.OnServerEvent:Connect(function(player, action, payload)\n\
             \x20       if type(action) ~= \"string\" or not table.find(Allowed, action) then return end\n\
             \x20       local fn = intentHandlers[action]\n\
             \x20       if fn then fn(player, payload) end\n\
             \x20   end)\n\
             end\n\
             return PlayerService\n",
        );
        m.exec_context = ExecContext::Module;
        m
    }

    fn module(id: &str, path: &str, source: &str) -> ScriptUnit {
        let mut m = server_script(id, path, source);
        m.exec_context = ExecContext::Module;
        m
    }

    #[test]
    fn scan_follows_action_registries_into_each_action_handler() {
        let mut shop = server_script(
            "shop",
            "ServerScriptService/Server/ShopService",
            "local PlayerService = require(script.Parent.PlayerService)\n\
             local Shop = {}\n\
             function Shop.init()\n\
             \x20   PlayerService.onIntent(\"Buy\", function(player, qty)\n\
             \x20       local cost = 500 * qty\n\
             \x20       player:SetAttribute(\"Cash\", player:GetAttribute(\"Cash\") - cost)\n\
             \x20   end)\n\
             \x20   PlayerService.onIntent(\"Equip\", function(player, id)\n\
             \x20       if typeof(id) ~= \"string\" then return end\n\
             \x20   end)\n\
             end\n\
             return Shop\n",
        );
        shop.exec_context = ExecContext::Module;
        let report = scan_project(&graph_of(vec![intent_dispatcher(), shop]));
        let arb001: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ARB-001")
            .map(|f| (f.roblox_path.as_str(), f.target_param.as_deref()))
            .collect();
        assert_eq!(
            arb001,
            vec![("ServerScriptService/Server/ShopService", Some("qty"))]
        );
        let rows = ledger_rows(&report);
        // The dispatcher is named by the remote's instance name, not the local `intent`.
        assert!(rows.contains(&("Intent".into(), SurfaceStatus::VerifiedSafe)));
        assert!(rows.contains(&("Intent:Buy".into(), SurfaceStatus::Vulnerable)));
        assert!(rows.contains(&("Intent:Equip".into(), SurfaceStatus::VerifiedSafe)));
        assert_eq!(report.coverage_ledger.dispatcher_unresolved, 0);
    }

    #[test]
    fn actions_missing_from_the_dispatcher_allow_list_are_reported_as_info() {
        let dispatcher = module(
            "ps",
            "ServerScriptService/Server/PlayerService",
            "local Contracts = require(game:GetService(\"ReplicatedStorage\").Contracts)\n\
             local PlayerService = {}\n\
             local intentHandlers = {}\n\
             function PlayerService.onIntent(action, fn)\n\
             \x20   intentHandlers[action] = fn\n\
             end\n\
             function PlayerService.init()\n\
             \x20   local intent = Net.remote(\"Intent\")\n\
             \x20   intent.OnServerEvent:Connect(function(player, action, payload)\n\
             \x20       if type(action) ~= \"string\" or not table.find(Contracts.Intents, action) then return end\n\
             \x20       local fn = intentHandlers[action]\n\
             \x20       if fn then fn(player, payload) end\n\
             \x20   end)\n\
             end\n\
             return PlayerService\n",
        );
        let contracts = module(
            "c",
            "ReplicatedStorage/Contracts",
            "local Contracts = { Intents = table.freeze({ \"Buy\" }) }\nreturn table.freeze(Contracts)\n",
        );
        let shop = module(
            "shop",
            "ServerScriptService/Server/ShopService",
            "local PlayerService = require(script.Parent.PlayerService)\n\
             PlayerService.onIntent(\"Buy\", function(player, qty)\n\
             \x20   player:SetAttribute(\"Cash\", player:GetAttribute(\"Cash\") - 500 * qty)\n\
             end)\n\
             PlayerService.onIntent(\"Sell\", function(player, qty)\n\
             \x20   player:SetAttribute(\"Cash\", player:GetAttribute(\"Cash\") + 500 * qty)\n\
             end)\n",
        );
        let report = scan_project(&graph_of(vec![dispatcher, contracts, shop]));
        let arb001: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ARB-001")
            .map(|f| (f.line, f.severity))
            .collect();
        // Buy is on the list: full severity. Sell is not: the dispatcher drops it.
        assert_eq!(arb001, vec![(3, Severity::Critical), (6, Severity::Info)]);
        let sell = report.findings.iter().find(|f| f.line == 6).unwrap();
        assert!(
            sell.message.starts_with("Unreachable today"),
            "{}",
            sell.message
        );
        let rows = ledger_rows(&report);
        assert!(rows.contains(&("Intent:Buy".into(), SurfaceStatus::Vulnerable)));
        assert!(!rows.contains(&("Intent:Sell".into(), SurfaceStatus::Vulnerable)));
    }

    #[test]
    fn a_dispatcher_with_no_registered_actions_is_unresolved_not_safe() {
        let report = scan_project(&graph_of(vec![intent_dispatcher()]));
        assert_eq!(
            ledger_rows(&report),
            vec![("Intent".into(), SurfaceStatus::DispatcherUnresolved)]
        );
        assert_eq!(report.coverage_ledger.dispatcher_unresolved, 1);
        assert!(!report.coverage_ledger.all_resolved);
    }

    #[test]
    fn scan_follows_a_handler_table_filled_in_the_same_script() {
        let script = server_script(
            "h",
            "ServerScriptService/Actions",
            "local handlers = {}\n\
             handlers.Buy = function(player, qty)\n\
             \x20   player.leaderstats.Coins.Value -= 10 * qty\n\
             end\n\
             local Remote = game.ReplicatedStorage.Action\n\
             Remote.OnServerEvent:Connect(function(player, action, payload)\n\
             \x20   local h = handlers[action]\n\
             \x20   if h then h(player, payload) end\n\
             end)\n",
        );
        let report = scan_project(&graph_of(vec![script]));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "ARB-001" && f.target_param.as_deref() == Some("qty")));
        let rows = ledger_rows(&report);
        assert!(rows.contains(&("Action:Buy".into(), SurfaceStatus::Vulnerable)));
        assert_eq!(report.coverage_ledger.dispatcher_unresolved, 0);
    }

    #[test]
    fn handler_rules_judge_each_registered_action_in_its_own_row() {
        let mut yard = server_script(
            "yard",
            "ServerScriptService/Server/YardService",
            "local PlayerService = require(script.Parent.PlayerService)\n\
             local YardService = {}\n\
             function YardService.sell(player, uid)\n\
             \x20   local car = Yard.take(player, uid)\n\
             \x20   if not car then return end\n\
             \x20   PlayerService.addCash(player, car.value)\n\
             \x20   WorldSetup.anchor(\"EastWing\", \"Anchor_SellFuse\")\n\
             end\n\
             function YardService.grabResult(player, payload)\n\
             \x20   local hits = math.clamp(payload.hits, 0, 3)\n\
             \x20   DropMath.roll(player, hits)\n\
             end\n\
             function YardService.init()\n\
             \x20   PlayerService.onIntent(\"SellCar\", YardService.sell)\n\
             \x20   PlayerService.onIntent(\"GrabResult\", YardService.grabResult)\n\
             end\n\
             return YardService\n",
        );
        yard.exec_context = ExecContext::Module;
        let report = scan_project(&graph_of(vec![intent_dispatcher(), yard]));
        let rows: HashMap<String, Vec<String>> = report
            .coverage_ledger
            .entries
            .iter()
            .map(|e| (e.name.clone(), e.finding_ids.clone()))
            .collect();
        // The distance finding sits on the registration line, the outcome finding
        // inside the function; each lands in its own action's row.
        assert_eq!(rows["Intent:SellCar"], vec!["ARB-004".to_string()]);
        assert_eq!(rows["Intent:GrabResult"], vec!["ARB-019".to_string()]);
        assert!(rows["Intent"].is_empty());
        assert_eq!(report.coverage_ledger.unattributed_findings, 0);
    }

    fn arb005(report: &ScanReport) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ARB-005")
            .collect()
    }

    /// Tow That Car's car loader: ids from a frozen table in a shared module, passed
    /// through a module function and a loop into a local helper.
    #[test]
    fn arb005_load_asset_with_frozen_game_ids_is_info() {
        let ids = module(
            "ids",
            "ReplicatedStorage/Shared/AssetIds",
            "local AssetIds = {\n  Cars = table.freeze({ Wrecker = 70835900557271, Van = 125310027915121 }),\n}\nreturn table.freeze(AssetIds)\n",
        );
        let pack = module(
            "pack",
            "ServerScriptService/Server/CarPack",
            r#"local InsertService = game:GetService("InsertService")
local CarPack = {}
local function build(vehicleId, assetId)
	local ok, loaded = pcall(function()
		return InsertService:LoadAsset(assetId)
	end)
	return loaded
end
function CarPack.preload(assetIds)
	for vehicleId, assetId in assetIds do
		task.spawn(function()
			build(vehicleId, assetId)
		end)
	end
end
return CarPack
"#,
        );
        let main = server_script(
            "main",
            "ServerScriptService/Server",
            r#"local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Shared = ReplicatedStorage:WaitForChild("Shared")
local AssetIds = require(Shared:WaitForChild("AssetIds"))
local CarPack = require(script:WaitForChild("CarPack"))
CarPack.preload(AssetIds.Cars)
"#,
        );
        let report = scan_project(&graph_of(vec![ids, pack, main]));
        let found = arb005(&report);
        assert_eq!(found.len(), 1, "{found:?}");
        let f = found[0];
        assert_eq!((f.severity, f.line), (Severity::Info, 5));
        assert!(
            f.message.contains("ReplicatedStorage/Shared/AssetIds"),
            "{}",
            f.message
        );
        assert!(report.coverage_ledger.all_resolved);
    }

    #[test]
    fn arb005_load_asset_with_client_id_stays_critical() {
        let src = r#"local InsertService = game:GetService("InsertService")
Remote.OnServerEvent:Connect(function(player, id)
	InsertService:LoadAsset(tonumber(id))
end)
local function spawnFor(player, assetId)
	return InsertService:LoadAsset(assetId)
end
Other.OnServerEvent:Connect(spawnFor)
"#;
        let report = scan_project(&graph_of(vec![server_script(
            "s",
            "ServerScriptService/Load",
            src,
        )]));
        let found = arb005(&report);
        assert_eq!(found.len(), 2, "{found:?}");
        for f in found {
            assert_eq!(f.severity, Severity::Critical);
            assert!(
                f.remaining_taint.contains(&"CLIENT_ASSET_ID".to_string()),
                "{f:?}"
            );
        }
    }

    #[test]
    fn arb005_client_reaching_a_module_loader_stays_critical() {
        let pack = module(
            "pack",
            "ServerStorage/Pack",
            "local IS = game:GetService(\"InsertService\")\nlocal Pack = {}\nfunction Pack.load(id)\n  return IS:LoadAsset(id)\nend\nreturn Pack\n",
        );
        let ok_caller = server_script(
            "a",
            "ServerScriptService/A",
            "local Pack = require(game:GetService(\"ServerStorage\").Pack)\nPack.load(123456789)\n",
        );
        let bad_caller = server_script(
            "b",
            "ServerScriptService/B",
            "local Pack = require(game:GetService(\"ServerStorage\").Pack)\nR.OnServerEvent:Connect(function(p, id) Pack.load(id) end)\n",
        );
        let report = scan_project(&graph_of(vec![pack.clone(), ok_caller.clone()]));
        assert_eq!(arb005(&report)[0].severity, Severity::Info);
        let report = scan_project(&graph_of(vec![pack, ok_caller, bad_caller]));
        assert_eq!(arb005(&report)[0].severity, Severity::Critical);
    }

    #[test]
    fn arb005_constant_table_indexed_by_client_key_is_info() {
        let src = r#"local IS = game:GetService("InsertService")
local Ids = table.freeze({ Red = 111111, Blue = 222222 })
R.OnServerEvent:Connect(function(player, color)
	local id = Ids[color]
	if id then IS:LoadAsset(id) end
end)
"#;
        let report = scan_project(&graph_of(vec![server_script(
            "s",
            "ServerScriptService/S",
            src,
        )]));
        assert_eq!(arb005(&report)[0].severity, Severity::Info);
    }

    #[test]
    fn arb005_untraced_and_untrusted_shapes_stay_critical() {
        let cases = [
            // An attribute anyone with write access can set.
            "local IS = game:GetService(\"InsertService\")\nIS:LoadAsset(workspace:GetAttribute(\"Car\"))\n",
            // An unfrozen table a remote writes into.
            "local IS = game:GetService(\"InsertService\")\nlocal Ids = { A = 1 }\nR.OnServerEvent:Connect(function(p, k, v) Ids[k] = v end)\nIS:LoadAsset(Ids.A)\n",
            // A loader used as a callback: its callers can't be seen.
            "local IS = game:GetService(\"InsertService\")\nlocal function load(id) IS:LoadAsset(id) end\nSignal.Event:Connect(load)\n",
            // A loader nobody calls.
            "local IS = game:GetService(\"InsertService\")\nlocal function load(id) IS:LoadAsset(id) end\n",
        ];
        for src in cases {
            let report = scan_project(&graph_of(vec![server_script(
                "s",
                "ServerScriptService/S",
                src,
            )]));
            let found = arb005(&report);
            assert_eq!(found.len(), 1, "{src}");
            assert_eq!(found[0].severity, Severity::Critical, "{src}");
        }
    }

    #[test]
    fn arb005_literal_ids_are_info_except_in_free_models_and_backdoors() {
        let src = "local IS = game:GetService(\"InsertService\")\nIS:LoadAsset(1234567)\n";
        let report = scan_project(&graph_of(vec![server_script(
            "s",
            "ServerScriptService/S",
            src,
        )]));
        assert_eq!(arb005(&report)[0].severity, Severity::Info);

        let mut free_model = server_script("w", "Workspace/Tree/Weld", src);
        free_model.is_in_workspace = true;
        free_model.top_service = "Workspace".into();
        let report = scan_project(&graph_of(vec![free_model]));
        assert_eq!(arb005(&report)[0].severity, Severity::Critical);

        let backdoor = format!("{src}local _ = getfenv()\n");
        let report = scan_project(&graph_of(vec![server_script(
            "s",
            "ServerScriptService/S",
            &backdoor,
        )]));
        let found = arb005(&report);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn info_findings_do_not_open_the_ledger_or_count_as_vulnerable() {
        let src = r#"local IS = game:GetService("InsertService")
local IDS = { Car = 123456 }
Remote.OnServerEvent:Connect(function(player)
	IS:LoadAsset(IDS.Car)
end)
IS:LoadAsset(IDS.Car)
"#;
        let report = scan_project(&graph_of(vec![server_script(
            "s",
            "ServerScriptService/S",
            src,
        )]));
        assert!(arb005(&report).iter().all(|f| f.severity == Severity::Info));
        assert_eq!(report.coverage_ledger.vulnerable, 0);
        assert_eq!(report.coverage_ledger.unattributed_findings, 0);
        assert!(report.coverage_ledger.all_resolved);
        let sarif = to_sarif_json(&report);
        assert!(sarif.to_string().contains("\"level\":\"note\""));
    }

    #[test]
    fn runtime_confirmation_marks_the_surface_and_old_ledgers_still_load() {
        // A ledger written before Confirmed existed has no `confirmed` count.
        let mut ledger: CoverageLedger = serde_json::from_str(
            r#"{"total_surfaces":0,"verified_safe":0,"vulnerable":0,"waived":0,
                "all_resolved":true,"entries":[]}"#,
        )
        .unwrap();
        ledger.mark_confirmed(
            "Intent:GrabResult",
            "RT-002",
            "arbiter-replays/RT-002.json",
            "Runtime",
        );
        ledger.mark_confirmed("Intent:GrabResult", "RT-002", "other.json", "Runtime");
        assert_eq!(ledger.confirmed, 1);
        assert_eq!(ledger.total_surfaces, 1);
        assert!(!ledger.all_resolved);
        let e = &ledger.entries[0];
        assert_eq!(e.status, SurfaceStatus::Confirmed);
        assert_eq!(e.finding_ids, vec!["RT-002".to_string()]);
        assert_eq!(e.replay.as_deref(), Some("arbiter-replays/RT-002.json"));
    }
}
