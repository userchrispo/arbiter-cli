//! AST versions of the structural rules ARB-003 (race), ARB-004 (distance),
//! ARB-006 (ProcessReceipt idempotency) and ARB-015 (DataStore writes without pcall).
//!
//! The line heuristics in `lib.rs` decide these rules from words anywhere in a file:
//! one `pcall(` silences every unguarded `SetAsync`, a `debounce` variable in one
//! handler counts as a lock in all of them, and a `PurchaseId` read outside the receipt
//! callback hides a non-idempotent one. Here each handler body (and the same-script
//! functions it calls, up to three levels deep) is walked in source order and the rule
//! is decided from what happens inside it:
//!
//! - **ARB-003.** A trade/claim/redeem/reward handler that yields (`task.wait`, `wait`,
//!   DataStore calls) before taking a lock. A lock is a check-then-set on a shared value
//!   (`if busy[player] then return end; busy[player] = true`), a write to a lock-named
//!   value, or a call to a lock/acquire helper.
//! - **ARB-004.** A chest/pickup/collect/harvest handler with no distance check
//!   (`.Magnitude`, `:GetPivot()`, `:DistanceFromCharacter()`, a distance/range helper).
//!   `ProximityPrompt.Triggered` handlers are skipped: it is the one event whose
//!   activation distance the server checks. ClickDetector clicks, prompt hold events,
//!   DragDetector events and `Touched` get no server check, so one of those that
//!   grants value or performs a pickup needs its own distance check.
//! - **ARB-006.** A `ProcessReceipt` or `BindReceiptHandler` callback (or a function it
//!   calls) never reads `PurchaseId` (or, for Robux transfers, `TransferRequestId`).
//!   Separately, a receipt callback that returns `PurchaseGranted` (or
//!   `ReceiptDecision.Processed`) inside the failure branch of a pcall'd save, or after
//!   a pcall'd save whose result it never checks.
//! - **ARB-022.** A `PromptProductPurchaseFinished` / `PromptPurchaseFinished` handler
//!   that grants anything (the client can fake those events), or a
//!   `PromptGamePassPurchaseFinished` handler that grants without calling
//!   `UserOwnsGamePassAsync`.
//! - **ARB-015.** Each `SetAsync` / `UpdateAsync` / `IncrementAsync` / `RemoveAsync` on a
//!   DataStore that is not inside `pcall` / `xpcall`.
//!
//! Findings are reported on a line inside the handler (the call site, for writes made
//! by a helper), so the Coverage Ledger attributes them to their surface.

use crate::ast_taint::{
    args_of, callee_text, ident, index_key, index_view_with, is_currency_target, is_economy_call,
    last_segment, line_of, string_literal, strip, var_path, words, IndexView, Registrar,
};
use crate::parse_guard::with_parsed_ast;
use full_moon::ast::{
    Ast, Block, Call, Expression, Field, FunctionBody, Index, LastStmt, Prefix, Stmt, Suffix, Var,
};
use std::collections::HashSet;

/// Depth of calls into same-script functions followed from a handler.
const MAX_CALL_DEPTH: usize = 3;

/// Statements walked per handler; a handler past it leaves the script to the heuristics.
const STATEMENT_BUDGET: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum StructRule {
    /// ARB-003
    Race,
    /// ARB-004
    Distance,
    /// ARB-015
    DataStorePcall,
    /// ARB-004, economy variant: a sell/buy/claim handler tied to a world location
    /// that never checks the player is there.
    EconomyDistance,
    /// ARB-019
    ClientOutcome,
    /// ARB-004, instance variant: a click, prompt-hold, drag or touch handler that
    /// grants value with no distance check.
    InstanceDistance,
    /// ARB-022: a grant inside `PromptProductPurchaseFinished` / `PromptPurchaseFinished`.
    PromptPurchaseGrant,
    /// ARB-022, game pass variant: a grant inside `PromptGamePassPurchaseFinished` with
    /// no `UserOwnsGamePassAsync` check.
    GamePassGrant,
    /// ARB-031: a check that gates `PromptProductPurchase` and that the receipt never
    /// repeats; `method` names the check.
    ReceiptRecheck,
    /// ARB-032: a "done" / "finished" message that ends a timed step with no check of
    /// the time that has passed; `method` is the message's name.
    TimedStep,
    /// ARB-034: a TextService filter call outside `pcall`; `method` is the call.
    FilterPcall,
    /// ARB-035: `JSONDecode` outside `pcall` after the handler has changed state.
    DecodeAfterChange,
    /// ARB-036: an HTTP request on every remote call with no rate limit; `method`
    /// is the HttpService method.
    HttpRate,
    /// ARB-037: `ShouldDeliverCallback` decides on `TextChatMessage.Metadata`.
    ChatMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StructFinding {
    pub rule: StructRule,
    /// 1-based line inside the handler body (or its registration line for ARB-004).
    pub line: usize,
    /// The DataStore method for ARB-015 (`SetAsync`).
    pub method: Option<String>,
    /// The client value for ARB-019 (`cursor01`, `payload.hits`).
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Receipt {
    /// No `ProcessReceipt` assignment or declaration was found.
    Absent,
    /// A `ProcessReceipt` callback could not be resolved to a function in this script.
    Unresolved,
    /// Every callback was resolved; these are the registration lines of the ones that
    /// never read `PurchaseId`.
    Checked(Vec<usize>),
}

#[derive(Debug, Clone)]
pub(crate) struct StructAnalysis {
    /// `false` when a handler's callback was unresolved or a walk ran out of budget;
    /// the caller then uses the heuristics for ARB-003/004/015.
    pub handlers_complete: bool,
    pub findings: Vec<StructFinding>,
    pub receipt: Receipt,
    /// ARB-022 findings. They come from MarketplaceService signal handlers, not from
    /// remote handlers, so they do not depend on `handlers_complete`.
    pub purchase: Vec<StructFinding>,
    /// Lines of receipt returns that grant after a failed or unchecked save.
    pub granted_unsaved: Vec<usize>,
    /// ARB-031 findings, on the receipt callback's registration line.
    pub receipt_rechecks: Vec<StructFinding>,
}

/// Parses `src` (the script at `script_path`) and evaluates the structural rules.
/// Returns `None` when it does not parse.
/// `registrars` are the project's action registrars (see `ast_taint::find_registrars`),
/// so each registered action is judged as a handler of its own.
pub(crate) fn analyze(
    src: &str,
    script_path: &str,
    registrars: &[Registrar],
) -> Option<StructAnalysis> {
    with_parsed_ast(src, |ast| analyze_ast(ast, src, script_path, registrars))
}

/// The code on a source line, without a trailing comment.
fn line_code(src: &str, line: usize) -> &str {
    let text = src.lines().nth(line.saturating_sub(1)).unwrap_or("");
    text.split("--").next().unwrap_or(text)
}

fn analyze_ast(
    ast: &Ast,
    src: &str,
    script_path: &str,
    registrars: &[Registrar],
) -> StructAnalysis {
    let view = index_view_with(ast, script_path, registrars);
    let code = crate::strip_comments_preserving_lines(src);
    let mut facts = ScriptFacts {
        uses_datastore_service: src.contains("DataStoreService"),
        timed: ["os.clock()", "tick()", "GetServerTimeNow()", "task.delay("]
            .iter()
            .any(|t| code.contains(t)),
        ..ScriptFacts::default()
    };
    facts.block(ast.nodes());

    let mut findings = Vec::new();
    let mut handlers_complete = true;
    for h in &view.handlers {
        let Some(body) = h.body else {
            handlers_complete = false;
            continue;
        };
        let mut w = Walker::new(&view);
        w.body(body);
        if w.exhausted() {
            handlers_complete = false;
            continue;
        }
        let anchor = h.anchor_line;
        let anchor_text = line_code(src, anchor);
        findings.extend(race(&w.events, anchor_text));
        if h.instance_event {
            findings.extend(instance_distance(&w.events, anchor_text, anchor));
        } else if !h.engine_bounded {
            findings.extend(distance(&w.events, anchor_text, anchor));
        }
        findings.extend(datastore_writes(&w.events, &facts));
        if facts.timed {
            findings.extend(timed_step(&w.events, anchor_text, &view));
        }
        findings.extend(filter_outside_pcall(&w.events));
        findings.extend(decode_after_change(&w.events));
        if !h.instance_event && !h.engine_bounded {
            findings.extend(http_without_rate_limit(&w.events));
        }
        match crate::ast_outcome::client_outcome(&view, h) {
            Ok(Some((line, target))) => findings.push(StructFinding {
                rule: StructRule::ClientOutcome,
                line,
                method: None,
                target: Some(target),
            }),
            Ok(None) => {}
            Err(()) => handlers_complete = false,
        }
    }
    for (line, cb) in &facts.deliver_callbacks {
        let body = match cb {
            Callback::Body(b) => Some(*b),
            Callback::Named(n) => view.functions.get(n).copied(),
            Callback::Unknown => None,
        };
        let Some(body) = body else { continue };
        let mut w = Walker::new(&view);
        w.body(body);
        let reads = w
            .events
            .iter()
            .any(|e| matches!(&e.kind, Kind::Index(k) if k == "Metadata"));
        if reads && !w.exhausted() {
            findings.push(StructFinding {
                rule: StructRule::ChatMetadata,
                line: *line,
                method: None,
                target: None,
            });
        }
    }
    findings.sort_by_key(|f| (f.line, f.rule));
    findings.dedup();

    let receipt = if facts.receipts.is_empty() {
        Receipt::Absent
    } else {
        let mut missing = Vec::new();
        let mut resolved = true;
        for (line, cb) in &facts.receipts {
            let body = match cb {
                Callback::Body(b) => Some(*b),
                Callback::Named(n) => view.functions.get(n).copied(),
                Callback::Unknown => None,
            };
            let Some(body) = body else {
                resolved = false;
                break;
            };
            let mut w = Walker::new(&view);
            w.body(body);
            if w.exhausted() {
                resolved = false;
                break;
            }
            let reads_id = w.events.iter().any(|e| {
                matches!(&e.kind, Kind::Index(k) if k == "PurchaseId" || k == "TransferRequestId")
            });
            if !reads_id {
                missing.push(*line);
            }
        }
        if resolved {
            Receipt::Checked(missing)
        } else {
            Receipt::Unresolved
        }
    };

    let purchase = purchase_findings(&view, &facts);
    let mut granted_unsaved = Vec::new();
    for (_, cb) in &facts.receipts {
        let body = match cb {
            Callback::Body(b) => Some(*b),
            Callback::Named(n) => view.functions.get(n).copied(),
            Callback::Unknown => None,
        };
        if let Some(body) = body {
            let mut scan = SaveOrder::default();
            scan.block(body.block(), false);
            granted_unsaved.extend(scan.lines);
        }
    }
    granted_unsaved.sort_unstable();
    granted_unsaved.dedup();
    let receipt_rechecks = receipt_rechecks(&view, &facts);

    StructAnalysis {
        handlers_complete,
        findings,
        receipt,
        purchase,
        granted_unsaved,
        receipt_rechecks,
    }
}

/// Words of a message that reports the end of a step: `CinematicDone`,
/// `RaceFinished`, `MinigameComplete`, `SkipIntro`.
const STEP_END_WORDS: [&str; 8] = [
    "done",
    "finish",
    "finished",
    "complete",
    "completed",
    "end",
    "ended",
    "skip",
];

/// The name in `anchor_text` (an identifier or string literal) that says the client
/// finished a step.
fn step_end_name(anchor_text: &str) -> Option<String> {
    anchor_text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty() && !t.starts_with(|c: char| c.is_ascii_digit()))
        .find(|t| {
            let w = words(t);
            w.len() >= 2 && w.iter().any(|w| STEP_END_WORDS.contains(&w.as_str()))
        })
        .map(str::to_string)
}

/// ARB-032. A handler for a message such as `CinematicDone` that moves the player on
/// (calls into the game's own functions or changes shared state) but never reads a
/// clock, in a script that times things elsewhere (`os.clock()`, `task.delay`). The
/// server then ends the step whenever the client says so: a client can send the
/// message at once and skip the wait the step was meant to take.
fn timed_step(events: &[Event], anchor_text: &str, view: &IndexView<'_>) -> Option<StructFinding> {
    let name = step_end_name(anchor_text)?;
    if reads_clock(events) {
        return None;
    }
    let acts = events
        .iter()
        .filter(|e| !e.deferred)
        .find(|e| match &e.kind {
            Kind::Call {
                name,
                method: false,
                ..
            } => view.functions.contains_key(name.as_str()),
            Kind::Assign { .. } | Kind::CurrencyUpdate => true,
            _ => false,
        })?;
    Some(StructFinding {
        rule: StructRule::TimedStep,
        line: acts.line,
        method: Some(name),
        target: None,
    })
}

/// Whether the handler's own path reads a clock: `os.clock()`, `tick()`,
/// `workspace:GetServerTimeNow()`, `DateTime.now()`, or compares an elapsed time.
fn reads_clock(events: &[Event]) -> bool {
    events
        .iter()
        .filter(|e| !e.deferred)
        .any(|e| match &e.kind {
            Kind::Call { name, .. } => matches!(
                last_segment(name),
                "clock" | "tick" | "time" | "GetServerTimeNow" | "now"
            ),
            Kind::Index(k) => k == "DistributedGameTime",
            Kind::Condition(roots) => roots.iter().any(|r| {
                let low = r.to_ascii_lowercase();
                // `os.clock() - t < MIN`, `tick() >= readyAt`: the roots of a clock read.
                matches!(r.as_str(), "os" | "tick" | "time" | "DateTime")
                    || low.contains("elapsed")
                    || low.contains("deadline")
            }),
            _ => false,
        })
}

const FILTER_METHODS: [&str; 5] = [
    "FilterStringAsync",
    "GetNonChatStringForBroadcastAsync",
    "GetNonChatStringForUserAsync",
    "GetChatForUserAsync",
    "FilterAndTranslateStringAsync",
];

/// ARB-034. `TextService:FilterStringAsync` and the `TextFilterResult` getters are web
/// calls that can fail, and Roblox's documentation says to wrap them in `pcall`.
/// Outside one, a failure stops the handler with an error, and the usual way around
/// that (showing the text anyway) breaks Roblox's filtering rules.
fn filter_outside_pcall(events: &[Event]) -> Vec<StructFinding> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            Kind::Call {
                name,
                method: true,
                in_pcall: false,
                ..
            } if FILTER_METHODS.contains(&name.as_str()) => Some(StructFinding {
                rule: StructRule::FilterPcall,
                line: e.line,
                method: Some(name.clone()),
                target: None,
            }),
            _ => None,
        })
        .collect()
}

/// ARB-035. A remote handler that changes shared state (a field, currency, an economy
/// call or a DataStore write) and then calls `HttpService:JSONDecode` outside `pcall`:
/// a client string that is not valid JSON raises an error there, and the handler stops
/// with the first half of its work done and the rest (the refund, the matching write)
/// never run.
fn decode_after_change(events: &[Event]) -> Option<StructFinding> {
    let on_path: Vec<&Event> = events.iter().filter(|e| !e.deferred).collect();
    let decode = on_path.iter().position(|e| {
        matches!(&e.kind, Kind::Call { name, method: true, in_pcall: false, .. } if name == "JSONDecode")
    })?;
    let changed = on_path[..decode].iter().any(|e| match &e.kind {
        Kind::Assign { .. } | Kind::CurrencyUpdate => true,
        Kind::Call { name, method, .. } => {
            is_economy_call(name)
                || (*method
                    && matches!(
                        name.as_str(),
                        "SetAsync"
                            | "UpdateAsync"
                            | "IncrementAsync"
                            | "RemoveAsync"
                            | "SetAttribute"
                    ))
        }
        _ => false,
    });
    changed.then(|| StructFinding {
        rule: StructRule::DecodeAfterChange,
        line: on_path[decode].line,
        method: None,
        target: None,
    })
}

/// Names that show a handler limits how often it runs: a cooldown, a rate limit, a
/// throttle, a token bucket, a last-request time, a lock.
fn rate_limit_name(text: &str) -> bool {
    words(last_segment(text)).iter().any(|w| {
        matches!(
            w.as_str(),
            "cooldown"
                | "cooldowns"
                | "rate"
                | "ratelimit"
                | "throttle"
                | "throttled"
                | "limit"
                | "limiter"
                | "bucket"
                | "buckets"
                | "budget"
                | "debounce"
                | "busy"
                | "lock"
                | "locked"
                | "last"
                | "allow"
                | "quota"
                | "pending"
                | "inflight"
        )
    })
}

/// ARB-036. Roblox caps HttpService at 500 requests per minute, shared by every HTTP
/// feature of the game. A remote handler that makes a request on each call, with no
/// cooldown, lets one client use that budget up (and the quota of the service it
/// calls) and break the game's other HTTP features.
fn http_without_rate_limit(events: &[Event]) -> Option<StructFinding> {
    let request = events.iter().find(|e| {
        matches!(&e.kind, Kind::Call { name, method: true, receiver, .. }
            if matches!(name.as_str(), "GetAsync" | "PostAsync" | "RequestAsync")
                && receiver.contains("Http"))
    })?;
    if reads_clock(events) {
        return None;
    }
    let limited = events.iter().any(|e| match &e.kind {
        Kind::Condition(roots) => roots.iter().any(|r| rate_limit_name(r)),
        Kind::Assign { root, .. } => rate_limit_name(root),
        Kind::Call { name, .. } => rate_limit_name(name),
        _ => false,
    });
    if limited {
        return None;
    }
    let Kind::Call { name, .. } = &request.kind else {
        return None;
    };
    Some(StructFinding {
        rule: StructRule::HttpRate,
        line: request.line,
        method: Some(name.clone()),
        target: None,
    })
}

/// Words that name a purchase check: `blockReason`, `canBuy`, `isEligible`,
/// `checkLimit`, `ownsItem`.
fn is_check_name(name: &str) -> bool {
    words(last_segment(name)).iter().any(|w| {
        matches!(
            w.as_str(),
            "block"
                | "blocked"
                | "reason"
                | "can"
                | "allow"
                | "allowed"
                | "eligible"
                | "eligibility"
                | "limit"
                | "limits"
                | "check"
                | "verify"
                | "valid"
                | "validate"
                | "owns"
                | "owned"
                | "restricted"
        )
    })
}

/// ARB-031. A developer product can be bought again while its prompt is open, from a
/// second prompt, or after the state the prompt checked has changed; Roblox then calls
/// `ProcessReceipt` for each purchase. So a same-script check (`blockReason`,
/// `canBuy`) that a handler runs before `PromptProductPurchase` must run again in the
/// receipt callback, or one-time and limited products can be bought past their limit.
fn receipt_rechecks(view: &IndexView<'_>, facts: &ScriptFacts<'_>) -> Vec<StructFinding> {
    let Some(&(receipt_line, _)) = facts.receipts.first() else {
        return Vec::new();
    };
    let mut in_receipt: HashSet<String> = HashSet::new();
    for (_, cb) in &facts.receipts {
        let body = match cb {
            Callback::Body(b) => Some(*b),
            Callback::Named(n) => view.functions.get(n).copied(),
            Callback::Unknown => None,
        };
        // An unresolved callback may run any check.
        let Some(body) = body else {
            return Vec::new();
        };
        let mut w = Walker::new(view);
        w.body(body);
        if w.exhausted() {
            return Vec::new();
        }
        for e in &w.events {
            if let Kind::Call {
                name,
                method: false,
                ..
            } = &e.kind
            {
                in_receipt.insert(last_segment(name).to_string());
            }
        }
    }
    let mut missing: Vec<String> = Vec::new();
    for h in &view.handlers {
        let Some(body) = h.body else { continue };
        let mut w = Walker::new(view);
        w.body(body);
        if w.exhausted() {
            continue;
        }
        let Some(prompt) = w.events.iter().position(|e| {
            matches!(&e.kind, Kind::Call { name, method: true, .. } if name == "PromptProductPurchase")
        }) else {
            continue;
        };
        for e in &w.events[..prompt] {
            let Kind::Call {
                name,
                method: false,
                ..
            } = &e.kind
            else {
                continue;
            };
            let short = last_segment(name);
            if view.functions.contains_key(name.as_str())
                && is_check_name(name)
                && !in_receipt.contains(short)
                && !missing.iter().any(|m| m == short)
            {
                missing.push(short.to_string());
            }
        }
    }
    missing
        .into_iter()
        .map(|check| StructFinding {
            rule: StructRule::ReceiptRecheck,
            line: receipt_line,
            method: Some(check),
            target: None,
        })
        .collect()
}

/// Finds receipt returns that tell Roblox the purchase is done when the save behind it
/// failed: `PurchaseGranted` inside `if not ok then` after `local ok = pcall(save)`,
/// or after a pcall'd save whose result is dropped. Roblox then never redelivers the
/// receipt, so the player paid and loses what was granted in memory.
#[derive(Default)]
struct SaveOrder {
    /// Names holding the success flag of a pcall'd save.
    status: HashSet<String>,
    lines: Vec<usize>,
}

fn saves(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    ["setasync", "updateasync", "incrementasync", "save"]
        .iter()
        .any(|w| low.contains(w))
}

/// `pcall(...)` / `xpcall(...)` whose arguments perform a save.
fn pcall_save(e: &Expression) -> bool {
    match strip(e) {
        Expression::FunctionCall(call) => pcall_save_call(call),
        _ => false,
    }
}

fn pcall_save_call(call: &full_moon::ast::FunctionCall) -> bool {
    let Prefix::Name(n) = call.prefix() else {
        return false;
    };
    matches!(ident(n).as_str(), "pcall" | "xpcall") && saves(&call.to_string())
}

fn grants_receipt(e: &Expression) -> bool {
    let text = e.to_string();
    let t = text.trim();
    t.ends_with("PurchaseGranted") || t.ends_with("ReceiptDecision.Processed")
}

impl SaveOrder {
    /// `failing`: this block runs only when a save failed. `unchecked` is tracked per
    /// block: a dropped pcall'd save taints the statements after it.
    fn block(&mut self, block: &Block, failing: bool) {
        let mut unchecked = false;
        for stmt in block.stmts() {
            match stmt {
                Stmt::LocalAssignment(la) => {
                    if la.expressions().iter().next().is_some_and(pcall_save) {
                        if let Some(first) = la.names().iter().next() {
                            self.status.insert(ident(first));
                        }
                    }
                }
                Stmt::FunctionCall(call) => {
                    if pcall_save_call(call) {
                        unchecked = true;
                    }
                }
                Stmt::If(i) => {
                    let (fails, succeeds) = self.save_condition(i.condition());
                    self.block(i.block(), failing || unchecked || fails);
                    for ei in i.else_if().into_iter().flatten() {
                        self.block(ei.block(), failing || unchecked);
                    }
                    if let Some(b) = i.else_block() {
                        self.block(b, failing || unchecked || succeeds);
                    }
                }
                Stmt::Do(d) => self.block(d.block(), failing || unchecked),
                _ => {}
            }
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            if (failing || unchecked) && r.returns().iter().any(grants_receipt) {
                self.lines.push(line_of(r.token()));
            }
        }
    }

    /// Whether `cond` holds when a save failed (`not ok`, `ok == false`) or when it
    /// succeeded (`ok`), so its else branch is the failure path.
    fn save_condition(&self, cond: &Expression) -> (bool, bool) {
        let text: String = cond
            .to_string()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for name in &self.status {
            if text == format!("not {name}")
                || text == format!("{name} == false")
                || text == format!("{name} ~= true")
            {
                return (true, false);
            }
            if text == *name || text == format!("{name} == true") {
                return (false, true);
            }
        }
        (false, false)
    }
}

/// ARB-022 over each MarketplaceService purchase-signal handler in the script.
fn purchase_findings(view: &IndexView<'_>, facts: &ScriptFacts<'_>) -> Vec<StructFinding> {
    let mut out = Vec::new();
    for (line, signal, cb) in &facts.purchase_handlers {
        let body = match cb {
            Callback::Body(b) => Some(*b),
            Callback::Named(n) => view.functions.get(n).copied(),
            Callback::Unknown => None,
        };
        let Some(body) = body else { continue };
        let mut w = Walker::new(view);
        w.body(body);
        if w.exhausted() || !grants(&w.events) {
            continue;
        }
        let rule = match signal {
            PurchaseSignal::Fakeable => StructRule::PromptPurchaseGrant,
            PurchaseSignal::GamePass => {
                let owns = w.events.iter().any(|e| {
                    matches!(&e.kind, Kind::Call { name, .. } if last_segment(name) == "UserOwnsGamePassAsync")
                });
                if owns {
                    continue;
                }
                StructRule::GamePassGrant
            }
        };
        out.push(StructFinding {
            rule,
            line: *line,
            method: None,
            target: None,
        });
    }
    out
}

/// Whether a purchase-signal handler hands something out on its own path: an
/// economy call, a currency write, an attribute, a cloned item, an unlock helper, or
/// setting a shared value to something truthy (`hasPass[player] = true`).
fn grants(events: &[Event]) -> bool {
    events
        .iter()
        .filter(|e| !e.deferred)
        .any(|e| match &e.kind {
            Kind::Call { name, .. } => {
                let last = last_segment(name);
                is_economy_call(last)
                    || matches!(last, "SetAttribute" | "Clone")
                    || words(last).first().is_some_and(|w| w == "unlock")
            }
            Kind::CurrencyUpdate => true,
            Kind::Assign { truthy, .. } => *truthy,
            _ => false,
        })
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

fn mentions_any(text: &str, needles: &[&str]) -> bool {
    let low = text.to_ascii_lowercase();
    needles.iter().any(|n| low.contains(n))
}

/// Text that names what a handler does: its registration line and the functions and
/// methods it calls.
fn action_text<'e>(events: &'e [Event], anchor_text: &'e str) -> impl Iterator<Item = &'e str> {
    std::iter::once(anchor_text).chain(events.iter().filter_map(|e| match &e.kind {
        Kind::Call { name, .. } => Some(name.as_str()),
        _ => None,
    }))
}

const RACE_ACTIONS: [&str; 4] = ["trade", "claim", "redeem", "reward"];
const LOCK_NAMES: [&str; 7] = [
    "debounce",
    "inflight",
    "in_flight",
    "processing",
    "lock",
    "busy",
    "mutex",
];
const YIELD_METHODS: [&str; 5] = [
    "UpdateAsync",
    "SetAsync",
    "GetAsync",
    "IncrementAsync",
    "RemoveAsync",
];

fn race(events: &[Event], anchor_text: &str) -> Option<StructFinding> {
    // "claim" but not "disclaimer": a disclaimer label says nothing about rewards.
    let race_action = |t: &str| {
        let low = t.to_ascii_lowercase();
        RACE_ACTIONS
            .iter()
            .filter(|a| **a != "claim")
            .any(|a| low.contains(a))
            || crate::has_claim_hint(&low)
    };
    if !action_text(events, anchor_text).any(race_action) {
        return None;
    }
    let mut checked: HashSet<&str> = HashSet::new();
    let mut locked = false;
    for e in events.iter().filter(|e| !e.deferred) {
        match &e.kind {
            Kind::Condition(roots) => checked.extend(roots.iter().map(String::as_str)),
            Kind::Assign { root, truthy: true } => {
                if checked.contains(root.as_str()) || mentions_any(root, &LOCK_NAMES) {
                    locked = true;
                }
            }
            Kind::Call { name, method, .. } => {
                let last = last_segment(name);
                if words(last)
                    .iter()
                    .any(|w| matches!(w.as_str(), "lock" | "acquire" | "mutex" | "debounce"))
                {
                    locked = true;
                    continue;
                }
                let yields = if *method {
                    YIELD_METHODS.contains(&last)
                } else {
                    matches!(name.as_str(), "task.wait" | "wait")
                };
                if yields {
                    return (!locked).then_some(StructFinding {
                        rule: StructRule::Race,
                        line: e.line,
                        method: None,
                        target: None,
                    });
                }
            }
            _ => {}
        }
    }
    None
}

const PICKUP_ACTIONS: [&str; 4] = ["chest", "pickup", "collect", "harvest"];
const ECONOMY_ACTIONS: [&str; 5] = ["sell", "buy", "purchase", "claim", "redeem"];
/// Words that tie a handler to a place in the world (a stall, an NPC, a pad).
const LOCATION_WORDS: [&str; 11] = [
    "anchor",
    "stall",
    "counter",
    "booth",
    "npc",
    "kiosk",
    "vendor",
    "merchant",
    "shopkeeper",
    "pad",
    "station",
];

fn has_distance_check(events: &[Event]) -> bool {
    events.iter().any(|e| match &e.kind {
        Kind::Index(k) => k == "Magnitude",
        Kind::Call { name, .. } => {
            let last = last_segment(name);
            matches!(last, "GetPivot" | "DistanceFromCharacter")
                || words(last).iter().any(|w| {
                    matches!(
                        w.as_str(),
                        "distance" | "dist" | "range" | "near" | "reach" | "magnitude"
                    )
                })
        }
        _ => false,
    })
}

/// ARB-004: a pickup handler with no distance check, or (as a lower-severity
/// variant) a sell/buy/claim handler that moves currency, names a world location and
/// never checks the player is near it.
fn distance(events: &[Event], anchor_text: &str, anchor: usize) -> Option<StructFinding> {
    if has_distance_check(events) {
        return None;
    }
    let rule = if action_text(events, anchor_text).any(|t| mentions_any(t, &PICKUP_ACTIONS)) {
        StructRule::Distance
    } else {
        let economy_action =
            action_text(events, anchor_text).any(|t| mentions_any(t, &ECONOMY_ACTIONS));
        let moves_currency = events.iter().any(
            |e| matches!(&e.kind, Kind::Call { name, .. } if is_economy_call(last_segment(name))),
        );
        let located = events.iter().any(|e| {
            let name = match &e.kind {
                Kind::Call { name, .. } => last_segment(name),
                Kind::Index(k) => k.as_str(),
                _ => return false,
            };
            words(name)
                .iter()
                .any(|w| LOCATION_WORDS.contains(&w.as_str()))
        });
        if !(economy_action && moves_currency && located) {
            return None;
        }
        StructRule::EconomyDistance
    };
    Some(StructFinding {
        rule,
        line: anchor,
        method: None,
        target: None,
    })
}

/// ARB-004 for client-triggered instances: the engine checks no distance on clicks,
/// prompt hold events, drags or touches, so one that grants value (an economy call,
/// or a write to a currency field) or performs a pickup needs a check of its own.
/// A server region query (`GetPartsInPart`, `GetTouchingParts`) counts as one.
fn instance_distance(events: &[Event], anchor_text: &str, anchor: usize) -> Option<StructFinding> {
    let validated = has_distance_check(events)
        || events.iter().any(|e| {
            matches!(&e.kind, Kind::Call { name, .. }
                if matches!(last_segment(name), "GetPartsInPart" | "GetPartBoundsInRadius" | "GetPartBoundsInBox" | "GetTouchingParts"))
        });
    if validated {
        return None;
    }
    let on_path = |e: &&Event| !e.deferred;
    let economy_call = events
        .iter()
        .filter(on_path)
        .any(|e| matches!(&e.kind, Kind::Call { name, .. } if is_economy_call(last_segment(name))));
    let writes = events
        .iter()
        .filter(on_path)
        .any(|e| matches!(e.kind, Kind::Assign { .. } | Kind::CurrencyUpdate));
    let currency_field = events.iter().filter(on_path).any(|e| match &e.kind {
        Kind::Index(k) => is_currency_target(k),
        Kind::Call { name, receiver, .. } => name == "SetAttribute" && is_currency_target(receiver),
        _ => false,
    });
    let pickup = action_text(events, anchor_text).any(|t| mentions_any(t, &PICKUP_ACTIONS));
    if !(economy_call || (writes && currency_field) || pickup) {
        return None;
    }
    Some(StructFinding {
        rule: StructRule::InstanceDistance,
        line: anchor,
        method: None,
        target: None,
    })
}

const WRITE_METHODS: [&str; 4] = ["SetAsync", "UpdateAsync", "IncrementAsync", "RemoveAsync"];

fn datastore_writes(events: &[Event], facts: &ScriptFacts) -> Vec<StructFinding> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            Kind::Call {
                name,
                method: true,
                receiver,
                in_pcall: false,
            } if WRITE_METHODS.contains(&name.as_str()) && facts.is_datastore(receiver) => {
                Some(StructFinding {
                    rule: StructRule::DataStorePcall,
                    line: e.line,
                    method: Some(name.clone()),
                    target: None,
                })
            }
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Script-wide facts: DataStore bindings and ProcessReceipt callbacks
// ---------------------------------------------------------------------------

enum Callback<'a> {
    Body(&'a FunctionBody),
    Named(String),
    Unknown,
}

impl<'a> Callback<'a> {
    fn of(e: &'a Expression) -> Self {
        match strip(e) {
            Expression::Function(f) => Callback::Body(f.body()),
            other => match path_text(other) {
                Some(n) => Callback::Named(n),
                None => Callback::Unknown,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PurchaseSignal {
    /// `PromptProductPurchaseFinished`, `PromptPurchaseFinished`: firing proves nothing.
    Fakeable,
    /// `PromptGamePassPurchaseFinished`: grants need an ownership check.
    GamePass,
}

fn purchase_signal(name: &str) -> Option<PurchaseSignal> {
    match name {
        "PromptProductPurchaseFinished" | "PromptPurchaseFinished" => {
            Some(PurchaseSignal::Fakeable)
        }
        "PromptGamePassPurchaseFinished" => Some(PurchaseSignal::GamePass),
        _ => None,
    }
}

#[derive(Default)]
struct ScriptFacts<'a> {
    /// Names bound to `GetDataStore` / `GetOrderedDataStore` / `GetGlobalDataStore`.
    datastores: HashSet<String>,
    /// Names bound to MemoryStore structures, which share method names with DataStores.
    memorystores: HashSet<String>,
    uses_datastore_service: bool,
    /// The script reads a clock or schedules a timeout somewhere (ARB-032).
    timed: bool,
    /// `ProcessReceipt` assignments and declarations and `BindReceiptHandler` calls.
    receipts: Vec<(usize, Callback<'a>)>,
    /// `MarketplaceService.Prompt...PurchaseFinished:Connect(handler)` registrations.
    purchase_handlers: Vec<(usize, PurchaseSignal, Callback<'a>)>,
    /// `TextChannel.ShouldDeliverCallback = fn` assignments (ARB-037).
    deliver_callbacks: Vec<(usize, Callback<'a>)>,
}

const DATASTORE_GETTERS: [&str; 3] = ["GetDataStore", "GetOrderedDataStore", "GetGlobalDataStore"];
const MEMORYSTORE_GETTERS: [&str; 3] = ["GetSortedMap", "GetHashMap", "GetQueue"];

impl<'a> ScriptFacts<'a> {
    /// Whether a method call's receiver (its source text) is a DataStore. A receiver
    /// that is neither bound here nor built inline counts when the script uses
    /// DataStoreService, as the heuristic does.
    fn is_datastore(&self, receiver: &str) -> bool {
        if DATASTORE_GETTERS.iter().any(|g| receiver.contains(g)) {
            return true;
        }
        if MEMORYSTORE_GETTERS.iter().any(|g| receiver.contains(g))
            || receiver.contains("MemoryStore")
        {
            return false;
        }
        let root = receiver
            .split(['.', ':', '[', '('])
            .next()
            .unwrap_or("")
            .trim();
        if self.datastores.contains(root) || self.datastores.contains(receiver.trim()) {
            return true;
        }
        if self.memorystores.contains(root) || self.memorystores.contains(receiver.trim()) {
            return false;
        }
        self.uses_datastore_service
    }

    fn bind(&mut self, name: String, e: &Expression) {
        let text = e.to_string();
        if DATASTORE_GETTERS.iter().any(|g| text.contains(g)) {
            self.datastores.insert(name);
        } else if MEMORYSTORE_GETTERS.iter().any(|g| text.contains(g)) {
            self.memorystores.insert(name);
        }
    }

    fn block(&mut self, block: &'a Block) {
        for stmt in block.stmts() {
            self.stmt(stmt);
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            for e in r.returns() {
                self.expr(e);
            }
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt) {
        let line = line_of(stmt);
        match stmt {
            Stmt::LocalAssignment(la) => {
                for (name, e) in la.names().iter().zip(la.expressions().iter()) {
                    self.bind(ident(name), e);
                }
                for e in la.expressions() {
                    self.expr(e);
                }
            }
            Stmt::Assignment(a) => {
                for (v, e) in a.variables().iter().zip(a.expressions().iter()) {
                    let path = var_path(v);
                    if let Some(p) = &path {
                        self.bind(p.clone(), e);
                    }
                    if path
                        .as_deref()
                        .is_some_and(|p| last_segment(p) == "ProcessReceipt")
                        || var_ends_with(v, "ProcessReceipt")
                    {
                        self.receipts.push((line, Callback::of(e)));
                    }
                    if path
                        .as_deref()
                        .is_some_and(|p| last_segment(p) == "ShouldDeliverCallback")
                        || var_ends_with(v, "ShouldDeliverCallback")
                    {
                        self.deliver_callbacks.push((line, Callback::of(e)));
                    }
                }
                for e in a.expressions() {
                    self.expr(e);
                }
            }
            Stmt::FunctionDeclaration(fd) => {
                let names: Vec<String> = fd.name().names().iter().map(ident).collect();
                let last = fd
                    .name()
                    .method_name()
                    .map(ident)
                    .or_else(|| names.last().cloned());
                if last.as_deref() == Some("ProcessReceipt") {
                    self.receipts.push((line, Callback::Body(fd.body())));
                }
                self.block(fd.body().block());
            }
            Stmt::LocalFunction(lf) => self.block(lf.body().block()),
            Stmt::FunctionCall(call) => self.call(call, line),
            Stmt::Do(d) => self.block(d.block()),
            Stmt::If(i) => {
                self.block(i.block());
                for ei in i.else_if().into_iter().flatten() {
                    self.block(ei.block());
                }
                if let Some(b) = i.else_block() {
                    self.block(b);
                }
            }
            Stmt::While(w) => self.block(w.block()),
            Stmt::Repeat(r) => self.block(r.block()),
            Stmt::NumericFor(f) => self.block(f.block()),
            Stmt::GenericFor(f) => self.block(f.block()),
            _ => {}
        }
    }

    /// Records receipt handlers bound with `:BindReceiptHandler(type, handler, filter?)`
    /// and handlers connected to purchase-finished signals, then looks inside the
    /// call's arguments.
    fn call(&mut self, call: &'a full_moon::ast::FunctionCall, line: usize) {
        let suffixes: Vec<&'a Suffix> = call.suffixes().collect();
        for (i, s) in suffixes.iter().enumerate() {
            let Suffix::Call(Call::MethodCall(m)) = s else {
                continue;
            };
            let method = ident(m.name());
            let args = args_of(m.args());
            if method == "BindReceiptHandler" {
                // The receipt type is an `Enum.ReceiptType` value; the handler is the
                // first argument that is a function or a name.
                let cb = args
                    .iter()
                    .map(|a| Callback::of(a))
                    .find(|cb| match cb {
                        Callback::Body(_) => true,
                        Callback::Named(n) => !n.starts_with("Enum."),
                        Callback::Unknown => false,
                    })
                    .unwrap_or(Callback::Unknown);
                self.receipts.push((line, cb));
            } else if matches!(method.as_str(), "Connect" | "Once" | "ConnectParallel") {
                let signal = i
                    .checked_sub(1)
                    .and_then(|j| index_key(suffixes[j]))
                    .and_then(|k| purchase_signal(&k));
                if let (Some(signal), Some(first)) = (signal, args.first()) {
                    self.purchase_handlers
                        .push((line, signal, Callback::of(first)));
                }
            }
        }
        self.suffixes(suffixes.into_iter());
    }

    fn suffixes(&mut self, suffixes: impl Iterator<Item = &'a Suffix>) {
        for s in suffixes {
            let args = match s {
                Suffix::Call(Call::AnonymousCall(a)) => args_of(a),
                Suffix::Call(Call::MethodCall(m)) => args_of(m.args()),
                _ => continue,
            };
            for a in args {
                self.expr(a);
            }
        }
    }

    /// Finds statements nested in function expressions (callbacks, IIFEs).
    fn expr(&mut self, e: &'a Expression) {
        match e {
            Expression::Function(f) => self.block(f.body().block()),
            Expression::FunctionCall(call) => {
                if let Prefix::Expression(inner) = call.prefix() {
                    self.expr(inner);
                }
                self.call(call, line_of(e));
            }
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.expr(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expression::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { value, .. } | Field::NameKey { value, .. } => {
                            self.expr(value)
                        }
                        Field::NoKey(value) => self.expr(value),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn var_ends_with(v: &Var, name: &str) -> bool {
    match v {
        Var::Expression(ve) => ve.suffixes().last().is_some_and(|s| match s {
            Suffix::Index(Index::Dot { name: n, .. }) => ident(n) == name,
            Suffix::Index(Index::Brackets { expression, .. }) => {
                string_literal(expression).as_deref() == Some(name)
            }
            _ => false,
        }),
        _ => false,
    }
}

fn path_text(e: &Expression) -> Option<String> {
    match strip(e) {
        Expression::Var(v) => var_path(v),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Handler walker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Kind {
    /// A call: `name` is the callee text (`task.wait`, `Inventory.Grant`) or, for a
    /// method call, the method name; `receiver` is the receiver's source text.
    Call {
        name: String,
        method: bool,
        receiver: String,
        in_pcall: bool,
    },
    /// A field read or write by name (`.Magnitude`, `["PurchaseId"]`).
    Index(String),
    /// Root names mentioned in an `if` / `elseif` / `while` condition.
    Condition(Vec<String>),
    /// An assignment to a non-local variable or field, by its root name.
    Assign { root: String, truthy: bool },
    /// A write to a currency field (`player.leaderstats.Coins.Value += 1`, `= n`).
    /// Kept apart from `Assign` so it never counts as setting a lock.
    CurrencyUpdate,
}

#[derive(Debug, Clone)]
struct Event {
    kind: Kind,
    /// Line inside the handler: the node's own line, or the line of the handler
    /// statement whose call led into a helper.
    line: usize,
    /// Inside a function expression that runs later or elsewhere (`task.spawn`, a
    /// callback argument), not on the handler's own path.
    deferred: bool,
}

struct Walker<'a, 'v> {
    view: &'v IndexView<'a>,
    events: Vec<Event>,
    depth: usize,
    /// Line of the handler statement that called into the current helper.
    site_line: Option<usize>,
    deferred: bool,
    in_pcall: bool,
    stack: Vec<*const FunctionBody>,
    locals: Vec<HashSet<String>>,
    budget: usize,
}

impl<'a, 'v> Walker<'a, 'v> {
    fn new(view: &'v IndexView<'a>) -> Self {
        Walker {
            view,
            events: Vec::new(),
            depth: 0,
            site_line: None,
            deferred: false,
            in_pcall: false,
            stack: Vec::new(),
            locals: Vec::new(),
            budget: STATEMENT_BUDGET,
        }
    }

    fn exhausted(&self) -> bool {
        self.budget == 0
    }

    fn emit(&mut self, kind: Kind, own_line: usize) {
        self.events.push(Event {
            kind,
            line: self.site_line.unwrap_or(own_line),
            deferred: self.deferred,
        });
    }

    fn is_local(&self, name: &str) -> bool {
        self.locals.iter().any(|f| f.contains(name))
    }

    fn body(&mut self, body: &'a FunctionBody) {
        self.stack.push(body as *const _);
        let mut frame = HashSet::new();
        for p in body.parameters() {
            if let full_moon::ast::Parameter::Name(n) = p {
                frame.insert(ident(n));
            }
        }
        self.locals.push(frame);
        self.block(body.block());
        self.locals.pop();
        self.stack.pop();
    }

    /// Walks a function expression that does not run on the handler's path.
    fn deferred_body(&mut self, body: &'a FunctionBody, in_pcall: bool) {
        let (d, p) = (self.deferred, self.in_pcall);
        self.deferred = d || !in_pcall;
        self.in_pcall = p || in_pcall;
        self.body(body);
        self.deferred = d;
        self.in_pcall = p;
    }

    /// Follows a call into a same-script function, reported at the calling line.
    fn follow(&mut self, text: &str, line: usize, in_pcall: bool) -> bool {
        let Some(body) = self.view.functions.get(text).copied() else {
            return false;
        };
        if self.depth >= MAX_CALL_DEPTH || self.stack.contains(&(body as *const _)) {
            return true;
        }
        let (site, p) = (self.site_line, self.in_pcall);
        self.site_line = Some(site.unwrap_or(line));
        self.in_pcall = p || in_pcall;
        self.depth += 1;
        self.body(body);
        self.depth -= 1;
        self.site_line = site;
        self.in_pcall = p;
        true
    }

    fn block(&mut self, block: &'a Block) {
        for stmt in block.stmts() {
            if self.budget == 0 {
                return;
            }
            self.budget -= 1;
            self.stmt(stmt);
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            for e in r.returns() {
                self.expr(e);
            }
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt) {
        let line = line_of(stmt);
        match stmt {
            Stmt::LocalAssignment(la) => {
                for e in la.expressions() {
                    self.expr(e);
                }
                if let Some(frame) = self.locals.last_mut() {
                    frame.extend(la.names().iter().map(ident));
                }
            }
            Stmt::LocalFunction(lf) => {
                if let Some(frame) = self.locals.last_mut() {
                    frame.insert(ident(lf.name()));
                }
            }
            Stmt::Assignment(a) => {
                let exprs: Vec<&'a Expression> = a.expressions().iter().collect();
                for e in &exprs {
                    self.expr(e);
                }
                for (i, v) in a.variables().iter().enumerate() {
                    self.var(v);
                    if var_path(v).is_some_and(|p| p.split('.').skip(1).any(is_currency_target)) {
                        self.emit(Kind::CurrencyUpdate, line);
                    }
                    let Some(root) = var_root(v) else { continue };
                    if self.is_local(&root) {
                        continue;
                    }
                    let truthy = exprs
                        .get(i)
                        .is_some_and(|e| !matches!(e.to_string().trim(), "nil" | "false"));
                    self.emit(Kind::Assign { root, truthy }, line);
                }
            }
            Stmt::CompoundAssignment(c) => {
                self.expr(c.rhs());
                self.var(c.lhs());
                let currency =
                    var_path(c.lhs()).is_some_and(|p| p.split('.').skip(1).any(is_currency_target));
                if currency {
                    self.emit(Kind::CurrencyUpdate, line);
                }
            }
            Stmt::FunctionCall(call) => {
                let suffixes: Vec<&'a Suffix> = call.suffixes().collect();
                self.chain(call.prefix(), &suffixes, line);
            }
            Stmt::If(i) => {
                self.condition(i.condition(), line);
                self.block(i.block());
                for ei in i.else_if().into_iter().flatten() {
                    self.condition(ei.condition(), line_of(ei));
                    self.block(ei.block());
                }
                if let Some(b) = i.else_block() {
                    self.block(b);
                }
            }
            Stmt::While(w) => {
                self.condition(w.condition(), line);
                self.block(w.block());
            }
            Stmt::Repeat(r) => {
                self.block(r.block());
                self.expr(r.until());
            }
            Stmt::NumericFor(f) => {
                self.expr(f.start());
                self.expr(f.end());
                if let Some(step) = f.step() {
                    self.expr(step);
                }
                self.block(f.block());
            }
            Stmt::GenericFor(f) => {
                for e in f.expressions() {
                    self.expr(e);
                }
                self.block(f.block());
            }
            Stmt::Do(d) => self.block(d.block()),
            // Nested definitions run only when called; calls are followed by name.
            _ => {}
        }
    }

    fn condition(&mut self, cond: &'a Expression, line: usize) {
        let mut roots = Vec::new();
        collect_roots(cond, &mut roots);
        self.emit(Kind::Condition(roots), line);
        self.expr(cond);
    }

    fn var(&mut self, v: &'a Var) {
        if let Var::Expression(ve) = v {
            let suffixes: Vec<&'a Suffix> = ve.suffixes().collect();
            self.chain(ve.prefix(), &suffixes, line_of(v));
        }
    }

    fn expr(&mut self, e: &'a Expression) {
        let line = line_of(e);
        match e {
            Expression::Var(v) => self.var(v),
            Expression::FunctionCall(call) => {
                let suffixes: Vec<&'a Suffix> = call.suffixes().collect();
                self.chain(call.prefix(), &suffixes, line);
            }
            Expression::Function(f) => self.deferred_body(f.body(), false),
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.expr(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expression::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.expr(key);
                            self.expr(value);
                        }
                        Field::NameKey { value, .. } => self.expr(value),
                        Field::NoKey(value) => self.expr(value),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn chain(&mut self, prefix: &'a Prefix, suffixes: &[&'a Suffix], line: usize) {
        if let Prefix::Expression(e) = prefix {
            self.expr(e);
        }
        for (i, s) in suffixes.iter().enumerate() {
            match s {
                Suffix::Index(idx) => {
                    if let Index::Brackets { expression, .. } = idx {
                        self.expr(expression);
                    }
                    if let Some(key) = index_key(s) {
                        self.emit(Kind::Index(key), line);
                    }
                }
                Suffix::Call(Call::AnonymousCall(a)) => {
                    let text = callee_text(prefix, &suffixes[..i]);
                    let args = args_of(a);
                    self.call(text, &args, line);
                }
                Suffix::Call(Call::MethodCall(m)) => {
                    let receiver: String = std::iter::once(prefix.to_string())
                        .chain(suffixes[..i].iter().map(|s| s.to_string()))
                        .collect::<String>()
                        .trim()
                        .to_string();
                    let method = ident(m.name());
                    self.emit(
                        Kind::Call {
                            name: method.clone(),
                            method: true,
                            receiver: receiver.clone(),
                            in_pcall: self.in_pcall,
                        },
                        line,
                    );
                    for arg in args_of(m.args()) {
                        self.expr(arg);
                    }
                    if let Some(r) = callee_text(prefix, &suffixes[..i]) {
                        self.follow(&format!("{r}:{method}"), line, false);
                    }
                }
                _ => {}
            }
        }
    }

    fn call(&mut self, text: Option<String>, args: &[&'a Expression], line: usize) {
        let name = text.unwrap_or_default();
        match name.as_str() {
            "pcall" | "xpcall" => {
                if let Some(first) = args.first() {
                    self.protected(first, line);
                }
                for a in args.iter().skip(1) {
                    self.expr(a);
                }
                return;
            }
            "task.spawn" | "task.defer" | "task.delay" | "spawn" | "delay" | "coroutine.wrap"
            | "coroutine.create" => {
                self.emit(
                    Kind::Call {
                        name: name.clone(),
                        method: false,
                        receiver: String::new(),
                        in_pcall: self.in_pcall,
                    },
                    line,
                );
                let d = self.deferred;
                self.deferred = true;
                for a in args {
                    match path_text(a) {
                        Some(p) if self.view.functions.contains_key(&p) => {
                            self.follow(&p, line, false);
                        }
                        _ => self.expr(a),
                    }
                }
                self.deferred = d;
                return;
            }
            _ => {}
        }
        self.emit(
            Kind::Call {
                name: name.clone(),
                method: false,
                receiver: String::new(),
                in_pcall: self.in_pcall,
            },
            line,
        );
        for a in args {
            self.expr(a);
        }
        if !name.is_empty() {
            self.follow(&name, line, false);
        }
    }

    /// The function `pcall` / `xpcall` runs: an inline function, a same-script
    /// function, or a method reference (`pcall(store.SetAsync, store, key, value)`).
    fn protected(&mut self, f: &'a Expression, line: usize) {
        match strip(f) {
            Expression::Function(func) => {
                let p = self.in_pcall;
                self.in_pcall = true;
                self.body(func.body());
                self.in_pcall = p;
            }
            other => {
                let Some(path) = path_text(other) else {
                    self.expr(other);
                    return;
                };
                if self.follow(&path, line, true) {
                    return;
                }
                let (receiver, method) = match path.rsplit_once('.') {
                    Some((r, m)) => (r.to_string(), m.to_string()),
                    None => (String::new(), path.clone()),
                };
                self.emit(
                    Kind::Call {
                        name: method,
                        method: !receiver.is_empty(),
                        receiver,
                        in_pcall: true,
                    },
                    line,
                );
            }
        }
    }
}

fn var_root(v: &Var) -> Option<String> {
    match v {
        Var::Name(n) => Some(ident(n)),
        Var::Expression(ve) => match ve.prefix() {
            Prefix::Name(n) => Some(ident(n)),
            _ => None,
        },
        _ => None,
    }
}

fn collect_roots(e: &Expression, out: &mut Vec<String>) {
    match e {
        Expression::Var(v) => out.extend(var_root(v)),
        Expression::FunctionCall(call) => {
            if let Prefix::Name(n) = call.prefix() {
                out.push(ident(n));
            }
            for s in call.suffixes() {
                if let Suffix::Call(Call::AnonymousCall(a)) = s {
                    for arg in args_of(a) {
                        collect_roots(arg, out);
                    }
                }
            }
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => collect_roots(expression, out),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            collect_roots(lhs, out);
            collect_roots(rhs, out);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str) -> StructAnalysis {
        analyze(src, "ServerScriptService/Test", &[]).expect("parses")
    }

    fn hits(src: &str, rule: StructRule) -> Vec<usize> {
        run(src)
            .findings
            .iter()
            .filter(|f| f.rule == rule)
            .map(|f| f.line)
            .collect()
    }

    fn rechecks(src: &str) -> Vec<(usize, String)> {
        run(src)
            .receipt_rechecks
            .iter()
            .map(|f| (f.line, f.method.clone().unwrap_or_default()))
            .collect()
    }

    const SHOP: &str = "local MarketplaceService = game:GetService(\"MarketplaceService\")\n\
local bought = {}\n\
local function canBuy(player, id)\n\
    return not bought[player.UserId .. id]\n\
end\n\
local function grant(player, id)\n\
    bought[player.UserId .. id] = true\n\
end\n\
Prompt.OnServerEvent:Connect(function(player, id)\n\
    if not canBuy(player, id) then return end\n\
    MarketplaceService:PromptProductPurchase(player, id)\n\
end)\n";

    #[test]
    fn receipt_must_repeat_the_check_that_gates_the_prompt() {
        let unchecked = format!(
            "{SHOP}MarketplaceService.ProcessReceipt = function(info)\n\
    local player = game.Players:GetPlayerByUserId(info.PlayerId)\n\
    grant(player, info.ProductId)\n\
    return Enum.ProductPurchaseDecision.PurchaseGranted\n\
end\n"
        );
        assert_eq!(rechecks(&unchecked), vec![(13, "canBuy".to_string())]);

        // The receipt runs the same check (here through a helper): nothing to report.
        let checked = format!(
            "{SHOP}local function handle(player, id)\n\
    if canBuy(player, id) then grant(player, id) end\n\
end\n\
MarketplaceService.ProcessReceipt = function(info)\n\
    handle(game.Players:GetPlayerByUserId(info.PlayerId), info.ProductId)\n\
    return Enum.ProductPurchaseDecision.PurchaseGranted\n\
end\n"
        );
        assert!(rechecks(&checked).is_empty());

        // Game passes can only be bought once, and helpers that are not checks
        // (logging, lookups) are not expected in the receipt.
        let pass = "local MarketplaceService = game:GetService(\"MarketplaceService\")\n\
local function canBuy() return true end\n\
local function logPrompt() end\n\
Prompt.OnServerEvent:Connect(function(player, id)\n\
    logPrompt(player)\n\
    if canBuy(player, id) then MarketplaceService:PromptGamePassPurchase(player, id) end\n\
end)\n\
MarketplaceService.ProcessReceipt = function(info)\n\
    return Enum.ProductPurchaseDecision.PurchaseGranted\n\
end\n";
        assert!(rechecks(pass).is_empty());
    }

    #[test]
    fn a_done_message_must_check_the_time_in_a_timed_script() {
        let skippable = "local started = {}\n\
Start.OnServerEvent:Connect(function(player)\n\
    started[player] = os.clock()\n\
end)\n\
local function finish(player) end\n\
CinematicDone.OnServerEvent:Connect(function(player)\n\
    finish(player)\n\
end)\n";
        assert_eq!(hits(skippable, StructRule::TimedStep), vec![7]);

        let checked = skippable.replace(
            "finish(player)\nend)",
            "if os.clock() - started[player] < 5 then return end\nfinish(player)\nend)",
        );
        assert!(hits(&checked, StructRule::TimedStep).is_empty());

        // A script that times nothing has no step to skip, and a handler that only
        // returns does nothing a client could speed up.
        let untimed = skippable.replace("os.clock()", "true");
        assert!(hits(&untimed, StructRule::TimedStep).is_empty());
        let noop = "local t = os.clock()\nLevelDone.OnServerEvent:Connect(function(player)\n    return\nend)\n";
        assert!(hits(noop, StructRule::TimedStep).is_empty());
        // A one-word name such as Done or End is too vague to call a step.
        let vague = skippable.replace("CinematicDone", "Done");
        assert!(hits(&vague, StructRule::TimedStep).is_empty());
    }

    #[test]
    fn filter_calls_need_pcall() {
        let bare = "Chat.OnServerEvent:Connect(function(player, text)\n    local r = TextService:FilterStringAsync(text, player.UserId)\n    local shown = r:GetNonChatStringForBroadcastAsync()\nend)\n";
        assert_eq!(hits(bare, StructRule::FilterPcall), vec![2, 3]);
        let guarded = "Chat.OnServerEvent:Connect(function(player, text)\n    local ok, shown = pcall(function()\n        return TextService:FilterStringAsync(text, player.UserId):GetNonChatStringForBroadcastAsync()\n    end)\nend)\n";
        assert!(hits(guarded, StructRule::FilterPcall).is_empty());
    }

    #[test]
    fn json_decode_after_a_change_needs_pcall() {
        let half = "Save.OnServerEvent:Connect(function(player, blob)\n    player:SetAttribute(\"Saving\", true)\n    local data = HttpService:JSONDecode(blob)\nend)\n";
        assert_eq!(hits(half, StructRule::DecodeAfterChange), vec![3]);
        // Decoding first, or inside pcall, leaves nothing half done.
        let first = "Save.OnServerEvent:Connect(function(player, blob)\n    local data = HttpService:JSONDecode(blob)\n    player:SetAttribute(\"Saving\", true)\nend)\n";
        assert!(hits(first, StructRule::DecodeAfterChange).is_empty());
        let guarded = "Save.OnServerEvent:Connect(function(player, blob)\n    player:SetAttribute(\"Saving\", true)\n    local ok, data = pcall(HttpService.JSONDecode, HttpService, blob)\nend)\n";
        assert!(hits(guarded, StructRule::DecodeAfterChange).is_empty());
    }

    #[test]
    fn http_per_remote_call_needs_a_rate_limit() {
        let open = "Lookup.OnServerEvent:Connect(function(player, id)\n    local body = HttpService:GetAsync(BASE .. tostring(player.UserId))\nend)\n";
        assert_eq!(hits(open, StructRule::HttpRate), vec![2]);
        let timed = "local last = {}\nLookup.OnServerEvent:Connect(function(player, id)\n    if last[player] and os.clock() - last[player] < 10 then return end\n    last[player] = os.clock()\n    local body = HttpService:GetAsync(BASE)\nend)\n";
        assert!(hits(timed, StructRule::HttpRate).is_empty());
        let limiter = "Lookup.OnServerEvent:Connect(function(player, id)\n    if not RateLimiter.check(player) then return end\n    HttpService:PostAsync(URL, \"{}\")\nend)\n";
        assert!(hits(limiter, StructRule::HttpRate).is_empty());
    }

    #[test]
    fn deliver_callbacks_must_not_trust_metadata() {
        let trusting = "channel.ShouldDeliverCallback = function(message, target)\n    if message.Metadata == \"staff\" then return true end\n    return target.UserId ~= 0\nend\n";
        assert_eq!(hits(trusting, StructRule::ChatMetadata), vec![1]);
        let server_state = "channel.ShouldDeliverCallback = function(message, target)\n    return message.TextSource.UserId ~= target.UserId\nend\n";
        assert!(hits(server_state, StructRule::ChatMetadata).is_empty());
    }

    #[test]
    fn race_needs_a_lock_before_the_first_yield() {
        let unlocked = "Claim.OnServerEvent:Connect(function(player)\n    local data = Store:GetAsync(player.UserId)\n    task.wait(1)\nend)\n";
        assert_eq!(hits(unlocked, StructRule::Race), vec![2]);

        let locked = "local busy = {}\nClaim.OnServerEvent:Connect(function(player)\n    if busy[player] then return end\n    busy[player] = true\n    task.wait(1)\n    busy[player] = nil\nend)\n";
        assert!(hits(locked, StructRule::Race).is_empty());

        // A lock taken after the yield does not count.
        let late = "local held = {}\nClaim.OnServerEvent:Connect(function(player)\n    task.wait(1)\n    if held[player] then return end\n    held[player] = true\nend)\n";
        assert_eq!(hits(late, StructRule::Race), vec![3]);

        // A local in the handler is per call, so it is no lock.
        let local_flag = "Claim.OnServerEvent:Connect(function(player)\n    local done = false\n    if done then return end\n    done = true\n    task.wait(1)\nend)\n";
        assert_eq!(hits(local_flag, StructRule::Race), vec![5]);

        // A lock in another handler no longer silences this one.
        let other = "local debounce = {}\nOther.OnServerEvent:Connect(function(player)\n    debounce[player] = true\nend)\nTrade.OnServerEvent:Connect(function(player)\n    task.wait(1)\nend)\n";
        assert_eq!(hits(other, StructRule::Race), vec![6]);

        // A helper that acquires a lock, and a yield inside a helper reported at the call.
        let helper = "local function acquireLock(p) return true end\nRedeem.OnServerEvent:Connect(function(player)\n    if not acquireLock(player) then return end\n    task.wait(1)\nend)\n";
        assert!(hits(helper, StructRule::Race).is_empty());
        let yield_helper = "local function save(p)\n    Store:SetAsync(p.UserId, 1)\nend\nTrade.OnServerEvent:Connect(function(player)\n    save(player)\nend)\n";
        assert_eq!(hits(yield_helper, StructRule::Race), vec![5]);

        // Handlers that are not trades or rewards are out of scope.
        let shop = "Buy.OnServerEvent:Connect(function(player)\n    task.wait(1)\nend)\n";
        assert!(hits(shop, StructRule::Race).is_empty());
    }

    #[test]
    fn distance_is_checked_per_handler_and_prompts_are_skipped() {
        let missing = "OpenChest.OnServerEvent:Connect(function(player, chest)\n    Inventory.Grant(player, chest.Loot)\nend)\n";
        assert_eq!(hits(missing, StructRule::Distance), vec![1]);

        let checked = "OpenChest.OnServerEvent:Connect(function(player, chest)\n    if (player.Character.HumanoidRootPart.Position - chest.Position).Magnitude > 10 then return end\n    Inventory.Grant(player, chest.Loot)\nend)\n";
        assert!(hits(checked, StructRule::Distance).is_empty());

        let helper = "local function inRange(p, c)\n    return p:DistanceFromCharacter(c.Position) < 10\nend\nCollect.OnServerEvent:Connect(function(player, coin)\n    if not inRange(player, coin) then return end\nend)\n";
        assert!(hits(helper, StructRule::Distance).is_empty());

        // A distance check in one handler does not cover another.
        let two = "A.OnServerEvent:Connect(function(p, c)\n    local d = (p.Character:GetPivot().Position - c.Position).Magnitude\nend)\nPickup.OnServerEvent:Connect(function(p, item)\n    item:Destroy()\nend)\n";
        assert_eq!(hits(two, StructRule::Distance), vec![4]);

        // Triggered is the one prompt event whose distance the server checks.
        let prompt = "chest.ProximityPrompt.Triggered:Connect(function(player)\n    Inventory.Grant(player, 'Gold')\nend)\n";
        assert!(hits(prompt, StructRule::Distance).is_empty());
        assert!(hits(prompt, StructRule::InstanceDistance).is_empty());
    }

    #[test]
    fn clicks_prompt_holds_and_touches_get_no_free_distance_check() {
        // ClickDetector: "the server performs no checks on any event".
        let click = "Button.ClickDetector.MouseClick:Connect(function(player)\n    player.leaderstats.Coins.Value += 50\nend)\n";
        assert_eq!(hits(click, StructRule::InstanceDistance), vec![1]);
        // The hold events carry no distance or HoldDuration check.
        let hold = "Prompt.PromptButtonHoldEnded:Connect(function(player)\n    Inventory.Grant(player, 'Gold')\nend)\n";
        assert_eq!(hits(hold, StructRule::InstanceDistance), vec![1]);
        // A client can make the server see a touch from anywhere.
        let touch = "coin.Touched:Connect(function(hit)\n    local player = Players:GetPlayerFromCharacter(hit.Parent)\n    if player then PlayerData.addCoins(player, 1) coin:Destroy() end\nend)\n";
        assert_eq!(hits(touch, StructRule::InstanceDistance), vec![1]);

        // A server distance check or region query is enough.
        let set = "Button.ClickDetector.MouseClick:Connect(function(player)\n    local cash = player.leaderstats.Cash\n    player.leaderstats.Cash.Value = cash.Value + 50\nend)\n";
        assert_eq!(hits(set, StructRule::InstanceDistance), vec![1]);

        let checked = "Button.ClickDetector.MouseClick:Connect(function(player)\n    if player:DistanceFromCharacter(Button.Position) > 12 then return end\n    player.leaderstats.Coins.Value += 50\nend)\n";
        assert!(hits(checked, StructRule::InstanceDistance).is_empty());
        let region = "pad.Touched:Connect(function(hit)\n    local parts = workspace:GetPartsInPart(pad)\n    PlayerData.addCoins(player, 1)\nend)\n";
        assert!(hits(region, StructRule::InstanceDistance).is_empty());

        // Handlers that grant nothing (doors, sounds, kill bricks) are left alone.
        let door = "Door.ClickDetector.MouseClick:Connect(function(player)\n    Door.Transparency = 0.5\nend)\n";
        assert!(hits(door, StructRule::InstanceDistance).is_empty());
        let kill = "lava.Touched:Connect(function(hit)\n    local h = hit.Parent:FindFirstChild('Humanoid')\n    if h then h.Health = 0 end\nend)\n";
        assert!(hits(kill, StructRule::InstanceDistance).is_empty());
    }

    #[test]
    fn economy_handlers_at_a_location_need_a_distance_check() {
        // Tow That Car's YardService.sell, written as a plain handler.
        let sell = "SellCar.OnServerEvent:Connect(function(player, uid)\n    local car = Yard.take(player, uid)\n    if not car then return end\n    PlayerService.addCash(player, car.value)\n    WorldSetup.anchor(\"EastWing\", \"Anchor_SellFuse\")\nend)\n";
        assert_eq!(hits(sell, StructRule::EconomyDistance), vec![1]);
        assert!(hits(sell, StructRule::Distance).is_empty());

        let near = "SellCar.OnServerEvent:Connect(function(player, uid)\n    local stall = workspace.SellStall\n    if player:DistanceFromCharacter(stall.Position) > 12 then return end\n    PlayerService.addCash(player, 10)\nend)\n";
        assert!(hits(near, StructRule::EconomyDistance).is_empty());

        // A menu purchase that names no place in the world is left alone.
        let menu = "BuyItem.OnServerEvent:Connect(function(player, id)\n    PlayerService.addCash(player, -Prices[id])\nend)\n";
        assert!(hits(menu, StructRule::EconomyDistance).is_empty());

        // A sell that touches a stall but moves no currency is out of scope too.
        let noop = "SellCar.OnServerEvent:Connect(function(player)\n    print(workspace.SellStall.Name)\nend)\n";
        assert!(hits(noop, StructRule::EconomyDistance).is_empty());
    }

    #[test]
    fn datastore_writes_need_their_own_pcall() {
        let src = "local DS = game:GetService(\"DataStoreService\"):GetDataStore(\"P\")\nlocal Map = game:GetService(\"MemoryStoreService\"):GetSortedMap(\"M\")\nR.OnServerEvent:Connect(function(player, v)\n    local ok = pcall(function()\n        DS:SetAsync(\"a\", v)\n    end)\n    pcall(DS.SetAsync, DS, \"b\", v)\n    DS:UpdateAsync(\"c\", function(old) return v end)\n    Map:SetAsync(\"m\", v, 60)\nend)\n";
        let a = run(src);
        let ds: Vec<_> = a
            .findings
            .iter()
            .filter(|f| f.rule == StructRule::DataStorePcall)
            .collect();
        assert_eq!(ds.len(), 1, "{ds:?}");
        assert_eq!(ds[0].line, 8);
        assert_eq!(ds[0].method.as_deref(), Some("UpdateAsync"));

        // A write in a helper is reported at the handler's call; a helper run under
        // pcall is protected.
        let helper = "local DS = game:GetService(\"DataStoreService\"):GetDataStore(\"P\")\nlocal function save(p) DS:SetAsync(p.UserId, 1) end\nR.OnServerEvent:Connect(function(player)\n    pcall(save, player)\n    save(player)\nend)\n";
        assert_eq!(hits(helper, StructRule::DataStorePcall), vec![5]);
    }

    #[test]
    fn receipt_must_read_purchase_id_inside_the_callback() {
        let missing = "local MPS = game:GetService(\"MarketplaceService\")\nlocal function grant(info) print(info.ProductId) end\nMPS.ProcessReceipt = function(info)\n    grant(info)\n    return Enum.ProductPurchaseDecision.PurchaseGranted\nend\nlocal log = {PurchaseId = true}\n";
        assert_eq!(run(missing).receipt, Receipt::Checked(vec![3]));

        let ok = "local MPS = game:GetService(\"MarketplaceService\")\nlocal function processReceipt(info)\n    local key = info.PurchaseId\n    return Enum.ProductPurchaseDecision.PurchaseGranted\nend\nMPS.ProcessReceipt = processReceipt\n";
        assert_eq!(run(ok).receipt, Receipt::Checked(vec![]));

        let declared = "function MarketplaceService.ProcessReceipt(info)\n    return Enum.ProductPurchaseDecision.PurchaseGranted\nend\n";
        assert_eq!(run(declared).receipt, Receipt::Checked(vec![1]));

        let unknown = "MPS.ProcessReceipt = Handlers.receipt\n";
        assert_eq!(run(unknown).receipt, Receipt::Unresolved);
        assert_eq!(run("print(1)\n").receipt, Receipt::Absent);
    }

    #[test]
    fn unresolved_handler_marks_handlers_incomplete() {
        let a = run("R.OnServerEvent:Connect(Handlers.onFire)\n");
        assert!(!a.handlers_complete);
    }
}
