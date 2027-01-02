//! AST-based taint analysis for client-triggerable server handlers.
//!
//! The line heuristics in `lib.rs` look for guard *text* anywhere in a file, so a
//! `typeof(x) == "number"` check in one handler silences a finding in another, and a
//! comparison like `if qty <= 0 then return end` counts as a NaN check even though
//! `NaN <= 0` is false. This module parses the script with `full_moon` and, for each
//! handler, tracks every client-controlled parameter through local assignments,
//! arithmetic, field reads and calls to functions defined in the same script, and
//! records which guards actually hold on the path to each sink:
//!
//! - **Guard polarity.** `if C then return end` and `assert(C)` establish `not C` /
//!   `C` for the code after them; the then/else blocks of an `if` see `C` / `not C`.
//!   Comparisons are evaluated with IEEE semantics, so `if x <= 0 then return end`
//!   bounds `x` from below but lets NaN through, while `if x > 0 then ... end` does not.
//! - **Validators.** `if not isValid(x) then return end` uses the facts that the
//!   local function `isValid` establishes about its parameter.
//! - **Sanitizers.** Functions listed under `sanitizers` in `arbiter.toml` fully
//!   sanitize the values they are called with (and the values they return).
//! - **Validation libraries.** `t.*` and `Guard.*` checks prove exactly what their
//!   source checks (`t.number` rejects NaN but not ±inf, `t.string` checks neither
//!   length nor UTF-8), even when listed as sanitizers; a `t` check counts only when
//!   its result guards the branch, a `Guard` check (which errors) from its call on.
//!
//! Rules computed here: ARB-001 (economy NaN/type), ARB-002 (UTF-8 to DataStore),
//! ARB-011 (unchecked buffer reads), ARB-012 (non-finite transforms), ARB-020
//! (client text used as a Lua pattern) and ARB-021 (client-sized allocation or loop). The caller
//! falls back to the line heuristics when the script does not parse or a handler
//! cannot be resolved to a function body.

use full_moon::ast::{
    self, Ast, BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionBody, Index, LastStmt,
    Parameter, Prefix, Stmt, Suffix, UnOp, Var,
};
use full_moon::node::Node;
use full_moon::tokenizer::{TokenReference, TokenType};
use std::collections::{BTreeMap, HashMap};

bitflags::bitflags! {
    /// Properties proven about a value on the current path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct G: u16 {
        const TYPE_NUM = 1 << 0;
        const NAN      = 1 << 1;
        const INF      = 1 << 2;
        const LOWER    = 1 << 3;
        const UPPER    = 1 << 4;
        const INT      = 1 << 5;
        const UTF8     = 1 << 6;
        const LEN      = 1 << 7;
        const BUFLEN   = 1 << 8;
        const TYPE_STR = 1 << 9;
        const TYPE_VEC = 1 << 10;
        /// Pattern magic characters escaped (`s:gsub("%p", "%%%0")`).
        const ESCAPED  = 1 << 11;
        /// `typeof(x) == "boolean"`, or `x == true` / `x == false`.
        const TYPE_BOOL = 1 << 12;
        /// Found in a server table (`Catalog[x]` or `table.find(list, x)` is truthy),
        /// so it is one of a fixed set of keys.
        const KNOWN = 1 << 13;
    }
}

const NUMERIC: u8 = 1;
const STRING: u8 = 2;

/// Maximum depth of calls into same-script functions followed from a handler.
const MAX_CALL_DEPTH: usize = 3;

/// Statements walked per handler (helpers are re-walked at each call site). A handler
/// that exceeds it is left to the line heuristics.
const STATEMENT_BUDGET: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum AstRule {
    /// ARB-001
    Economy,
    /// ARB-002
    Utf8DataStore,
    /// ARB-011
    BufferRead,
    /// ARB-012
    Transform,
    /// ARB-020
    Pattern,
    /// ARB-021
    Allocation,
    /// ARB-023: a client value or key stored in saved data without a type check.
    SaveValue,
    /// ARB-024: the client sets a damage or health amount, or picks the victim with no
    /// server-side hit check.
    Damage,
    /// ARB-025: the server destroys, kicks, reparents or edits an Instance the client
    /// chose, with no location or permission check.
    ClientInstance,
    /// ARB-005: the client chooses the module or asset the server loads.
    CodeLoad,
    /// ARB-027 (advisory): unchecked client data rebroadcast with `FireAllClients`.
    Relay,
    /// ARB-028: the client picks which DataStore or MemoryStore key is read or written.
    StoreKey,
    /// ARB-029: client text shown to other players without `TextService` filtering.
    UnfilteredText,
    /// ARB-030: the client picks the URL of a server HTTP request.
    HttpUrl,
}

#[derive(Debug, Clone)]
pub(crate) struct AstFinding {
    pub rule: AstRule,
    /// 1-based line of a statement in the handler body (a valid guard insertion point).
    pub line: usize,
    /// The handler parameter the tainted value derives from.
    pub target: String,
    pub remaining_taint: Vec<String>,
}

/// A client-triggerable handler and the source lines its code occupies.
#[derive(Debug, Clone, Default)]
pub(crate) struct HandlerSpan {
    /// Line of the registration (`Connect`, `OnServerInvoke =`, Knit method header).
    pub anchor_line: usize,
    pub start_line: usize,
    pub end_line: usize,
    /// One action of a dispatcher (`Intent:BuyHook`): a function registered in the
    /// dispatcher's handler table, here or in another script.
    pub action: Option<String>,
    /// Set when this handler forwards its arguments to a function looked up by a
    /// client-chosen key (`handlers[action](player, payload)`).
    pub dispatch: Option<Dispatch>,
}

/// An action-dispatch table: one remote whose handler calls `table[action]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dispatch {
    /// Instance name of the dispatcher's remote (`Intent`), used to label actions.
    pub remote: String,
    /// Functions that store into the table (`PlayerService.onIntent(name, fn)`), by
    /// their last name segment (`onIntent`).
    pub registrars: Vec<String>,
    /// Actions registered in the dispatcher's own script (`handlers.Buy = fn`).
    pub local_actions: usize,
    /// The allow-list checked before the dispatch (`NetContracts.Intents`), and the
    /// Roblox path of the ModuleScript its first segment is bound to, if required.
    pub gate: Option<(String, Option<String>)>,
}

/// A function that registers actions into a dispatch table, and the remote they
/// become actions of. Calls `<anything>.<method>("Name", fn)` register action `Name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registrar {
    pub method: String,
    pub remote: String,
}

#[derive(Debug, Clone)]
pub(crate) struct AstAnalysis {
    pub handlers: Vec<HandlerSpan>,
    /// `false` when some registration's callback could not be resolved to a function
    /// body in this script; the caller then falls back to the line heuristics.
    pub complete: bool,
    pub findings: Vec<AstFinding>,
}

/// Parses and analyzes `src` on its own. Returns `None` when it does not parse.
#[cfg(test)]
pub(crate) fn analyze(src: &str, sanitizers: &[String]) -> Option<AstAnalysis> {
    analyze_in_project(src, "", sanitizers, &|_| None, &|_| Vec::new(), &[])
}

/// Registrars of the action-dispatch tables in `src`: for `Intent.OnServerEvent`
/// calling `handlers[action](player, payload)`, every function of the script that
/// stores into `handlers` (`PlayerService.onIntent`). Empty when `src` does not parse.
pub(crate) fn find_registrars(src: &str, script_path: &str) -> Vec<Registrar> {
    crate::parse_guard::with_parsed_ast(src, |ast| {
        let program = Program::new(vec![(ast, script_path)]);
        program.units[0]
            .sites
            .iter()
            .filter_map(|s| s.dispatch.as_ref())
            .flat_map(|d| {
                d.registrars.iter().map(|m| Registrar {
                    method: m.clone(),
                    remote: d.remote.clone(),
                })
            })
            .collect()
    })
    .unwrap_or_default()
}

/// Most ModuleScripts followed from one script (directly or through other modules).
const MAX_MODULES: usize = 16;

/// How many `require` hops are followed from the analyzed script.
const MAX_REQUIRE_DEPTH: usize = 3;

/// Most listeners followed for one `:Fire()` / `:Invoke()`.
const MAX_LISTENERS: usize = 4;

/// Parses and analyzes `src`, the script at `script_path` (`ServerScriptService/Shop`).
/// `modules` returns the source of the ModuleScript a `require` resolves to; calls
/// into those modules are followed like calls to functions in the same script.
/// `peers` returns other server scripts (path, source) that may define a cross-script
/// key: the Roblox path of a bindable this script fires (`ServerStorage/Spend`), or a
/// `_G.Name` / `shared.Name` function it calls.
/// `registrars` (from [`find_registrars`] over the project) turn calls such as
/// `PlayerService.onIntent("BuyHook", fn)` into handlers of the `Intent:BuyHook` action.
/// Returns `None` when `src` does not parse.
pub(crate) fn analyze_in_project(
    src: &str,
    script_path: &str,
    sanitizers: &[String],
    modules: &(dyn Fn(&str) -> Option<String> + Sync),
    peers: &(dyn Fn(&str) -> Vec<(String, String)> + Sync),
    registrars: &[Registrar],
) -> Option<AstAnalysis> {
    use crate::parse_guard::{with_parsed_ast, with_parsed_asts};
    let sanitizers = sanitizers.to_vec();
    let registrars = registrars.to_vec();
    let (alone, requires, keys) = with_parsed_ast(src, |ast| {
        let program = Program::with_registrars(vec![(ast, script_path)], &registrars);
        let u = &program.units[0];
        let requires: Vec<String> = u.imports.values().cloned().collect();
        let keys = u.cross_script_keys.clone();
        (analyze_program(&program, &sanitizers), requires, keys)
    })?;

    let imports_of = |path: &str, source: &str| {
        with_parsed_ast(source, |ast| {
            let program = Program::new(vec![(ast, path)]);
            program.units[0]
                .imports
                .values()
                .cloned()
                .collect::<Vec<_>>()
        })
    };

    // Scripts that listen on what this one fires, or define the globals it calls.
    let mut found: Vec<(String, String)> = Vec::new();
    let mut frontier = requires;
    for key in keys {
        for (path, peer_src) in peers(&key) {
            if found.len() >= MAX_MODULES
                || path == script_path
                || found.iter().any(|(p, _)| *p == path)
            {
                continue;
            }
            if let Some(nested) = imports_of(&path, &peer_src) {
                frontier.extend(nested);
                found.push((path, peer_src));
            }
        }
    }

    // Collect the required modules breadth-first.
    for _ in 0..MAX_REQUIRE_DEPTH {
        let mut next = Vec::new();
        for path in frontier {
            if found.len() >= MAX_MODULES
                || path == script_path
                || found.iter().any(|(p, _)| *p == path)
            {
                continue;
            }
            let Some(module_src) = modules(&path) else {
                continue;
            };
            if let Some(nested) = imports_of(&path, &module_src) {
                next.extend(nested);
                found.push((path, module_src));
            }
        }
        frontier = next;
    }
    if found.is_empty() {
        return Some(alone);
    }

    let mut srcs: Vec<&str> = vec![src];
    srcs.extend(found.iter().map(|(_, m)| m.as_str()));
    let analysis = with_parsed_asts(&srcs, |asts| {
        let mut units = Vec::new();
        for (i, ast) in asts.iter().enumerate() {
            let path = if i == 0 {
                script_path
            } else {
                found[i - 1].0.as_str()
            };
            if let Some(ast) = ast {
                units.push((ast, path));
            }
        }
        analyze_program(&Program::with_registrars(units, &registrars), &sanitizers)
    });
    Some(analysis.unwrap_or(alone))
}

fn analyze_program(program: &Program<'_>, sanitizers: &[String]) -> AstAnalysis {
    let index = &program.units[0];
    let mut handlers = Vec::new();
    let mut findings: Vec<AstFinding> = Vec::new();
    let mut complete = true;
    for site in &index.sites {
        let Some(body) = site.body else {
            complete = false;
            handlers.push(HandlerSpan {
                anchor_line: site.anchor_line,
                start_line: site.anchor_line,
                end_line: site.anchor_line,
                action: site.action.clone(),
                dispatch: site.dispatch.clone(),
            });
            continue;
        };
        // A named handler's span is its definition, which may sit away from the
        // registration line.
        let (start_line, end_line) = body_span(body);
        handlers.push(HandlerSpan {
            anchor_line: site.anchor_line,
            start_line,
            end_line,
            action: site.action.clone(),
            dispatch: site.dispatch.clone(),
        });
        let mut analyzer = Analyzer::new(program, sanitizers);
        let handler_findings = analyzer.run_handler(site, body);
        if analyzer.exhausted() {
            complete = false;
            continue;
        }
        for f in handler_findings {
            let dup = findings
                .iter()
                .any(|e| e.rule == f.rule && e.line == f.line && e.target == f.target);
            if !dup {
                findings.push(f);
            }
        }
    }
    findings.sort_by_key(|f| (f.line, f.rule));
    AstAnalysis {
        handlers,
        complete,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Small AST helpers
// ---------------------------------------------------------------------------

pub(crate) fn line_of(node: &impl Node) -> usize {
    node.start_position().map(|p| p.line()).unwrap_or(0)
}

fn body_span(body: &FunctionBody) -> (usize, usize) {
    let start = line_of(body.parameters_parentheses());
    let end = body
        .end_token()
        .start_position()
        .map(|p| p.line())
        .unwrap_or(start);
    (start, end)
}

pub(crate) fn ident(tok: &TokenReference) -> String {
    match tok.token_type() {
        TokenType::Identifier { identifier } => identifier.to_string(),
        _ => tok.token().to_string(),
    }
}

pub(crate) fn string_literal(e: &Expression) -> Option<String> {
    match strip(e) {
        Expression::String(tok) => match tok.token_type() {
            TokenType::StringLiteral { literal, .. } => Some(literal.to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn number_literal(e: &Expression) -> Option<f64> {
    match strip(e) {
        Expression::Number(tok) => match tok.token_type() {
            TokenType::Number { text } => text.replace('_', "").parse::<f64>().ok(),
            _ => None,
        },
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => number_literal(expression).map(|n| -n),
        _ => None,
    }
}

fn is_symbol(e: &Expression, sym: &str) -> bool {
    matches!(strip(e), Expression::Symbol(tok) if tok.token().to_string() == sym)
}

/// Removes parentheses and type assertions.
pub(crate) fn strip(mut e: &Expression) -> &Expression {
    loop {
        match e {
            Expression::Parentheses { expression, .. } => e = expression,
            Expression::TypeAssertion { expression, .. } => e = expression,
            _ => return e,
        }
    }
}

pub(crate) fn args_of(args: &FunctionArgs) -> Vec<&Expression> {
    match args {
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().collect(),
        _ => Vec::new(),
    }
}

/// Dotted path of a plain variable reference (`a`, `a.b`, `a["b"]`).
fn path_of(e: &Expression) -> Option<String> {
    match strip(e) {
        Expression::Var(v) => var_path(v),
        _ => None,
    }
}

pub(crate) fn var_path(v: &Var) -> Option<String> {
    match v {
        Var::Name(n) => Some(ident(n)),
        Var::Expression(ve) => {
            let Prefix::Name(n) = ve.prefix() else {
                return None;
            };
            let mut path = ident(n);
            for s in ve.suffixes() {
                path.push('.');
                path.push_str(&index_key(s)?);
            }
            Some(path)
        }
        _ => None,
    }
}

pub(crate) fn index_key(s: &Suffix) -> Option<String> {
    match s {
        Suffix::Index(Index::Dot { name, .. }) => Some(ident(name)),
        Suffix::Index(Index::Brackets { expression, .. }) => string_literal(expression),
        _ => None,
    }
}

/// Textual name of a callee: `Inventory.Grant`, `math.floor`, `buffer.readu8`.
pub(crate) fn callee_text(prefix: &Prefix, suffixes: &[&Suffix]) -> Option<String> {
    let Prefix::Name(n) = prefix else {
        return None;
    };
    let mut text = ident(n);
    for s in suffixes {
        text.push('.');
        text.push_str(&index_key(s)?);
    }
    Some(text)
}

pub(crate) fn last_segment(text: &str) -> &str {
    text.rsplit(['.', ':']).next().unwrap_or(text)
}

/// Splits `addCoins`, `Add_Coins`, `IncrementAsync` into lowercase words.
pub(crate) fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if ch == '_' || !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = ch.is_lowercase() || ch.is_ascii_digit();
        cur.extend(ch.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

const CURRENCY_WORDS: [&str; 14] = [
    "coin", "gem", "cash", "gold", "money", "balance", "currency", "buck", "diamond", "crystal",
    "credit", "point", "token", "robux",
];

pub(crate) fn is_currency_target(name: &str) -> bool {
    words(name)
        .iter()
        .any(|w| CURRENCY_WORDS.iter().any(|c| w.starts_with(c)))
}

/// Calls that move currency or items: `Inventory.Grant`, `giveItem`, `AddCoins`,
/// `IncrementAsync`.
pub(crate) fn is_economy_call(name: &str) -> bool {
    const VERBS: [&str; 16] = [
        "grant",
        "give",
        "award",
        "reward",
        "deposit",
        "withdraw",
        "spend",
        "purchase",
        "buy",
        "sell",
        "increment",
        "charge",
        "pay",
        "refund",
        "credit",
        "debit",
    ];
    const QUALIFIED: [&str; 11] = [
        "add", "remove", "set", "take", "increase", "decrease", "subtract", "deduct", "update",
        "change", "modify",
    ];
    let ws = words(name);
    let Some(first) = ws.first() else {
        return false;
    };
    if VERBS.contains(&first.as_str()) {
        return true;
    }
    QUALIFIED.contains(&first.as_str())
        && ws[1..].iter().any(|w| {
            CURRENCY_WORDS.iter().any(|c| w.starts_with(c))
                || w.starts_with("item")
                || w.starts_with("inventor")
                || w.starts_with("stock")
        })
}

fn name_hint(name: &str) -> u8 {
    const NUM: [&str; 18] = [
        "qty", "quantity", "amount", "amt", "count", "num", "number", "price", "cost", "value",
        "delta", "bet", "wager", "stake", "bid", "offer", "coins", "gems",
    ];
    const STR: [&str; 14] = [
        "name", "bio", "title", "label", "text", "msg", "message", "desc", "note", "str", "chat",
        "tag", "nick", "pet",
    ];
    let mut hint = 0;
    let ws = words(name);
    if name == "n" || ws.iter().any(|w| NUM.iter().any(|k| w.starts_with(k))) {
        hint |= NUMERIC;
    }
    if ws.iter().any(|w| STR.iter().any(|k| w.starts_with(k))) {
        hint |= STRING;
    }
    hint
}

// ---------------------------------------------------------------------------
// Script index: functions, aliases and handler registrations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParamLayout {
    /// `function(player, a, b)`: remotes, Knit, Zap.
    PlayerFirst,
    /// `function(data, player)`: ByteNet `listen`.
    PlayerLast,
    /// `ProximityPrompt.Triggered`: only the player is passed, and the server checks
    /// the activation distance.
    NoClientParams,
    /// Clicks, prompt hold events, drags and touches: no client data is passed, but
    /// the server checks no distance, so an exploiting client can fire them from
    /// anywhere (Creator Docs, "Client-triggered instances").
    InstanceEvent,
}

struct HandlerSite<'a> {
    anchor_line: usize,
    body: Option<&'a FunctionBody>,
    layout: ParamLayout,
    /// Instance name of the remote or prompt the handler is registered on, when known.
    surface: Option<String>,
    action: Option<String>,
    dispatch: Option<Dispatch>,
}

/// A registration whose callback is resolved once every function of the script is known.
struct Pending<'a> {
    line: usize,
    cb: PendingCallback<'a>,
    layout: ParamLayout,
    surface: Option<String>,
    action: Option<String>,
}

#[derive(Default)]
struct ScriptIndex<'a> {
    /// Roblox path of the script (`ServerScriptService/Economy/Shop`), for `script`.
    script_path: String,
    functions: HashMap<String, &'a FunctionBody>,
    sites: Vec<HandlerSite<'a>>,
    pending: Vec<Pending<'a>>,
    /// Registrars known from the dispatcher pre-pass (method name -> remote name).
    registrars: HashMap<String, String>,
    /// Functions stored into table fields: `T.Buy = fn`, `T["Buy"] = fn`,
    /// `local T = { Buy = fn }` as (table, key, callback, line).
    table_fields: Vec<(String, String, PendingCallback<'a>, usize)>,
    /// Locals bound to a remote fetched by name: `local intent = Net.remote("Intent")`.
    remote_names: HashMap<String, String>,
    /// Locals bound to instances: `local RS = game:GetService("ReplicatedStorage")`.
    instances: HashMap<String, String>,
    /// Locals bound to required ModuleScripts, by the module's Roblox path.
    imports: HashMap<String, String>,
    /// Name of the table a ModuleScript returns (`return Shop`).
    export_name: Option<String>,
    /// Functions in a returned table constructor (`return { Grant = grant }`).
    export_fields: HashMap<String, &'a FunctionBody>,
    /// Listeners on BindableEvents and BindableFunctions, by the bindable's Roblox
    /// path: `Spend.Event:Connect(f)`, `Spend.OnInvoke = f`.
    bindable_listeners: Vec<(String, &'a FunctionBody)>,
    /// Pending listeners whose callback is named, resolved once all functions are known.
    pending_listeners: Vec<(String, PendingCallback<'a>)>,
    /// Bindables this script fires or invokes, and `_G`/`shared` functions it calls:
    /// the names other scripts are looked up by.
    cross_script_keys: Vec<String>,
}

/// The analyzed script (unit 0) and the ModuleScripts it requires.
struct Program<'a> {
    units: Vec<ScriptIndex<'a>>,
    unit_of: HashMap<String, usize>,
}

impl<'a> Program<'a> {
    fn new(asts: Vec<(&'a Ast, &str)>) -> Self {
        Self::with_registrars(asts, &[])
    }

    fn with_registrars(asts: Vec<(&'a Ast, &str)>, registrars: &[Registrar]) -> Self {
        let mut units = Vec::new();
        let mut unit_of = HashMap::new();
        for (ast, path) in asts {
            let mut index = ScriptIndex {
                script_path: path.to_string(),
                registrars: registrars
                    .iter()
                    .map(|r| (r.method.clone(), r.remote.clone()))
                    .collect(),
                ..ScriptIndex::default()
            };
            index.collect(ast.nodes());
            unit_of.entry(path.to_string()).or_insert(units.len());
            units.push(index);
        }
        Program { units, unit_of }
    }

    /// The function a callee name refers to from `unit`: a function of that script, or
    /// one a required module exports (`Shop.Buy`, `Shop:Buy`).
    fn resolve(&self, unit: usize, text: &str) -> Option<(usize, &'a FunctionBody)> {
        let u = &self.units[unit];
        if let Some(body) = u.functions.get(text) {
            return Some((unit, *body));
        }
        // `_G.Spend` / `shared.Spend`: defined by whichever script assigns it.
        if is_global_function(text) {
            let mut defs = self
                .units
                .iter()
                .enumerate()
                .filter_map(|(i, m)| m.functions.get(text).map(|b| (i, *b)));
            let def = defs.next()?;
            return defs.next().is_none().then_some(def);
        }
        let pos = text.find(['.', ':'])?;
        let (alias, rest) = text.split_at(pos);
        let target = *self.unit_of.get(u.imports.get(alias)?)?;
        let m = &self.units[target];
        if let Some(name) = &m.export_name {
            if let Some(body) = m.functions.get(&format!("{name}{rest}")) {
                return Some((target, *body));
            }
        }
        m.export_fields
            .get(rest.trim_start_matches(['.', ':']))
            .map(|b| (target, *b))
    }

    /// Listeners on the bindable at `path`, in any unit.
    fn listeners(&self, path: &str) -> Vec<(usize, &'a FunctionBody)> {
        self.units
            .iter()
            .enumerate()
            .flat_map(|(i, u)| {
                u.bindable_listeners
                    .iter()
                    .filter(move |(p, _)| p == path)
                    .map(move |(_, b)| (i, *b))
            })
            .collect()
    }
}

/// `_G.Name` or `shared.Name`: a function one script publishes for others to call.
fn is_global_function(text: &str) -> bool {
    text.strip_prefix("_G.")
        .or_else(|| text.strip_prefix("shared."))
        .is_some_and(|rest| !rest.is_empty() && !rest.contains(['.', ':']))
}

/// Roblox path of a dotted name rooted at an instance (`Events.Spend` where
/// `local Events = ServerStorage.Events`).
fn text_instance_path(
    text: &str,
    instances: &HashMap<String, String>,
    script_path: &str,
) -> Option<String> {
    let mut segs = text.split('.');
    let first = segs.next()?;
    let base = match first {
        "game" => String::new(),
        "workspace" => "Workspace".to_string(),
        "script" if !script_path.is_empty() => script_path.to_string(),
        other => instances.get(other)?.clone(),
    };
    let mut path: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for seg in segs {
        if seg == "Parent" {
            path.pop()?;
        } else {
            path.push(seg);
        }
    }
    (!path.is_empty()).then(|| path.join("/"))
}

enum PendingCallback<'a> {
    Body(&'a FunctionBody),
    Named(String),
    Unknown,
}

impl<'a> ScriptIndex<'a> {
    fn collect(&mut self, block: &'a Block) {
        self.walk_block(block);
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            match r.returns().iter().next().map(strip) {
                Some(Expression::Var(Var::Name(n))) => self.export_name = Some(ident(n)),
                Some(Expression::TableConstructor(t)) => {
                    for field in t.fields() {
                        let Field::NameKey { key, value, .. } = field else {
                            continue;
                        };
                        let body = match strip(value) {
                            Expression::Function(f) => Some(f.body()),
                            other => path_of(other).and_then(|p| self.functions.get(&p).copied()),
                        };
                        if let Some(body) = body {
                            self.export_fields.insert(ident(key), body);
                        }
                    }
                }
                _ => {}
            }
        }
        for (path, cb) in std::mem::take(&mut self.pending_listeners) {
            let body = match cb {
                PendingCallback::Body(b) => Some(b),
                PendingCallback::Named(n) => self.functions.get(&n).copied(),
                PendingCallback::Unknown => None,
            };
            if let Some(body) = body {
                self.bindable_listeners.push((path, body));
            }
        }
        for p in std::mem::take(&mut self.pending) {
            let body = self.resolve_callback(p.cb);
            self.sites.push(HandlerSite {
                anchor_line: p.line,
                body,
                layout: p.layout,
                surface: p.surface,
                action: p.action,
                dispatch: None,
            });
        }
        self.find_dispatch_tables();
        self.sites.sort_by_key(|s| s.anchor_line);
    }

    fn resolve_callback(&self, cb: PendingCallback<'a>) -> Option<&'a FunctionBody> {
        match cb {
            PendingCallback::Body(b) => Some(b),
            PendingCallback::Named(n) => self.functions.get(&n).copied(),
            PendingCallback::Unknown => None,
        }
    }

    /// Marks handlers that dispatch on a client-chosen key, finds the functions that
    /// fill their table, and adds the table's same-script entries as action handlers.
    fn find_dispatch_tables(&mut self) {
        let mut actions = Vec::new();
        for i in 0..self.sites.len() {
            let site = &self.sites[i];
            let (Some(body), ParamLayout::PlayerFirst) = (site.body, site.layout) else {
                continue;
            };
            let client: Vec<String> = body
                .parameters()
                .iter()
                .skip(1)
                .filter_map(|p| match p {
                    Parameter::Name(n) => Some(ident(n)),
                    _ => None,
                })
                .collect();
            let Some(table) = dispatch_table(body.block(), &client) else {
                continue;
            };
            let gate = crate::gates::allow_gate(body.block(), &client, &table).map(|list| {
                let root = list.split('.').next().unwrap_or(&list);
                let module = (root != list)
                    .then(|| self.imports.get(root).cloned())
                    .flatten();
                (list, module)
            });
            let remote = site
                .surface
                .clone()
                .unwrap_or_else(|| last_segment(&table).to_string());
            let mut registrars: Vec<String> = self
                .functions
                .iter()
                .filter(|(_, f)| stores_param_into(f, &table))
                .map(|(name, _)| last_segment(name).to_string())
                .collect();
            registrars.sort();
            registrars.dedup();
            let mut local_actions = 0;
            for (t, key, cb, line) in &self.table_fields {
                if *t != table {
                    continue;
                }
                let body = match cb {
                    PendingCallback::Body(b) => Some(*b),
                    PendingCallback::Named(n) => self.functions.get(n).copied(),
                    PendingCallback::Unknown => None,
                };
                local_actions += 1;
                actions.push(HandlerSite {
                    anchor_line: *line,
                    body,
                    layout: ParamLayout::PlayerFirst,
                    surface: None,
                    action: Some(format!("{remote}:{key}")),
                    dispatch: None,
                });
            }
            self.sites[i].dispatch = Some(Dispatch {
                remote,
                registrars,
                local_actions,
                gate,
            });
        }
        // An entry registered both ways (a registrar call that also appears as a
        // table field) is one site.
        for a in actions {
            if !self.sites.iter().any(|s| s.anchor_line == a.anchor_line) {
                self.sites.push(a);
            }
        }
    }

    /// Instance name of the remote a handler is registered on (`Remotes.Buy`,
    /// `intent` bound to `Net.remote("Intent")`).
    fn surface_name(&self, prefix: &Prefix, receiver: &[&Suffix]) -> Option<String> {
        let text = callee_text(prefix, receiver)?;
        if let Some(name) = self.remote_names.get(&text) {
            return Some(name.clone());
        }
        if let Some(path) = text_instance_path(&text, &self.instances, &self.script_path) {
            return path.rsplit('/').next().map(str::to_string);
        }
        Some(last_segment(&text).to_string())
    }

    fn walk_block(&mut self, block: &'a Block) {
        for stmt in block.stmts() {
            self.walk_stmt(stmt);
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            for e in r.returns() {
                self.walk_expr(e);
            }
        }
    }

    fn walk_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::LocalFunction(lf) => {
                self.functions.insert(ident(lf.name()), lf.body());
                self.walk_block(lf.body().block());
            }
            Stmt::FunctionDeclaration(fd) => {
                let names: Vec<String> = fd.name().names().iter().map(ident).collect();
                let mut full = names.join(".");
                if let Some(m) = fd.name().method_name() {
                    let method = ident(m);
                    // Knit: `function Service.Client:Method(player, ...)`
                    if names.last().map(String::as_str) == Some("Client") {
                        self.pending.push(Pending {
                            line: line_of(stmt),
                            cb: PendingCallback::Body(fd.body()),
                            layout: ParamLayout::PlayerFirst,
                            surface: Some(method.clone()),
                            action: None,
                        });
                    }
                    self.functions.insert(format!("{full}:{method}"), fd.body());
                    full = format!("{full}.{method}");
                }
                self.functions.insert(full, fd.body());
                self.walk_block(fd.body().block());
            }
            Stmt::LocalAssignment(la) => {
                for (name, e) in la.names().iter().zip(la.expressions().iter()) {
                    let name = ident(name);
                    if let Expression::Function(f) = strip(e) {
                        self.functions.insert(name.clone(), f.body());
                    }
                    if let Expression::TableConstructor(t) = strip(e) {
                        for field in t.fields() {
                            let (key, value) = match field {
                                Field::NameKey { key, value, .. } => (ident(key), value),
                                Field::ExpressionKey { key, value, .. } => {
                                    match string_literal(key) {
                                        Some(k) => (k, value),
                                        None => continue,
                                    }
                                }
                                _ => continue,
                            };
                            if let Some(cb) = function_value(value) {
                                self.table_fields
                                    .push((name.clone(), key, cb, line_of(value)));
                            }
                        }
                    }
                    if let Some(remote) = named_lookup(e) {
                        self.remote_names.insert(name.clone(), remote);
                    }
                    if let Some(module) = required_path(e, &self.instances, &self.script_path) {
                        self.imports.insert(name, module);
                    } else if let Some(path) = instance_path(e, &self.instances, &self.script_path)
                    {
                        self.instances.insert(name, path);
                    }
                }
                for e in la.expressions() {
                    self.walk_expr(e);
                }
            }
            Stmt::Assignment(a) => {
                for (v, e) in a.variables().iter().zip(a.expressions().iter()) {
                    let path = var_path(v);
                    if let (Some(p), Expression::Function(f)) = (&path, strip(e)) {
                        self.functions.insert(p.clone(), f.body());
                    }
                    if let (Some(p), Some(cb)) = (&path, function_value(e)) {
                        if let Some((table, key)) = p.rsplit_once('.') {
                            self.table_fields.push((
                                table.to_string(),
                                key.to_string(),
                                cb,
                                line_of(stmt),
                            ));
                        }
                    }
                    if let Some(owner) = path.as_deref().and_then(|p| p.strip_suffix(".OnInvoke")) {
                        if let Some(bindable) =
                            text_instance_path(owner, &self.instances, &self.script_path)
                        {
                            self.pending_listeners.push((bindable, callback_of(e)));
                        }
                    }
                    if path
                        .as_deref()
                        .is_some_and(|p| last_segment(p) == "OnServerInvoke")
                        || var_ends_with(v, "OnServerInvoke")
                    {
                        let cb = callback_of(e);
                        let surface = path.as_deref().and_then(|p| {
                            let owner = p.strip_suffix(".OnServerInvoke")?;
                            self.remote_names.get(owner).cloned().or_else(|| {
                                Some(
                                    match text_instance_path(
                                        owner,
                                        &self.instances,
                                        &self.script_path,
                                    ) {
                                        Some(path) => path.rsplit('/').next()?.to_string(),
                                        None => last_segment(owner).to_string(),
                                    },
                                )
                            })
                        });
                        self.pending.push(Pending {
                            line: line_of(stmt),
                            cb,
                            layout: ParamLayout::PlayerFirst,
                            surface,
                            action: None,
                        });
                    }
                }
                for e in a.expressions() {
                    self.walk_expr(e);
                }
            }
            Stmt::FunctionCall(call) => {
                self.check_registration(call.prefix(), call.suffixes().collect(), line_of(stmt));
                self.walk_call_args(call.suffixes().collect());
            }
            Stmt::Do(d) => self.walk_block(d.block()),
            Stmt::If(i) => {
                self.walk_expr(i.condition());
                self.walk_block(i.block());
                for ei in i.else_if().into_iter().flatten() {
                    self.walk_expr(ei.condition());
                    self.walk_block(ei.block());
                }
                if let Some(b) = i.else_block() {
                    self.walk_block(b);
                }
            }
            Stmt::While(w) => {
                self.walk_expr(w.condition());
                self.walk_block(w.block());
            }
            Stmt::Repeat(r) => self.walk_block(r.block()),
            Stmt::NumericFor(f) => self.walk_block(f.block()),
            Stmt::GenericFor(f) => {
                for e in f.expressions() {
                    self.walk_expr(e);
                }
                self.walk_block(f.block());
            }
            Stmt::CompoundAssignment(c) => self.walk_expr(c.rhs()),
            _ => {}
        }
    }

    /// Finds functions nested in expressions (callbacks, IIFEs, table methods).
    fn walk_expr(&mut self, e: &'a Expression) {
        match e {
            Expression::Function(f) => self.walk_block(f.body().block()),
            Expression::FunctionCall(call) => {
                self.check_registration(call.prefix(), call.suffixes().collect(), line_of(e));
                if let Prefix::Expression(inner) = call.prefix() {
                    self.walk_expr(inner);
                }
                self.walk_call_args(call.suffixes().collect());
            }
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.walk_expr(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.walk_expr(lhs);
                self.walk_expr(rhs);
            }
            Expression::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { value, .. } | Field::NameKey { value, .. } => {
                            self.walk_expr(value)
                        }
                        Field::NoKey(value) => self.walk_expr(value),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_call_args(&mut self, suffixes: Vec<&'a Suffix>) {
        for s in suffixes {
            let args = match s {
                Suffix::Call(Call::AnonymousCall(a)) => args_of(a),
                Suffix::Call(Call::MethodCall(m)) => args_of(m.args()),
                _ => continue,
            };
            for a in args {
                self.walk_expr(a);
            }
        }
    }

    fn check_registration(&mut self, prefix: &'a Prefix, suffixes: Vec<&'a Suffix>, line: usize) {
        self.note_cross_script_call(prefix, &suffixes);
        let n = suffixes.len();
        if self.check_action_registration(prefix, &suffixes, line) || n < 2 {
            return;
        }
        // `Spend.Event:Connect(f)` on a BindableEvent: a server-side listener.
        if let (Suffix::Call(Call::MethodCall(m)), Some("Event")) =
            (suffixes[n - 1], index_key(suffixes[n - 2]).as_deref())
        {
            if matches!(ident(m.name()).as_str(), "Connect" | "Once") {
                let bindable = callee_text(prefix, &suffixes[..n - 2])
                    .and_then(|t| text_instance_path(&t, &self.instances, &self.script_path));
                if let (Some(bindable), Some(cb)) = (bindable, args_of(m.args()).first()) {
                    self.pending_listeners.push((bindable, callback_of(cb)));
                }
                return;
            }
        }
        let last = suffixes[n - 1];
        let before = index_key(suffixes[n - 2]);
        let (layout, args) = match last {
            Suffix::Call(Call::MethodCall(m)) => {
                let method = ident(m.name());
                if !matches!(method.as_str(), "Connect" | "Once" | "ConnectParallel") {
                    return;
                }
                let layout = match before.as_deref() {
                    Some("OnServerEvent") => ParamLayout::PlayerFirst,
                    Some("Triggered") => ParamLayout::NoClientParams,
                    Some(
                        "MouseClick"
                        | "RightMouseClick"
                        | "DragStart"
                        | "DragContinue"
                        | "DragEnd"
                        | "PromptButtonHoldBegan"
                        | "PromptButtonHoldEnded"
                        | "TriggerEnded"
                        | "Touched",
                    ) => ParamLayout::InstanceEvent,
                    // Knit RemoteSignal: `self.Client.Ping:Connect(function(player, ...))`.
                    Some(_)
                        if n >= 3 && index_key(suffixes[n - 3]).as_deref() == Some("Client") =>
                    {
                        ParamLayout::PlayerFirst
                    }
                    _ => return,
                };
                (layout, args_of(m.args()))
            }
            Suffix::Call(Call::AnonymousCall(a)) => {
                let layout = match before.as_deref() {
                    Some("listen") => ParamLayout::PlayerLast,
                    Some("SetCallback") => ParamLayout::PlayerFirst,
                    _ => return,
                };
                (layout, args_of(a))
            }
            _ => return,
        };
        let cb = args
            .first()
            .map(|e| callback_of(e))
            .unwrap_or(PendingCallback::Unknown);
        let surface = match last {
            Suffix::Call(Call::MethodCall(_)) => self.surface_name(prefix, &suffixes[..n - 2]),
            _ => self.surface_name(prefix, &suffixes[..n - 1]),
        };
        self.pending.push(Pending {
            line,
            cb,
            layout,
            surface,
            action: None,
        });
    }

    /// `PlayerService.onIntent("BuyHook", fn)` where `onIntent` is a known registrar:
    /// `fn` handles the `BuyHook` action of the dispatcher's remote.
    fn check_action_registration(
        &mut self,
        prefix: &'a Prefix,
        suffixes: &[&'a Suffix],
        line: usize,
    ) -> bool {
        if self.registrars.is_empty() {
            return false;
        }
        let (method, args) = match suffixes.last() {
            Some(Suffix::Call(Call::AnonymousCall(a))) => {
                let name = callee_text(prefix, &suffixes[..suffixes.len() - 1]);
                (name.map(|t| last_segment(&t).to_string()), args_of(a))
            }
            Some(Suffix::Call(Call::MethodCall(m))) => (Some(ident(m.name())), args_of(m.args())),
            _ => return false,
        };
        let Some(remote) = method.and_then(|m| self.registrars.get(&m).cloned()) else {
            return false;
        };
        let [name, cb, ..] = args.as_slice() else {
            return false;
        };
        let Some(action) = string_literal(name) else {
            return false;
        };
        self.pending.push(Pending {
            line,
            cb: callback_of(cb),
            layout: ParamLayout::PlayerFirst,
            surface: None,
            action: Some(format!("{remote}:{action}")),
        });
        true
    }
}

/// A function value: a literal or a name (`fn`, `Module.fn`).
fn function_value(e: &Expression) -> Option<PendingCallback<'_>> {
    match strip(e) {
        Expression::Function(f) => Some(PendingCallback::Body(f.body())),
        other => path_of(other).map(PendingCallback::Named),
    }
}

/// `Net.remote("Intent")`, `Remotes.get("Buy")`: a lookup by one literal name.
fn named_lookup(e: &Expression) -> Option<String> {
    let Expression::FunctionCall(call) = strip(e) else {
        return None;
    };
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let (text, args) = split_call(call.prefix(), &suffixes)?;
    if text == "require" {
        return None;
    }
    match args.as_slice() {
        [arg] => string_literal(arg),
        _ => None,
    }
}

/// The table a handler dispatches on: `T[action](player, payload)`, or
/// `local fn = T[action]` then `fn(...)`, `task.spawn(fn, ...)` or `pcall(fn, ...)`,
/// where `action` is one of the handler's client parameters.
fn dispatch_table(block: &Block, client: &[String]) -> Option<String> {
    fn keyed(e: &Expression, client: &[String]) -> Option<String> {
        let Expression::Var(Var::Expression(ve)) = strip(e) else {
            return None;
        };
        let suffixes: Vec<&Suffix> = ve.suffixes().collect();
        let (last, rest) = suffixes.split_last()?;
        let Suffix::Index(Index::Brackets { expression, .. }) = last else {
            return None;
        };
        let Expression::Var(Var::Name(k)) = strip(expression) else {
            return None;
        };
        if !client.contains(&ident(k)) {
            return None;
        }
        callee_text(ve.prefix(), rest)
    }
    fn calls_in(
        block: &Block,
        client: &[String],
        bound: &mut HashMap<String, String>,
    ) -> Option<String> {
        for stmt in block.stmts() {
            match stmt {
                Stmt::LocalAssignment(la) => {
                    for (name, e) in la.names().iter().zip(la.expressions().iter()) {
                        if let Some(t) = keyed(e, client) {
                            bound.insert(ident(name), t);
                        }
                    }
                }
                Stmt::FunctionCall(call) => {
                    if let Some(t) = dispatch_call(call, client, bound) {
                        return Some(t);
                    }
                }
                Stmt::If(i) => {
                    let blocks = std::iter::once(i.block())
                        .chain(i.else_if().into_iter().flatten().map(|e| e.block()))
                        .chain(i.else_block());
                    for b in blocks {
                        if let Some(t) = calls_in(b, client, bound) {
                            return Some(t);
                        }
                    }
                }
                Stmt::Do(d) => {
                    if let Some(t) = calls_in(d.block(), client, bound) {
                        return Some(t);
                    }
                }
                _ => {}
            }
        }
        None
    }
    fn dispatch_call(
        call: &ast::FunctionCall,
        client: &[String],
        bound: &HashMap<String, String>,
    ) -> Option<String> {
        let suffixes: Vec<&Suffix> = call.suffixes().collect();
        let Some(Suffix::Call(Call::AnonymousCall(a))) = suffixes.last() else {
            return None;
        };
        let head = &suffixes[..suffixes.len() - 1];
        // `fn(...)`
        if let (Prefix::Name(n), []) = (call.prefix(), head) {
            if let Some(t) = bound.get(&ident(n)) {
                return Some(t.clone());
            }
        }
        // `T[action](...)`
        if let Some((Suffix::Index(Index::Brackets { expression, .. }), rest)) = head.split_last() {
            if let Expression::Var(Var::Name(k)) = strip(expression) {
                if client.contains(&ident(k)) {
                    return callee_text(call.prefix(), rest);
                }
            }
        }
        // `task.spawn(fn, ...)`, `pcall(fn, ...)`
        args_of(a).first().and_then(|first| match strip(first) {
            Expression::Var(Var::Name(n)) => bound.get(&ident(n)).cloned(),
            other => keyed(other, client),
        })
    }
    calls_in(block, client, &mut HashMap::new())
}

/// Whether `f` stores one parameter into `table` keyed by another:
/// `function M.onIntent(action, fn) handlers[action] = fn end`.
fn stores_param_into(f: &FunctionBody, table: &str) -> bool {
    let params: Vec<String> = f
        .parameters()
        .iter()
        .filter_map(|p| match p {
            Parameter::Name(n) => Some(ident(n)),
            _ => None,
        })
        .collect();
    f.block().stmts().any(|stmt| {
        let Stmt::Assignment(a) = stmt else {
            return false;
        };
        a.variables().iter().zip(a.expressions().iter()).any(|(v, e)| {
            let Var::Expression(ve) = v else {
                return false;
            };
            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
            let Some((Suffix::Index(Index::Brackets { expression, .. }), rest)) =
                suffixes.split_last()
            else {
                return false;
            };
            let is_param = |e: &Expression| {
                matches!(strip(e), Expression::Var(Var::Name(n)) if params.contains(&ident(n)))
            };
            callee_text(ve.prefix(), rest).as_deref() == Some(table)
                && is_param(expression)
                && is_param(e)
        })
    })
}

impl<'a> ScriptIndex<'a> {
    /// Records `Spend:Fire(...)`, `Spend:Invoke(...)` and `_G.Spend(...)`.
    fn note_cross_script_call(&mut self, prefix: &Prefix, suffixes: &[&Suffix]) {
        for (i, s) in suffixes.iter().enumerate() {
            let key = match s {
                Suffix::Call(Call::MethodCall(m))
                    if matches!(ident(m.name()).as_str(), "Fire" | "Invoke") =>
                {
                    callee_text(prefix, &suffixes[..i])
                        .and_then(|t| text_instance_path(&t, &self.instances, &self.script_path))
                }
                Suffix::Call(Call::AnonymousCall(_)) => {
                    callee_text(prefix, &suffixes[..i]).filter(|t| is_global_function(t))
                }
                _ => None,
            };
            if let Some(key) = key {
                if !self.cross_script_keys.contains(&key) {
                    self.cross_script_keys.push(key);
                }
            }
        }
    }
}

fn var_ends_with(v: &Var, name: &str) -> bool {
    match v {
        Var::Expression(ve) => ve.suffixes().last().is_some_and(
            |s| matches!(s, Suffix::Index(Index::Dot { name: n, .. }) if ident(n) == name),
        ),
        _ => false,
    }
}

/// Roblox path of the instance `e` names: `game:GetService("ServerStorage").Modules`,
/// `RS:WaitForChild("Shop")`, `script.Parent.Config`.
pub(crate) fn instance_path(
    e: &Expression,
    instances: &HashMap<String, String>,
    script_path: &str,
) -> Option<String> {
    let base = |name: &str| -> Option<Vec<String>> {
        let path = match name {
            "game" => "",
            "workspace" => "Workspace",
            "script" => script_path,
            other => instances.get(other)?,
        };
        if name == "script" && path.is_empty() {
            return None;
        }
        Some(
            path.split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        )
    };
    let (prefix, suffixes): (&Prefix, Vec<&Suffix>) = match strip(e) {
        Expression::Var(Var::Name(n)) => {
            let segs = base(&ident(n))?;
            return (!segs.is_empty()).then(|| segs.join("/"));
        }
        Expression::Var(Var::Expression(ve)) => (ve.prefix(), ve.suffixes().collect()),
        Expression::FunctionCall(c) => (c.prefix(), c.suffixes().collect()),
        _ => return None,
    };
    let Prefix::Name(n) = prefix else {
        return None;
    };
    let mut segs = base(&ident(n))?;
    for s in suffixes {
        let child = match s {
            Suffix::Index(Index::Dot { name, .. }) => ident(name),
            Suffix::Index(Index::Brackets { expression, .. }) => string_literal(expression)?,
            Suffix::Call(Call::MethodCall(m)) => {
                let args = args_of(m.args());
                let [arg] = args.as_slice() else {
                    return None;
                };
                let name = string_literal(arg)?;
                match ident(m.name()).as_str() {
                    "GetService" if segs.is_empty() => name,
                    "WaitForChild" | "FindFirstChild" => name,
                    _ => return None,
                }
            }
            _ => return None,
        };
        if child == "Parent" {
            segs.pop()?;
        } else {
            segs.push(child);
        }
    }
    (!segs.is_empty()).then(|| segs.join("/"))
}

/// Roblox path of the ModuleScript in `require(<instance>)`.
fn required_path(
    e: &Expression,
    instances: &HashMap<String, String>,
    script_path: &str,
) -> Option<String> {
    let Expression::FunctionCall(call) = strip(e) else {
        return None;
    };
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let (text, args) = split_call(call.prefix(), &suffixes)?;
    if text != "require" || args.len() != 1 {
        return None;
    }
    instance_path(args[0], instances, script_path)
}

fn callback_of(e: &Expression) -> PendingCallback<'_> {
    match strip(e) {
        Expression::Function(f) => PendingCallback::Body(f.body()),
        other => match path_of(other) {
            Some(p) => PendingCallback::Named(p),
            None => PendingCallback::Unknown,
        },
    }
}

// ---------------------------------------------------------------------------
// Taint state
// ---------------------------------------------------------------------------

/// How a root (handler parameter) reaches a value.
#[derive(Debug, Clone, Copy)]
struct Flow {
    /// Reached only through operations that preserve the client's value (arithmetic,
    /// field reads, concatenation, known constructors). Results of unknown functions
    /// are not transparent: their value is usually computed server-side.
    transparent: bool,
    /// Reached only through `+`, `-`, `*`, unary minus, `math.floor`/`ceil`/`round`/
    /// `abs`, or as the left operand of `/`, `//` and `%`. Every one of these turns a
    /// NaN operand into NaN and keeps an infinite operand infinite (or NaN), so a value
    /// derived this way that is proven non-NaN (and bounded) proves the same of the
    /// root: a guard on `cost = price * qty` counts for `qty`.
    relational: bool,
    /// Reached only through multiplication by values that are not the client's and
    /// as the left operand of `/` and `//` (and `math.floor`/`ceil`/`round`): the
    /// value keeps the root's sign when server prices and rates are positive, so a
    /// lower bound proven on `cost = price * qty` also bounds `qty` from below.
    scaled: bool,
    guards: G,
}

type Roots = BTreeMap<String, Flow>;

fn join(into: &mut Roots, from: Roots) {
    for (r, f) in from {
        into.entry(r)
            .and_modify(|e| {
                e.transparent |= f.transparent;
                e.relational &= f.relational;
                e.scaled &= f.scaled;
                e.guards &= f.guards;
            })
            .or_insert(f);
    }
}

fn with_guards(mut roots: Roots, add: G) -> Roots {
    for f in roots.values_mut() {
        f.guards |= add;
    }
    roots
}

fn opaque(mut roots: Roots) -> Roots {
    for f in roots.values_mut() {
        f.transparent = false;
        f.relational = false;
        f.scaled = false;
    }
    roots
}

fn fresh(mut roots: Roots) -> Roots {
    for f in roots.values_mut() {
        f.guards = G::empty();
        f.relational = false;
        f.scaled = false;
    }
    roots
}

/// Like `fresh`, but an escaped pattern stays escaped (`safe:lower()`).
fn keep_escaped(mut roots: Roots) -> Roots {
    for f in roots.values_mut() {
        f.guards &= G::ESCAPED;
        f.relational = false;
        f.scaled = false;
    }
    roots
}

/// The value no longer determines whether its roots are NaN or infinite.
fn non_relational(mut roots: Roots) -> Roots {
    for f in roots.values_mut() {
        f.relational = false;
        f.scaled = false;
    }
    roots
}

/// The value no longer has its roots' sign (`qty + 100`, `-qty`).
fn unscaled(mut roots: Roots) -> Roots {
    for f in roots.values_mut() {
        f.scaled = false;
    }
    roots
}

/// Guards that carry over from a value derived relationally (see [`Flow::relational`])
/// to the roots it came from.
fn relational_transfer(derived: G) -> G {
    let mut out = G::empty();
    if derived.contains(G::NAN) {
        out |= G::NAN;
        // Finite on both sides: an infinite root yields an infinite (or NaN) result.
        if derived.contains(G::LOWER) && derived.intersects(G::UPPER | G::INF) {
            out |= G::INF;
        }
    }
    out
}

#[derive(Debug, Clone)]
struct VarState {
    roots: Roots,
    own: G,
    /// Guards proven on the X, Y and Z components separately.
    comps: [G; 3],
}

impl VarState {
    fn guards(&self) -> G {
        self.own | (self.comps[0] & self.comps[1] & self.comps[2])
    }
}

#[derive(Debug, Clone, Default)]
struct State {
    vars: HashMap<String, VarState>,
    /// `local item = Catalog[key]`: `item` is truthy only when `key` is in `Catalog`.
    lookups: HashMap<String, String>,
}

impl State {
    fn lookup(&self, path: &str) -> Roots {
        if let Some(v) = self.vars.get(path) {
            let mut out = Roots::new();
            for (r, f) in &v.roots {
                let root_now = if r != path {
                    self.vars.get(r).map(VarState::guards).unwrap_or(G::empty())
                } else {
                    G::empty()
                };
                out.insert(
                    r.clone(),
                    Flow {
                        transparent: f.transparent,
                        relational: f.relational,
                        scaled: f.scaled,
                        guards: f.guards | v.guards() | root_now,
                    },
                );
            }
            return out;
        }
        // A field of a tainted table is client data too, with no guards of its own.
        // Fields of a handler parameter become roots of their own (`data.qty`), so
        // findings name the exact value and guards are never generated for the table.
        let mut prefix = path;
        while let Some(pos) = prefix.rfind('.') {
            prefix = &prefix[..pos];
            if let Some(v) = self.vars.get(prefix) {
                let is_param = v.roots.len() == 1 && v.roots.contains_key(prefix);
                if is_param {
                    let mut roots = Roots::new();
                    roots.insert(
                        path.to_string(),
                        Flow {
                            transparent: true,
                            relational: true,
                            scaled: true,
                            guards: G::empty(),
                        },
                    );
                    return roots;
                }
                return fresh(self.lookup(prefix));
            }
        }
        Roots::new()
    }

    fn assign(&mut self, path: &str, roots: Roots) {
        let child = format!("{path}.");
        self.vars.retain(|k, _| !k.starts_with(&child));
        if roots.is_empty() {
            self.vars.remove(path);
        } else {
            self.vars.insert(
                path.to_string(),
                VarState {
                    roots,
                    own: G::empty(),
                    comps: [G::empty(); 3],
                },
            );
        }
    }

    fn apply(&mut self, fact: &Fact) {
        if !self.vars.contains_key(&fact.path) {
            let roots = self.lookup(&fact.path);
            if roots.is_empty() {
                return;
            }
            self.vars.insert(
                fact.path.clone(),
                VarState {
                    roots: fresh(roots),
                    own: G::empty(),
                    comps: [G::empty(); 3],
                },
            );
        }
        let v = self.vars.get_mut(&fact.path).expect("inserted above");
        match fact.comp {
            Some(c) => v.comps[c] |= fact.bits,
            None => v.own |= fact.bits,
        }
    }

    /// Carries guards proven on relationally derived values (see [`Flow::relational`])
    /// over to the roots they came from.
    fn propagate(&mut self, paths: &[&str]) {
        let mut pending = Vec::new();
        for p in paths {
            let Some(v) = self.vars.get(*p) else {
                continue;
            };
            let bits = relational_transfer(v.guards());
            if bits.is_empty() {
                continue;
            }
            let lower = v.guards() & G::LOWER;
            for (r, f) in &v.roots {
                if f.relational && r != p {
                    pending.push(Fact {
                        path: r.clone(),
                        comp: None,
                        bits: if f.scaled { bits | lower } else { bits },
                    });
                }
            }
        }
        for f in &pending {
            self.apply(f);
        }
    }

    /// State after control flow from several paths meets.
    fn merge(states: Vec<State>) -> State {
        let mut iter = states.into_iter();
        let Some(mut acc) = iter.next() else {
            return State::default();
        };
        for s in iter {
            acc.lookups.retain(|k, v| s.lookups.get(k) == Some(v));
            for (k, v) in s.vars {
                match acc.vars.get_mut(&k) {
                    Some(a) => {
                        join(&mut a.roots, v.roots);
                        a.own &= v.own;
                        for i in 0..3 {
                            a.comps[i] &= v.comps[i];
                        }
                    }
                    None => {
                        acc.vars.insert(k, v);
                    }
                }
            }
        }
        acc
    }
}

#[derive(Debug, Clone)]
struct Fact {
    path: String,
    comp: Option<usize>,
    bits: G,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Cmp {
    fn of(op: &BinOp) -> Option<Cmp> {
        Some(match op {
            BinOp::TwoEqual(_) => Cmp::Eq,
            BinOp::TildeEqual(_) => Cmp::Ne,
            BinOp::LessThan(_) => Cmp::Lt,
            BinOp::LessThanEqual(_) => Cmp::Le,
            BinOp::GreaterThan(_) => Cmp::Gt,
            BinOp::GreaterThanEqual(_) => Cmp::Ge,
            _ => return None,
        })
    }
    fn flip(self) -> Cmp {
        match self {
            Cmp::Lt => Cmp::Gt,
            Cmp::Le => Cmp::Ge,
            Cmp::Gt => Cmp::Lt,
            Cmp::Ge => Cmp::Le,
            c => c,
        }
    }
    fn negate(self) -> Cmp {
        match self {
            Cmp::Eq => Cmp::Ne,
            Cmp::Ne => Cmp::Eq,
            Cmp::Lt => Cmp::Ge,
            Cmp::Le => Cmp::Gt,
            Cmp::Gt => Cmp::Le,
            Cmp::Ge => Cmp::Lt,
        }
    }
}

/// The value a guard constrains: `x`, `x.Y` (component), `x.Magnitude`, `math.abs(x)`,
/// `(x - origin).Magnitude`.
struct Subject {
    path: String,
    comp: Option<usize>,
    abs: bool,
}

fn subject(e: &Expression) -> Option<Subject> {
    let e = strip(e);
    if let Some(p) = path_of(e) {
        let (base, last) = match p.rfind('.') {
            Some(pos) => (&p[..pos], &p[pos + 1..]),
            None => ("", p.as_str()),
        };
        let comp = match last {
            "X" => Some(Some(0)),
            "Y" => Some(Some(1)),
            "Z" => Some(Some(2)),
            "Magnitude" => Some(None),
            _ => None,
        };
        return Some(match comp {
            Some(comp) if !base.is_empty() => Subject {
                path: base.to_string(),
                comp,
                abs: comp.is_none(),
            },
            _ => Subject {
                path: p,
                comp: None,
                abs: false,
            },
        });
    }
    match e {
        // (x - origin).Magnitude
        Expression::Var(Var::Expression(ve)) => {
            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
            let Prefix::Expression(inner) = ve.prefix() else {
                return None;
            };
            if suffixes.len() != 1 || index_key(suffixes[0]).as_deref() != Some("Magnitude") {
                return None;
            }
            let inner = strip(inner);
            let base = match inner {
                Expression::BinaryOperator { lhs, rhs, .. } => {
                    subject(lhs).or_else(|| subject(rhs))?
                }
                other => subject(other)?,
            };
            Some(Subject {
                path: base.path,
                comp: None,
                abs: true,
            })
        }
        Expression::FunctionCall(call) => {
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            let (text, args) = split_call(call.prefix(), &suffixes)?;
            if text == "math.abs" {
                let s = subject(args.first()?)?;
                return Some(Subject { abs: true, ..s });
            }
            None
        }
        _ => None,
    }
}

/// `prefix.a.b(args)` -> (`prefix.a.b`, args) for plain (non-method) calls.
fn split_call<'a>(
    prefix: &'a Prefix,
    suffixes: &[&'a Suffix],
) -> Option<(String, Vec<&'a Expression>)> {
    let (last, rest) = suffixes.split_last()?;
    let Suffix::Call(Call::AnonymousCall(a)) = last else {
        return None;
    };
    Some((callee_text(prefix, rest)?, args_of(a)))
}

/// A check from a widely used validation library: what it proves about its argument
/// when it passes, and whether it errors (Guard) instead of returning a boolean (t).
#[derive(Clone, Copy)]
struct LibraryCheck {
    bits: G,
    errors: bool,
}

/// Recognises `t.number(x)`, `Guard.Integer(x)` and the curried forms
/// `t.numberConstrained(0, 100)(x)` / `Guard.NumberMinMax(0, 100)(x)`, and returns
/// what the check proves about `x` with the checked arguments. The bits come from
/// the libraries' source (osyrisrblx/t `lib/init.lua`, red-blox Util `Guard.luau`):
/// `t.number` and `Guard.Number` reject NaN but pass ±inf, the integer checks reject
/// NaN, inf and fractions, and the string checks prove the type but neither the
/// length nor valid UTF-8.
fn library_check<'a>(
    prefix: &'a Prefix,
    suffixes: &[&'a Suffix],
) -> Option<(LibraryCheck, Vec<&'a Expression>)> {
    let (last, rest) = suffixes.split_last()?;
    let Suffix::Call(Call::AnonymousCall(a)) = last else {
        return None;
    };
    // Direct form: `t.number(x)`.
    if let Some(text) = callee_text(prefix, rest) {
        let check = direct_library_check(&text)?;
        return Some((check, args_of(a)));
    }
    // Curried form: `t.numberMin(0)(x)`.
    let (inner, base) = rest.split_last()?;
    let Suffix::Call(Call::AnonymousCall(b)) = inner else {
        return None;
    };
    let text = callee_text(prefix, base)?;
    let check = curried_library_check(&text, &args_of(b))?;
    Some((check, args_of(a)))
}

/// `lib.name` with the library named `t` or `Guard` (however it was required), or
/// `TS.t` style paths ending in those two segments.
fn library_name(text: &str) -> Option<(&str, &str)> {
    let mut it = text.rsplit('.');
    let name = it.next()?;
    let lib = it.next()?;
    match lib {
        "t" | "Guard" => Some((lib, name)),
        _ => None,
    }
}

fn direct_library_check(text: &str) -> Option<LibraryCheck> {
    let (lib, name) = library_name(text)?;
    let num = G::TYPE_NUM | G::NAN;
    let bits = match (lib, name) {
        ("t", "number") | ("Guard", "Number") => num,
        ("t", "integer") | ("Guard", "Integer") => num | G::INF | G::INT,
        // `> 0`: +inf passes.
        ("t", "numberPositive") => num | G::LOWER,
        ("t", "numberNegative") => num | G::UPPER,
        ("t", "string") | ("Guard", "String") => G::TYPE_STR,
        _ => return None,
    };
    Some(LibraryCheck {
        bits,
        errors: lib == "Guard",
    })
}

fn curried_library_check(text: &str, bounds: &[&Expression]) -> Option<LibraryCheck> {
    let (lib, name) = library_name(text)?;
    let num = G::TYPE_NUM | G::NAN;
    let non_negative = |e: Option<&&Expression>| {
        e.and_then(|e| number_literal(e))
            .is_some_and(|n| n >= 0.0 && n.is_finite())
    };
    let finite = |e: Option<&&Expression>| {
        e.and_then(|e| number_literal(e))
            .is_some_and(|n| n.is_finite())
    };
    let mut bits = num;
    match (lib, name) {
        ("t", "numberMin" | "numberMinExclusive") | ("Guard", "NumberMin") => {
            if non_negative(bounds.first()) {
                bits |= G::LOWER;
            }
        }
        ("t", "numberMax" | "numberMaxExclusive") | ("Guard", "NumberMax") => {
            if finite(bounds.first()) {
                bits |= G::UPPER;
            }
        }
        ("t", "numberConstrained" | "numberConstrainedExclusive") | ("Guard", "NumberMinMax") => {
            if finite(bounds.first()) && finite(bounds.get(1)) {
                bits |= G::INF | G::UPPER;
                if non_negative(bounds.first()) {
                    bits |= G::LOWER;
                }
            }
        }
        _ => return None,
    }
    Some(LibraryCheck {
        bits,
        errors: lib == "Guard",
    })
}

/// Recognises `typeof(e)`/`type(e)`, `math.floor(e)`, `#e`, `utf8.len(e)`, ... and
/// returns (function, argument).
fn unary_call(e: &Expression) -> Option<(String, &Expression)> {
    match strip(e) {
        Expression::UnaryOperator {
            unop: UnOp::Hash(_),
            expression,
        } => Some(("#".to_string(), expression)),
        Expression::FunctionCall(call) => {
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            let (text, args) = split_call(call.prefix(), &suffixes)?;
            Some((text, *args.first()?))
        }
        _ => None,
    }
}

/// A `gsub` replacement that puts a `%` before each match (`"%%%0"`, `"%%%1"`)
/// escapes the pattern magic characters it matched.
fn escapes_pattern(repl: Option<&&Expression>) -> bool {
    repl.and_then(|r| string_literal(r))
        .is_some_and(|r| r.starts_with("%%%"))
}

/// Whether the function `name` calls itself and has no depth counter: a parameter
/// passed on as `depth + 1` (or `- 1`) and compared somewhere in the body.
fn recursive_without_limit(name: &str, body: &FunctionBody) -> bool {
    let callee = last_segment(name);
    let text = body.block().to_string();
    let calls_itself = text.match_indices(&format!("{callee}(")).any(|(i, _)| {
        text[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    });
    if !calls_itself {
        return false;
    }
    let compact: String = text.split_whitespace().collect();
    let limited = body.parameters().iter().any(|p| {
        let Parameter::Name(n) = p else { return false };
        let p = ident(n);
        let counted = ["+", "-"]
            .iter()
            .any(|op| compact.contains(&format!("{p}{op}1")));
        let compared = [">", "<", ">=", "<="].iter().any(|op| {
            compact.contains(&format!("{p}{op}")) || compact.contains(&format!("{op}{p}"))
        });
        counted && compared
    });
    !limited
}

/// The key of a lookup `Table[key]` whose key is a plain path (`Catalog[itemName]`).
fn lookup_key(e: &Expression) -> Option<String> {
    let Expression::Var(Var::Expression(ve)) = strip(e) else {
        return None;
    };
    match ve.suffixes().last()? {
        Suffix::Index(Index::Brackets { expression, .. }) => string_literal(expression)
            .is_none()
            .then(|| path_of(expression))?,
        _ => None,
    }
}

fn type_bits(type_name: &str) -> G {
    match type_name {
        "number" => G::TYPE_NUM,
        "string" => G::TYPE_STR,
        "Vector3" | "Vector2" | "CFrame" | "vector" => G::TYPE_VEC,
        "boolean" => G::TYPE_BOOL,
        _ => G::empty(),
    }
}

// ---------------------------------------------------------------------------
// Handler analysis
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    Economy,
    DataStore,
    Buffer,
    Transform,
    /// Pattern argument of `string.find`/`match`/`gmatch`/`gsub`.
    Pattern,
    /// Size of `string.rep`, `table.create`, `buffer.create`, or a numeric `for` limit.
    Allocation,
    /// A table key inside saved data (`profile.Data.Inventory[key] = ...`).
    SaveKey,
    /// An argument of a recursive function with no depth limit (`deepCopy(t)`).
    Recursion,
    /// Amount of `Humanoid:TakeDamage(x)` or of a `.Health` assignment.
    DamageAmount,
    /// The Humanoid (or what it was found from) that takes the damage.
    DamageVictim,
    /// Receiver of `:Destroy()`, `:Kick()`, ... or the object of a `.Parent =` write.
    InstanceAction,
    /// Argument of `require`, `InsertService:LoadAsset`, `loadstring`, `GetObjects`.
    CodeLoad,
    /// Argument of `RemoteEvent:FireAllClients`.
    Relay,
    /// Key of a DataStore or MemoryStore call not tied to the sender's UserId.
    StoreKey,
    /// Text other players see: `FireAllClients` arguments, `MessagingService`
    /// messages, a `.Text` write.
    Display,
    /// URL of `HttpService:GetAsync`/`PostAsync`/`RequestAsync`.
    HttpUrl,
}

struct SinkEvent {
    kind: SinkKind,
    top_line: usize,
    stmt_line: usize,
    roots: Roots,
}

struct Analyzer<'a, 's> {
    program: &'s Program<'a>,
    /// The script whose code is being walked (0: the analyzed script, others: modules).
    unit: usize,
    sanitizers: &'s [String],
    hints: HashMap<String, u8>,
    events: Vec<SinkEvent>,
    /// (root, line) of top-level `if` statements whose condition mentions the root.
    guard_lines: Vec<(String, usize)>,
    top_line: usize,
    stmt_line: usize,
    call_depth: usize,
    call_stack: Vec<*const FunctionBody>,
    /// One entry per function being walked: whether its `return` values are persisted
    /// (the transform function of `UpdateAsync`).
    return_sinks: Vec<bool>,
    budget: usize,
    /// Paths a condition in this handler checks the location of (`x:IsDescendantOf`,
    /// `x.Parent == folder`, a distance or raycast check, `x == other`). A client
    /// Instance under such a path is not an unverified one. Flow-insensitive.
    located: Vec<String>,
    /// A condition in this handler checks the sender's permission (an admin, group or
    /// allow-list check).
    authorized: bool,
}

impl<'a, 's> Analyzer<'a, 's> {
    fn new(program: &'s Program<'a>, sanitizers: &'s [String]) -> Self {
        Analyzer {
            program,
            unit: 0,
            sanitizers,
            hints: HashMap::new(),
            events: Vec::new(),
            guard_lines: Vec::new(),
            top_line: 0,
            stmt_line: 0,
            call_depth: 0,
            call_stack: Vec::new(),
            return_sinks: Vec::new(),
            budget: STATEMENT_BUDGET,
            located: Vec::new(),
            authorized: false,
        }
    }

    fn exhausted(&self) -> bool {
        self.budget == 0
    }

    fn resolve(&self, text: &str) -> Option<(usize, &'a FunctionBody)> {
        self.program.resolve(self.unit, text)
    }

    /// Follows a call into `body`. A function from another script reached through a
    /// name that reads like an economy call (`Shop.Purchase`) still counts as an
    /// economy sink when its body reaches none on this path.
    fn follow(
        &mut self,
        name: &str,
        unit: usize,
        body: &'a FunctionBody,
        vals: &[Roots],
        st: &mut State,
    ) {
        if recursive_without_limit(name, body) {
            for v in vals {
                self.sink(SinkKind::Recursion, v.clone());
            }
        }
        let before = self.events.len();
        self.callee(body, unit, vals.to_vec(), st, false);
        let reached = self.events[before..]
            .iter()
            .any(|e| e.kind == SinkKind::Economy);
        if unit != self.unit && !reached && is_economy_call(last_segment(name)) {
            self.sink(SinkKind::Economy, joined(vals.to_vec()));
        }
    }

    fn run_handler(&mut self, site: &HandlerSite<'a>, body: &'a FunctionBody) -> Vec<AstFinding> {
        let mut params: Vec<(String, Option<String>)> = body
            .parameters()
            .iter()
            .zip(body.type_specifiers())
            .map(|(p, t)| match p {
                Parameter::Name(n) => (
                    ident(n),
                    t.map(|t| t.type_info().to_string().trim().to_string()),
                ),
                _ => (String::new(), None),
            })
            .collect();
        match site.layout {
            ParamLayout::PlayerFirst => {
                if !params.is_empty() {
                    params.remove(0);
                }
            }
            ParamLayout::PlayerLast => {
                params.pop();
            }
            ParamLayout::NoClientParams | ParamLayout::InstanceEvent => params.clear(),
        }

        let mut state = State::default();
        let mut roots_in_order = Vec::new();
        for (name, ty) in params {
            if name.is_empty() {
                continue;
            }
            let mut hint = name_hint(&name);
            match ty.as_deref() {
                Some("number") => hint |= NUMERIC,
                Some("string") => hint |= STRING,
                _ => {}
            }
            *self.hints.entry(name.clone()).or_default() |= hint;
            let mut roots = Roots::new();
            roots.insert(
                name.clone(),
                Flow {
                    transparent: true,
                    relational: true,
                    scaled: true,
                    guards: G::empty(),
                },
            );
            state.assign(&name, roots);
            roots_in_order.push(name);
        }
        if roots_in_order.is_empty() {
            return Vec::new();
        }
        self.call_stack.push(body as *const _);
        self.return_sinks.push(false);
        self.block(body.block(), &mut state, true);
        self.return_sinks.pop();
        self.call_stack.pop();
        self.findings(&roots_in_order)
    }

    fn findings(&self, params: &[String]) -> Vec<AstFinding> {
        // Parameters first, then parameter fields in the order they reached a sink.
        let mut roots_in_order: Vec<&String> = params.iter().collect();
        for ev in &self.events {
            for r in ev.roots.keys() {
                if !roots_in_order.contains(&r) {
                    roots_in_order.push(r);
                }
            }
        }
        let mut out: Vec<AstFinding> = Vec::new();
        for root in roots_in_order {
            let field = root.rsplit('.').next().unwrap_or(root);
            let hint = self.hints.get(root).copied().unwrap_or(0) | name_hint(field);
            for rule in [
                AstRule::Economy,
                AstRule::Utf8DataStore,
                AstRule::BufferRead,
                AstRule::Transform,
                AstRule::Pattern,
                AstRule::Allocation,
                AstRule::SaveValue,
                AstRule::Damage,
                AstRule::ClientInstance,
                AstRule::CodeLoad,
                AstRule::Relay,
                AstRule::StoreKey,
                AstRule::UnfilteredText,
                AstRule::HttpUrl,
            ] {
                // A saved currency value is ARB-001's, and a saved string ARB-002's.
                if rule == AstRule::SaveValue
                    && out
                        .iter()
                        .any(|f| &f.target == root && f.rule == AstRule::Economy)
                {
                    continue;
                }
                let mut first: Option<&SinkEvent> = None;
                let mut labels: Vec<&'static str> = Vec::new();
                for ev in &self.events {
                    let Some(flow) = ev.roots.get(root) else {
                        continue;
                    };
                    // An Instance found from a client value (`folder:FindFirstChild(name)`)
                    // is still one the client chose.
                    let instance_sink =
                        matches!(ev.kind, SinkKind::DamageVictim | SinkKind::InstanceAction);
                    if !flow.transparent && !instance_sink {
                        continue;
                    }
                    let g = flow.guards;
                    let missing: Vec<&'static str> = match (rule, ev.kind) {
                        (AstRule::Economy, SinkKind::Economy) if hint & NUMERIC != 0 => {
                            // A currency sink needs a number that is not NaN, not
                            // negative and not infinite: `qty = -1e6` refunds through
                            // `Coins -= 10 * qty`, and `math.huge` passes `qty < 1`.
                            // An upper bound (a cap, or the server's balance in
                            // `Coins < cost`) excludes +inf as well as `INF` does.
                            if g.contains(G::TYPE_NUM | G::NAN | G::LOWER)
                                && g.intersects(G::INF | G::UPPER)
                            {
                                continue;
                            }
                            let mut m = Vec::new();
                            if !g.contains(G::TYPE_NUM) {
                                m.push("UNTRUSTED_TYPE");
                            }
                            if !g.contains(G::NAN) {
                                m.push("MAY_BE_NAN");
                            }
                            if !g.intersects(G::INF | G::UPPER) {
                                m.push("MAY_BE_INF");
                            }
                            if !g.contains(G::LOWER) {
                                m.push("MAY_BE_NEGATIVE");
                            }
                            if !g.contains(G::INT) {
                                m.push("MAY_BE_FRACTIONAL");
                            }
                            m
                        }
                        (AstRule::Utf8DataStore, SinkKind::DataStore)
                            if hint & STRING != 0 || g.contains(G::TYPE_STR) =>
                        {
                            if g.contains(G::UTF8) {
                                continue;
                            }
                            let mut m = vec!["INVALID_UTF8"];
                            if !g.contains(G::LEN) {
                                m.push("UNBOUNDED_LEN");
                            }
                            m
                        }
                        // Save poisoning: a value DataStores refuse (an Instance, a table
                        // with NaN or nil keys, an over-deep table) makes the next save
                        // fail, and the older save wins: trade an item away, then rejoin
                        // with it. NaN or inf in a saved number stays in the data for good.
                        (AstRule::SaveValue, SinkKind::DataStore)
                            if hint & STRING == 0
                                && !g.intersects(G::TYPE_STR | G::TYPE_VEC | G::TYPE_BOOL) =>
                        {
                            if !g.contains(G::TYPE_NUM) {
                                vec!["UNTRUSTED_TYPE"]
                            } else {
                                let mut m = Vec::new();
                                if !g.contains(G::NAN) {
                                    m.push("MAY_BE_NAN");
                                }
                                if !g.intersects(G::INF | G::UPPER) {
                                    m.push("MAY_BE_INF");
                                }
                                if m.is_empty() {
                                    continue;
                                }
                                m
                            }
                        }
                        // A NaN key, or a key that is not valid UTF-8, cannot be saved
                        // ("Table indices cannot be NaN or nil"), and a client that can
                        // pick any key can grow the data past the DataStore size limit.
                        // A key found in a server table is one of a fixed set.
                        (AstRule::SaveValue, SinkKind::SaveKey) => {
                            if g.contains(G::KNOWN) {
                                continue;
                            }
                            let mut m = Vec::new();
                            if !(g.contains(G::TYPE_STR | G::UTF8)
                                || g.contains(G::TYPE_NUM | G::NAN))
                            {
                                m.push("UNTRUSTED_KEY");
                            }
                            m.push("UNBOUNDED_KEYS");
                            m
                        }
                        (AstRule::BufferRead, SinkKind::Buffer) => {
                            if g.contains(G::BUFLEN) {
                                continue;
                            }
                            vec!["UNBOUNDED_BUFFER"]
                        }
                        // Luau patterns backtrack: `string.rep(".-", 8) .. "Z"` (17
                        // characters) takes over 30 seconds on a short subject, so a
                        // length cap does not help. Only `plain = true` (find) or
                        // escaping the magic characters does.
                        (AstRule::Pattern, SinkKind::Pattern) => {
                            if g.intersects(G::ESCAPED | G::TYPE_NUM) {
                                continue;
                            }
                            vec!["UNESCAPED_PATTERN"]
                        }
                        // A client table nested hundreds of levels deep makes every
                        // walk over it slow; a depth parameter bounds it.
                        (AstRule::Allocation, SinkKind::Recursion)
                            if hint & (NUMERIC | STRING) == 0
                                && !g.intersects(
                                    G::TYPE_NUM | G::TYPE_STR | G::TYPE_BOOL | G::TYPE_VEC,
                                ) =>
                        {
                            vec!["UNBOUNDED_DEPTH"]
                        }
                        (AstRule::Allocation, SinkKind::Allocation) => {
                            if g.contains(G::UPPER) {
                                continue;
                            }
                            vec!["UNBOUNDED_SIZE"]
                        }
                        // Clamping does not help: the client always sends the most
                        // damage the clamp allows. A value looked up in a server table
                        // (`Weapons[name].Damage`) never reaches here as client data.
                        (AstRule::Damage, SinkKind::DamageAmount) if flow.transparent => {
                            vec!["CLIENT_AUTHORITATIVE_DAMAGE"]
                        }
                        // A truthy `FindFirstChild` result is not a check, so only a
                        // location check counts here (see `record_checks`).
                        (AstRule::Damage, SinkKind::DamageVictim) => {
                            if self.is_located(root) {
                                continue;
                            }
                            vec!["CLIENT_CHOSEN_TARGET"]
                        }
                        (AstRule::ClientInstance, SinkKind::InstanceAction) => {
                            if self.authorized || self.is_located(root) {
                                continue;
                            }
                            vec!["UNVERIFIED_INSTANCE"]
                        }
                        (AstRule::CodeLoad, SinkKind::CodeLoad) => {
                            if g.contains(G::KNOWN) {
                                continue;
                            }
                            vec!["UNTRUSTED_CODE_EXEC"]
                        }
                        // A key from a fixed server set (`table.find(SLOTS, slot)`,
                        // `Catalog[id]`) or a number cannot reach another player's data.
                        (AstRule::StoreKey, SinkKind::StoreKey) => {
                            if g.intersects(G::KNOWN | G::TYPE_NUM) {
                                continue;
                            }
                            vec!["CLIENT_CHOSEN_KEY"]
                        }
                        // Roblox removes experiences that show unfiltered user text.
                        // A filtered string comes out of `FilterStringAsync` as a
                        // result object, which is no longer client data here.
                        (AstRule::UnfilteredText, SinkKind::Display)
                            if hint & STRING != 0 || g.contains(G::TYPE_STR) =>
                        {
                            if g.contains(G::KNOWN) {
                                continue;
                            }
                            vec!["UNFILTERED_TEXT"]
                        }
                        (AstRule::HttpUrl, SinkKind::HttpUrl) => {
                            if g.contains(G::KNOWN) {
                                continue;
                            }
                            vec!["CLIENT_CHOSEN_URL"]
                        }
                        (AstRule::Relay, SinkKind::Relay) => {
                            if g.intersects(
                                G::TYPE_NUM | G::TYPE_STR | G::TYPE_BOOL | G::TYPE_VEC | G::KNOWN,
                            ) {
                                continue;
                            }
                            vec!["UNVALIDATED_RELAY"]
                        }
                        (AstRule::Transform, SinkKind::Transform) => {
                            let mut m = Vec::new();
                            if !g.contains(G::NAN) {
                                m.push("MAY_BE_NAN");
                            }
                            if !g.intersects(G::INF | G::UPPER) {
                                m.push("MAY_BE_INF");
                            }
                            if m.is_empty() {
                                continue;
                            }
                            m
                        }
                        _ => continue,
                    };
                    first.get_or_insert(ev);
                    for l in missing {
                        if !labels.contains(&l) {
                            labels.push(l);
                        }
                    }
                }
                let Some(ev) = first else { continue };
                let line = match rule {
                    // Insert the full guard before the first top-level statement that
                    // inspects the value (the incomplete guard) or leads to the sink.
                    AstRule::Economy => self
                        .guard_lines
                        .iter()
                        .filter(|(r, _)| r == root)
                        .map(|(_, l)| *l)
                        .chain(std::iter::once(ev.top_line))
                        .min()
                        .unwrap_or(ev.top_line),
                    _ => ev.stmt_line,
                };
                const ORDER: [&str; 21] = [
                    "UNTRUSTED_TYPE",
                    "MAY_BE_NAN",
                    "MAY_BE_INF",
                    "MAY_BE_NEGATIVE",
                    "MAY_BE_FRACTIONAL",
                    "INVALID_UTF8",
                    "UNBOUNDED_LEN",
                    "UNBOUNDED_BUFFER",
                    "UNESCAPED_PATTERN",
                    "UNBOUNDED_SIZE",
                    "UNBOUNDED_DEPTH",
                    "UNTRUSTED_KEY",
                    "UNBOUNDED_KEYS",
                    "CLIENT_AUTHORITATIVE_DAMAGE",
                    "CLIENT_CHOSEN_TARGET",
                    "UNVERIFIED_INSTANCE",
                    "UNTRUSTED_CODE_EXEC",
                    "UNVALIDATED_RELAY",
                    "CLIENT_CHOSEN_KEY",
                    "UNFILTERED_TEXT",
                    "CLIENT_CHOSEN_URL",
                ];
                labels.sort_by_key(|l| ORDER.iter().position(|o| o == l));
                out.push(AstFinding {
                    rule,
                    line,
                    target: root.clone(),
                    remaining_taint: labels.into_iter().map(str::to_string).collect(),
                });
            }
        }
        out
    }

    fn is_located(&self, root: &str) -> bool {
        self.located.iter().any(|l| {
            root == l
                || root
                    .strip_prefix(l.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    }

    fn hint(&mut self, roots: &Roots, bits: u8) {
        for r in roots.keys() {
            *self.hints.entry(r.clone()).or_default() |= bits;
        }
    }

    fn sink(&mut self, kind: SinkKind, roots: Roots) {
        if roots.is_empty() {
            return;
        }
        self.events.push(SinkEvent {
            kind,
            top_line: self.top_line,
            stmt_line: self.stmt_line,
            roots,
        });
    }

    // -- statements ---------------------------------------------------------

    /// Walks `block`; returns `true` when it always leaves the enclosing function
    /// (or loop iteration).
    fn block(&mut self, block: &'a Block, st: &mut State, top: bool) -> bool {
        for stmt in block.stmts() {
            if self.budget == 0 {
                return true;
            }
            self.budget -= 1;
            if self.call_depth == 0 {
                let line = line_of(stmt);
                if top {
                    self.top_line = line;
                }
                self.stmt_line = line;
            }
            if self.stmt(stmt, st, top) {
                return true;
            }
        }
        match block.last_stmt() {
            Some(LastStmt::Return(r)) => {
                if self.call_depth == 0 {
                    let line = line_of(r.token());
                    if top {
                        self.top_line = line;
                    }
                    self.stmt_line = line;
                }
                let persisted = self.return_sinks.last().copied().unwrap_or(false);
                for e in r.returns() {
                    let roots = self.eval(e, st);
                    if persisted {
                        self.sink(SinkKind::DataStore, roots);
                    }
                }
                true
            }
            Some(_) => true,
            None => false,
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt, st: &mut State, top: bool) -> bool {
        match stmt {
            Stmt::LocalAssignment(la) => {
                let exprs: Vec<&Expression> = la.expressions().iter().collect();
                let values: Vec<Roots> = exprs.iter().map(|e| self.eval(e, st)).collect();
                for (i, name) in la.names().iter().enumerate() {
                    let roots = values.get(i).cloned().unwrap_or_default();
                    let name = ident(name);
                    match exprs.get(i).and_then(|e| lookup_key(e)) {
                        Some(key) => st.lookups.insert(name.clone(), key),
                        None => st.lookups.remove(&name),
                    };
                    st.assign(&name, roots);
                }
                false
            }
            Stmt::Assignment(a) => {
                let values: Vec<Roots> = a.expressions().iter().map(|e| self.eval(e, st)).collect();
                for (i, v) in a.variables().iter().enumerate() {
                    let roots = values.get(i).cloned().unwrap_or_default();
                    // Removing a key (`= nil`) adds nothing to the saved data.
                    let removes = a
                        .expressions()
                        .iter()
                        .nth(i)
                        .is_some_and(|e| is_symbol(e, "nil"));
                    self.eval_var_prefix(v, st, !removes);
                    self.assignment_sink(v, &roots);
                    self.instance_write_sink(v, &roots, st);
                    if let Some(p) = var_path(v) {
                        st.assign(&p, roots);
                    }
                }
                false
            }
            Stmt::CompoundAssignment(c) => {
                let rhs = self.eval(c.rhs(), st);
                let is_concat = matches!(c.compound_operator(), ast::CompoundOp::TwoDotsEqual(_));
                self.hint(&rhs, if is_concat { STRING } else { NUMERIC });
                self.eval_var_prefix(c.lhs(), st, true);
                self.assignment_sink(c.lhs(), &rhs);
                self.instance_write_sink(c.lhs(), &rhs, st);
                if let Some(p) = var_path(c.lhs()) {
                    let mut roots = st.lookup(&p);
                    join(&mut roots, rhs);
                    st.assign(&p, roots);
                }
                false
            }
            Stmt::FunctionCall(call) => {
                let suffixes: Vec<&Suffix> = call.suffixes().collect();
                let is_error = matches!(call.prefix(), Prefix::Name(n) if ident(n) == "error")
                    && suffixes.len() == 1;
                self.eval_chain(call.prefix(), &suffixes, st);
                is_error
            }
            Stmt::If(i) => self.if_stmt(i, st, top),
            Stmt::Do(d) => self.block(d.block(), st, false),
            Stmt::While(w) => {
                self.eval(w.condition(), st);
                let mut body = st.clone();
                self.apply_facts(w.condition(), true, &mut body);
                self.block(w.block(), &mut body, false);
                *st = State::merge(vec![st.clone(), body]);
                false
            }
            Stmt::Repeat(r) => {
                let mut body = st.clone();
                self.block(r.block(), &mut body, false);
                self.eval(r.until(), &mut body);
                *st = State::merge(vec![st.clone(), body]);
                false
            }
            Stmt::NumericFor(f) => {
                self.eval(f.start(), st);
                let limit = self.eval(f.end(), st);
                self.sink(SinkKind::Allocation, limit);
                if let Some(step) = f.step() {
                    self.eval(step, st);
                }
                let mut body = st.clone();
                body.assign(&ident(f.index_variable()), Roots::new());
                self.block(f.block(), &mut body, false);
                *st = State::merge(vec![st.clone(), body]);
                false
            }
            Stmt::GenericFor(f) => {
                let mut roots = Roots::new();
                for e in f.expressions() {
                    join(&mut roots, self.eval(e, st));
                }
                let mut body = st.clone();
                for n in f.names() {
                    body.assign(&ident(n), fresh(roots.clone()));
                }
                self.block(f.block(), &mut body, false);
                *st = State::merge(vec![st.clone(), body]);
                false
            }
            // Nested function definitions run only when called; calls to them are
            // followed at the call site.
            _ => false,
        }
    }

    fn if_stmt(&mut self, i: &'a ast::If, st: &mut State, top: bool) -> bool {
        let mut arms: Vec<(&'a Expression, &'a Block)> = vec![(i.condition(), i.block())];
        for ei in i.else_if().into_iter().flatten() {
            arms.push((ei.condition(), ei.block()));
        }
        let mut outs = Vec::new();
        let mut previous: Vec<&'a Expression> = Vec::new();
        for (cond, block) in arms {
            self.eval(cond, st);
            if top && self.call_depth == 0 {
                // `top_line` is this `if` statement's own line here.
                for root in self.mentioned_roots(cond, st) {
                    self.guard_lines.push((root, self.top_line));
                }
            }
            let mut branch = st.clone();
            for p in &previous {
                self.apply_facts(p, false, &mut branch);
            }
            self.apply_facts(cond, true, &mut branch);
            if !self.block(block, &mut branch, false) {
                outs.push(branch);
            }
            previous.push(cond);
        }
        let mut rest = st.clone();
        for p in &previous {
            self.apply_facts(p, false, &mut rest);
        }
        match i.else_block() {
            Some(b) => {
                if !self.block(b, &mut rest, false) {
                    outs.push(rest);
                }
            }
            None => outs.push(rest),
        }
        if outs.is_empty() {
            return true;
        }
        *st = State::merge(outs);
        false
    }

    fn mentioned_roots(&self, e: &Expression, st: &State) -> Vec<String> {
        let mut paths = Vec::new();
        collect_paths(e, &mut paths);
        let mut out: Vec<String> = Vec::new();
        for p in paths {
            for r in st.lookup(&p).into_keys() {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
        out
    }

    fn assignment_sink(&mut self, target: &Var, value: &Roots) {
        if value.is_empty() {
            return;
        }
        let text = var_text(target);
        let last = last_segment(&text).to_string();
        // `leaderstats.Coins.Value`: the currency is the value object's name.
        let named = match text.rsplit('.').nth(1) {
            Some(owner) if last == "Value" => owner.to_string(),
            _ => last.clone(),
        };
        if is_currency_target(&named) {
            self.sink(SinkKind::Economy, value.clone());
        }
        if text.split('.').any(|seg| seg == "Data") {
            self.sink(SinkKind::DataStore, value.clone());
        }
        if matches!(
            last.as_str(),
            "CFrame" | "Position" | "Orientation" | "WorldPivot" | "Size"
        ) {
            self.sink(SinkKind::Transform, value.clone());
        }
    }

    /// `hum.Health = x` / `hum.Health -= x`: the amount is a damage sink and `hum` its
    /// victim. `obj.Parent = ...`, `obj.Anchored = ...`, `obj.Value = ...` on an object
    /// the client chose act on that Instance.
    fn instance_write_sink(&mut self, target: &Var, value: &Roots, st: &State) {
        let Some(path) = var_path(target) else {
            return;
        };
        let Some((owner, field)) = path.rsplit_once('.') else {
            return;
        };
        let owner_roots = st.lookup(owner);
        match field {
            "Health" => {
                if !value.is_empty() {
                    self.sink(SinkKind::DamageAmount, value.clone());
                }
                self.sink(SinkKind::DamageVictim, owner_roots);
            }
            "Parent" | "Anchored" | "Value" | "CanCollide" | "Transparency" => {
                self.sink(SinkKind::InstanceAction, owner_roots);
            }
            "Text" if !value.is_empty() => {
                self.sink(SinkKind::Display, value.clone());
            }
            _ => {}
        }
    }

    /// Records what a condition proves about client Instances and the sender: a
    /// location check (`x:IsDescendantOf(f)`, `x.Parent == f`, `x == other`,
    /// `Players:GetPlayerFromCharacter(x)`, a distance or raycast check) or a
    /// permission check (`isAdmin(player)`, `player:IsInGroup(id)`).
    fn record_checks(&mut self, cond: &Expression, st: &State) {
        let text = cond.to_string().to_ascii_lowercase();
        const PERMISSION: [&str; 12] = [
            "admin",
            "permission",
            "getrankingroup",
            "isingroup",
            "whitelist",
            "allowlist",
            "isowner",
            "creatorid",
            "privateserverownerid",
            "canedit",
            "authorized",
            "moderator",
        ];
        if PERMISSION.iter().any(|w| text.contains(w)) {
            self.authorized = true;
        }
        const HIT_CHECKS: [&str; 6] = [
            ".magnitude",
            "raycast",
            "distance",
            "getpartsinpart",
            "getpartboundsinradius",
            "fuzzyeq",
        ];
        let mut paths = Vec::new();
        if HIT_CHECKS.iter().any(|w| text.contains(w)) {
            let mut mentioned = Vec::new();
            collect_paths(cond, &mut mentioned);
            for m in mentioned {
                for r in st.lookup(&m).into_keys() {
                    paths.push(r.split('.').next().unwrap_or(&r).to_string());
                }
                paths.push(m.split('.').next().unwrap_or(&m).to_string());
            }
        }
        location_checks(cond, &mut paths);
        for p in paths {
            // A check on a local found from a client value (`local hum = target.Humanoid`)
            // covers the client roots it came from.
            let mut all = vec![p.clone()];
            all.extend(st.lookup(&p).into_keys());
            for a in all {
                if !self.located.contains(&a) {
                    self.located.push(a);
                }
            }
        }
    }

    /// Evaluates bracket keys and call arguments inside an assignment target. Keys
    /// written below a `.Data` field (`profile.Data.Inventory[itemId]`) are saved, so
    /// they are sinks.
    fn eval_var_prefix(&mut self, v: &'a Var, st: &mut State, adds_key: bool) {
        if let Var::Expression(ve) = v {
            if let Prefix::Expression(e) = ve.prefix() {
                self.eval(e, st);
            }
            let mut saved = false;
            for s in ve.suffixes() {
                match s {
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        let key = self.eval(expression, st);
                        if saved && adds_key {
                            self.sink(SinkKind::SaveKey, key);
                        }
                    }
                    Suffix::Index(Index::Dot { name, .. }) if ident(name) == "Data" => {
                        saved = true;
                    }
                    _ => {}
                }
            }
        }
    }

    // -- expressions --------------------------------------------------------

    fn eval(&mut self, e: &'a Expression, st: &mut State) -> Roots {
        match e {
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let a = self.eval(lhs, st);
                let b = self.eval(rhs, st);
                match binop {
                    BinOp::Plus(_)
                    | BinOp::Minus(_)
                    | BinOp::Star(_)
                    | BinOp::Slash(_)
                    | BinOp::DoubleSlash(_)
                    | BinOp::Percent(_)
                    | BinOp::Caret(_) => {
                        self.hint(&a, NUMERIC);
                        self.hint(&b, NUMERIC);
                        // `k / inf` and `k // inf` are finite and `NaN ^ 0` is 1, so a
                        // divisor or an exponent operand is not relational.
                        let (a, b) = match binop {
                            BinOp::Slash(_) | BinOp::DoubleSlash(_) => {
                                let a = if b.is_empty() { a } else { unscaled(a) };
                                (a, non_relational(b))
                            }
                            BinOp::Percent(_) => (unscaled(a), non_relational(b)),
                            BinOp::Caret(_) => (non_relational(a), non_relational(b)),
                            BinOp::Star(_) => {
                                let (sa, sb) = (b.is_empty(), a.is_empty());
                                (
                                    if sa { a } else { unscaled(a) },
                                    if sb { b } else { unscaled(b) },
                                )
                            }
                            _ => (unscaled(a), unscaled(b)),
                        };
                        let mut out = a;
                        join(&mut out, b);
                        out
                    }
                    BinOp::TwoDots(_) => {
                        self.hint(&a, STRING);
                        self.hint(&b, STRING);
                        let mut out = non_relational(a);
                        join(&mut out, non_relational(b));
                        out
                    }
                    BinOp::LessThan(_)
                    | BinOp::LessThanEqual(_)
                    | BinOp::GreaterThan(_)
                    | BinOp::GreaterThanEqual(_) => {
                        let numeric_other =
                            number_literal(lhs).is_some() || number_literal(rhs).is_some();
                        if numeric_other
                            || string_literal(lhs).is_none() && string_literal(rhs).is_none()
                        {
                            self.hint(&a, NUMERIC);
                            self.hint(&b, NUMERIC);
                        }
                        Roots::new()
                    }
                    BinOp::And(_) | BinOp::Or(_) => {
                        let mut out = non_relational(a);
                        join(&mut out, non_relational(b));
                        out
                    }
                    _ => Roots::new(),
                }
            }
            Expression::UnaryOperator { unop, expression } => {
                let inner = self.eval(expression, st);
                match unop {
                    UnOp::Minus(_) => {
                        self.hint(&inner, NUMERIC);
                        unscaled(inner)
                    }
                    UnOp::Hash(_) => Roots::new(),
                    _ => Roots::new(),
                }
            }
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. } => self.eval(expression, st),
            Expression::Function(f) => {
                self.nested_function(f.body(), st, false);
                Roots::new()
            }
            Expression::FunctionCall(call) => {
                let suffixes: Vec<&Suffix> = call.suffixes().collect();
                self.eval_chain(call.prefix(), &suffixes, st)
            }
            Expression::IfExpression(ie) => {
                self.eval(ie.condition(), st);
                let mut then_state = st.clone();
                self.apply_facts(ie.condition(), true, &mut then_state);
                let mut out = self.eval(ie.if_expression(), &mut then_state);
                for ei in ie.else_if_expressions().into_iter().flatten() {
                    self.eval(ei.condition(), st);
                    join(&mut out, self.eval(ei.expression(), st));
                }
                let mut else_state = st.clone();
                self.apply_facts(ie.condition(), false, &mut else_state);
                join(&mut out, self.eval(ie.else_expression(), &mut else_state));
                non_relational(out)
            }
            Expression::InterpolatedString(s) => {
                let mut out = Roots::new();
                for e in s.expressions() {
                    join(&mut out, self.eval(e, st));
                }
                self.hint(&out, STRING);
                non_relational(out)
            }
            Expression::TableConstructor(t) => {
                let mut out = Roots::new();
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.eval(key, st);
                            join(&mut out, fresh(self.eval(value, st)));
                        }
                        Field::NameKey { value, .. } => join(&mut out, fresh(self.eval(value, st))),
                        Field::NoKey(value) => join(&mut out, fresh(self.eval(value, st))),
                        _ => {}
                    }
                }
                out
            }
            Expression::Var(v) => match v {
                Var::Name(n) => st.lookup(&ident(n)),
                Var::Expression(ve) => {
                    let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                    self.eval_chain(ve.prefix(), &suffixes, st)
                }
                _ => Roots::new(),
            },
            _ => Roots::new(),
        }
    }

    /// Evaluates `prefix.a[b]:c(d)(e)` left to right.
    fn eval_chain(&mut self, prefix: &'a Prefix, suffixes: &[&'a Suffix], st: &mut State) -> Roots {
        let (mut cur, mut path) = match prefix {
            Prefix::Name(n) => {
                let p = ident(n);
                (st.lookup(&p), Some(p))
            }
            Prefix::Expression(e) => (self.eval(e, st), None),
            _ => (Roots::new(), None),
        };
        for (i, s) in suffixes.iter().enumerate() {
            match s {
                Suffix::Index(Index::Dot { name, .. }) => {
                    let key = ident(name);
                    path = path.map(|p| format!("{p}.{key}"));
                    cur = match &path {
                        Some(p) => st.lookup(p),
                        None => fresh(cur),
                    };
                }
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    // A server table indexed by a client key yields server data.
                    self.eval(expression, st);
                    path = match (path, string_literal(expression)) {
                        (Some(p), Some(k)) => Some(format!("{p}.{k}")),
                        _ => None,
                    };
                    cur = match &path {
                        Some(p) => st.lookup(p),
                        None => fresh(cur),
                    };
                }
                Suffix::Call(Call::AnonymousCall(a)) => {
                    cur = match library_check(prefix, &suffixes[..=i]) {
                        Some((check, args)) => self.library_call(check, &args, st),
                        None => {
                            let text = callee_text(prefix, &suffixes[..i]);
                            self.call(text.as_deref(), &args_of(a), st)
                        }
                    };
                    path = None;
                }
                Suffix::Call(Call::MethodCall(m)) => {
                    let receiver_text = callee_text(prefix, &suffixes[..i]);
                    cur = self.method_call(
                        receiver_text.as_deref(),
                        cur,
                        &ident(m.name()),
                        &args_of(m.args()),
                        st,
                    );
                    path = None;
                }
                _ => {}
            }
        }
        cur
    }

    fn eval_args(&mut self, args: &[&'a Expression], st: &mut State) -> Vec<Roots> {
        args.iter().map(|a| self.eval(a, st)).collect()
    }

    fn is_sanitizer(&self, text: &str) -> bool {
        self.sanitizers
            .iter()
            .any(|s| !s.is_empty() && (s == text || s == last_segment(text)))
    }

    /// `Guard.Number(x)` returns `x` or errors, so the handler only goes on with a
    /// checked value: the facts hold for `x` from here on and for the result. A `t`
    /// check returns a boolean, which proves nothing unless it guards a branch
    /// (`facts`), even when `arbiter.toml` lists it as a sanitizer.
    fn library_call(
        &mut self,
        check: LibraryCheck,
        args: &[&'a Expression],
        st: &mut State,
    ) -> Roots {
        let vals = self.eval_args(args, st);
        if !check.errors {
            return Roots::new();
        }
        if let Some(s) = args.first().and_then(|a| subject(a)) {
            st.apply(&Fact {
                path: s.path.clone(),
                comp: s.comp,
                bits: check.bits,
            });
            st.propagate(&[s.path.as_str()]);
        }
        with_guards(vals.into_iter().next().unwrap_or_default(), check.bits)
    }

    fn call(&mut self, text: Option<&str>, args: &[&'a Expression], st: &mut State) -> Roots {
        let Some(text) = text else {
            return opaque(joined(self.eval_args(args, st)));
        };
        if self.is_sanitizer(text) {
            for a in args {
                if let Some(s) = subject(a) {
                    st.apply(&Fact {
                        path: s.path,
                        comp: None,
                        bits: G::all(),
                    });
                }
            }
            return with_guards(joined(self.eval_args(args, st)), G::all());
        }
        match text {
            "assert" => {
                self.eval_args(args, st);
                if let Some(c) = args.first() {
                    self.apply_facts(c, true, st);
                }
                return Roots::new();
            }
            "require" | "loadstring" => {
                let vals = self.eval_args(args, st);
                if let Some(v) = vals.into_iter().next() {
                    self.sink(SinkKind::CodeLoad, v);
                }
                return Roots::new();
            }
            "typeof" | "type" | "print" | "warn" | "error" => {
                self.eval_args(args, st);
                return Roots::new();
            }
            _ => {}
        }
        let vals = self.eval_args(args, st);
        let arg0 = vals.first().cloned().unwrap_or_default();
        match text {
            "tonumber" => {
                self.hint(&arg0, NUMERIC);
                return with_guards(non_relational(arg0), G::TYPE_NUM);
            }
            "tostring" => {
                self.hint(&arg0, STRING);
                return with_guards(non_relational(arg0), G::TYPE_STR);
            }
            "math.floor" | "math.ceil" | "math.round" => {
                self.hint(&arg0, NUMERIC);
                return with_guards(arg0, G::TYPE_NUM | G::INT);
            }
            "math.clamp" => {
                self.hint(&arg0, NUMERIC);
                return with_guards(
                    non_relational(arg0),
                    G::TYPE_NUM | G::LOWER | G::UPPER | G::INF,
                );
            }
            "math.min" | "math.max" => {
                let bound = if text == "math.min" {
                    G::UPPER | G::INF
                } else {
                    G::LOWER
                };
                let constant_arg = vals.iter().any(Roots::is_empty);
                // Luau keeps the first argument and replaces it only when a later one
                // compares smaller (larger), and every comparison with NaN is false:
                // `math.min(nan, 10)` is NaN but `math.min(10, nan)` is 10. A client
                // value that is never the first argument cannot make the result NaN.
                let first_is_server = vals.first().is_some_and(Roots::is_empty);
                let mut out = non_relational(joined(vals));
                self.hint(&out, NUMERIC);
                if constant_arg {
                    out = with_guards(out, G::TYPE_NUM | bound);
                }
                if first_is_server && args.len() > 1 {
                    out = with_guards(out, G::NAN);
                }
                return out;
            }
            "math.random" => {
                // An integer in [a, b], or an error for an empty or NaN interval, so
                // the result is never NaN; a client bound sizes it, so its upper bound
                // is the bound's own.
                let out = non_relational(joined(vals));
                self.hint(&out, NUMERIC);
                let mut bits = G::TYPE_NUM | G::NAN | G::INT;
                if args.len() == 2 && number_literal(args[0]).is_some_and(|c| c >= 0.0) {
                    bits |= G::LOWER;
                }
                return with_guards(out, bits);
            }
            "math.abs" => {
                self.hint(&arg0, NUMERIC);
                return with_guards(unscaled(arg0), G::TYPE_NUM | G::LOWER);
            }
            "utf8.len" => {
                self.hint(&arg0, STRING);
                if let Some(s) = args.first().and_then(|a| subject(a)) {
                    st.apply(&Fact {
                        path: s.path,
                        comp: None,
                        bits: G::UTF8,
                    });
                }
                return Roots::new();
            }
            "buffer.len" => {
                if let Some(s) = args.first().and_then(|a| subject(a)) {
                    st.apply(&Fact {
                        path: s.path,
                        comp: None,
                        bits: G::BUFLEN,
                    });
                }
                return Roots::new();
            }
            // Elements of a client table: client data with no guards of their own.
            "pairs" | "ipairs" | "next" | "select" | "unpack" | "table.unpack" | "table.clone" => {
                return fresh(joined(vals))
            }
            // Constructors carry their components' properties (NaN in, NaN out).
            "Vector3.new"
            | "Vector2.new"
            | "vector.create"
            | "CFrame.new"
            | "CFrame.lookAt"
            | "CFrame.fromMatrix"
            | "CFrame.Angles"
            | "CFrame.fromEulerAnglesXYZ"
            | "CFrame.fromOrientation"
            | "CFrame.fromAxisAngle" => return non_relational(joined(vals)),
            "pcall" | "xpcall" | "task.spawn" | "task.defer" | "task.delay" | "spawn"
            | "coroutine.wrap" => {
                // Calls a function value with the remaining arguments.
                let skip = if text == "task.delay" { 2 } else { 1 };
                let fn_idx = skip - 1;
                if let Some(target) = args.get(fn_idx).and_then(|a| path_of(a)) {
                    let rest: Vec<Roots> = vals.iter().skip(skip).cloned().collect();
                    if let Some((unit, body)) = self.resolve(&target) {
                        self.callee(body, unit, rest, st, false);
                    } else if target.ends_with(".SetAsync") {
                        // pcall(store.SetAsync, store, key, value)
                        if let Some(v) = vals.get(skip + 2) {
                            self.sink(SinkKind::DataStore, v.clone());
                        }
                    }
                }
                return opaque(joined(vals));
            }
            _ => {}
        }
        match text {
            "string.find" | "string.match" | "string.gmatch" | "string.gsub" => {
                let plain =
                    text == "string.find" && args.get(3).is_some_and(|a| is_symbol(a, "true"));
                if let (false, Some(p)) = (plain, vals.get(1)) {
                    self.sink(SinkKind::Pattern, p.clone());
                }
                if text == "string.gsub" && escapes_pattern(args.get(2)) {
                    self.hint(&arg0, STRING);
                    return with_guards(fresh(arg0), G::ESCAPED);
                }
            }
            "string.rep" => {
                if let Some(n) = vals.get(1) {
                    self.sink(SinkKind::Allocation, n.clone());
                }
            }
            "table.create" | "buffer.create" => {
                self.sink(SinkKind::Allocation, arg0.clone());
            }
            _ => {}
        }
        if text.starts_with("string.") {
            self.hint(&arg0, STRING);
            return match last_segment(text) {
                "len" | "byte" | "find" => Roots::new(),
                "lower" | "upper" => keep_escaped(arg0),
                _ => fresh(joined(vals)),
            };
        }
        if text.starts_with("math.") {
            let out = joined(vals);
            self.hint(&out, NUMERIC);
            return fresh(out);
        }
        if let Some(read) = text.strip_prefix("buffer.") {
            if read.starts_with("read") {
                self.sink(SinkKind::Buffer, arg0.clone());
                return fresh(arg0);
            }
            return opaque(joined(vals));
        }
        if let Some((unit, body)) = self.resolve(text) {
            self.follow(text, unit, body, &vals, st);
            return opaque(joined(vals));
        }
        if is_economy_call(last_segment(text)) {
            self.sink(SinkKind::Economy, joined(vals.clone()));
        }
        opaque(joined(vals))
    }

    fn method_call(
        &mut self,
        receiver_text: Option<&str>,
        receiver: Roots,
        method: &str,
        args: &[&'a Expression],
        st: &mut State,
    ) -> Roots {
        if method == "UpdateAsync" {
            if let Some(Expression::Function(f)) = args.get(1).map(|a| strip(a)) {
                if let Some(k) = args.first() {
                    self.eval(k, st);
                }
                self.nested_function(f.body(), st, true);
                return Roots::new();
            }
        }
        let vals = self.eval_args(args, st);
        // `store:GetAsync("guild_" .. key)`: the client picks whose data is read or
        // written. A key built around the sender's UserId stays theirs.
        if matches!(
            method,
            "GetAsync" | "SetAsync" | "UpdateAsync" | "RemoveAsync" | "IncrementAsync"
        ) && !receiver_text.is_some_and(|r| r.contains("Http"))
        {
            if let (Some(key), Some(k)) = (args.first(), vals.first()) {
                if !key.to_string().contains("UserId") {
                    self.sink(SinkKind::StoreKey, k.clone());
                }
            }
        }
        match method {
            "find" | "match" | "gmatch" | "gsub" => {
                let plain = method == "find" && args.get(2).is_some_and(|a| is_symbol(a, "true"));
                if let (false, Some(p)) = (plain, vals.first()) {
                    self.sink(SinkKind::Pattern, p.clone());
                }
                if method == "gsub" && escapes_pattern(args.get(1)) {
                    self.hint(&receiver, STRING);
                    return with_guards(fresh(receiver), G::ESCAPED);
                }
            }
            "rep" => {
                if let Some(n) = vals.first() {
                    self.sink(SinkKind::Allocation, n.clone());
                }
            }
            _ => {}
        }
        match method {
            "TakeDamage" => {
                if let Some(v) = vals.first() {
                    self.sink(SinkKind::DamageAmount, v.clone());
                }
                self.sink(SinkKind::DamageVictim, receiver);
                return Roots::new();
            }
            "Destroy" | "Kick" | "Remove" | "ClearAllChildren" | "BreakJoints"
            | "SetNetworkOwner" => {
                self.sink(SinkKind::InstanceAction, receiver);
                return Roots::new();
            }
            "LoadAsset" | "LoadAssetVersion" | "GetObjects" => {
                if let Some(v) = vals.first() {
                    self.sink(SinkKind::CodeLoad, v.clone());
                }
                return opaque(joined(vals));
            }
            "FireAllClients" => {
                for v in &vals {
                    self.sink(SinkKind::Display, v.clone());
                }
                self.sink(SinkKind::Relay, joined(vals));
                return Roots::new();
            }
            "PublishAsync" if receiver_text.is_some_and(|r| r.contains("Messaging")) => {
                if let Some(v) = vals.get(1) {
                    self.sink(SinkKind::Display, v.clone());
                }
                return Roots::new();
            }
            "GetAsync" | "PostAsync" | "RequestAsync"
                if receiver_text.is_some_and(|r| r.contains("Http")) =>
            {
                let url = match args.first().map(|a| strip(a)) {
                    Some(Expression::TableConstructor(t)) => t
                        .fields()
                        .iter()
                        .find_map(|f| match f {
                            Field::NameKey { key, value, .. } if ident(key) == "Url" => Some(value),
                            _ => None,
                        })
                        .map(|v| self.eval(v, st))
                        .unwrap_or_default(),
                    Some(_) => vals.first().cloned().unwrap_or_default(),
                    None => Roots::new(),
                };
                self.sink(SinkKind::HttpUrl, url);
                return opaque(joined(vals));
            }
            "SetAsync" => {
                if let Some(v) = vals.get(1) {
                    self.sink(SinkKind::DataStore, v.clone());
                }
                return Roots::new();
            }
            "UpdateAsync" => {
                // Transform passed by name: analyze it like an inline function.
                if let Some((unit, body)) = args
                    .get(1)
                    .and_then(|a| path_of(a))
                    .and_then(|p| self.resolve(&p))
                {
                    self.callee(body, unit, Vec::new(), st, true);
                }
                return Roots::new();
            }
            "IncrementAsync" => {
                if let Some(v) = vals.get(1) {
                    self.sink(SinkKind::Economy, v.clone());
                }
                return Roots::new();
            }
            // player:SetAttribute("Coins", value)
            "SetAttribute"
                if args
                    .first()
                    .and_then(|a| string_literal(a))
                    .is_some_and(|k| is_currency_target(&k)) =>
            {
                if let Some(v) = vals.get(1) {
                    self.sink(SinkKind::Economy, v.clone());
                }
                return Roots::new();
            }
            "SetAttribute" => {
                self.sink(SinkKind::InstanceAction, receiver);
                return Roots::new();
            }
            "PivotTo" | "MoveTo" | "SetPrimaryPartCFrame" | "TranslateBy" => {
                if let Some(v) = vals.first() {
                    self.sink(SinkKind::Transform, v.clone());
                }
                return Roots::new();
            }
            // Derived strings carry no guards: `s:sub()` can cut a multi-byte
            // character in half, so a UTF-8 check on `s` does not cover the result.
            // Changing case keeps an escaped pattern escaped.
            "lower" | "upper" if !receiver.is_empty() => {
                self.hint(&receiver, STRING);
                return keep_escaped(receiver);
            }
            "sub" | "gsub" | "rep" | "reverse" | "format" | "match" if !receiver.is_empty() => {
                self.hint(&receiver, STRING);
                return fresh(receiver);
            }
            "len" | "byte" | "find" | "split" if !receiver.is_empty() => {
                self.hint(&receiver, STRING);
                return Roots::new();
            }
            _ => {}
        }
        if let (Some(rt), "Fire" | "Invoke") = (receiver_text, method) {
            let u = &self.program.units[self.unit];
            if let Some(bindable) = text_instance_path(rt, &u.instances, &u.script_path) {
                let listeners = self.program.listeners(&bindable);
                if !listeners.is_empty() {
                    let name = bindable.rsplit('/').next().unwrap_or(&bindable);
                    for (unit, body) in listeners.into_iter().take(MAX_LISTENERS) {
                        self.follow(name, unit, body, &vals, st);
                    }
                    return opaque(joined(vals));
                }
            }
        }
        if let Some(rt) = receiver_text {
            let qualified = format!("{rt}:{method}");
            if let Some((unit, body)) = self.resolve(&qualified) {
                self.follow(&qualified, unit, body, &vals, st);
                return opaque(joined(vals));
            }
        }
        if is_economy_call(method) {
            self.sink(SinkKind::Economy, joined(vals.clone()));
        }
        let mut out = joined(vals);
        join(&mut out, receiver);
        opaque(out)
    }

    /// Follows a call into a function of this script or of a required module (`unit`).
    fn callee(
        &mut self,
        body: &'a FunctionBody,
        unit: usize,
        args: Vec<Roots>,
        st: &mut State,
        returns_persisted: bool,
    ) {
        let ptr = body as *const _;
        if self.call_depth >= MAX_CALL_DEPTH || self.call_stack.contains(&ptr) {
            return;
        }
        // A module's function sees its own upvalues, none of the caller's locals.
        let mut inner = if unit == self.unit {
            st.clone()
        } else {
            State::default()
        };
        let caller_unit = std::mem::replace(&mut self.unit, unit);
        let mut args = args.into_iter();
        for p in body.parameters() {
            if let Parameter::Name(n) = p {
                inner.assign(&ident(n), args.next().unwrap_or_default());
            }
        }
        self.call_depth += 1;
        self.call_stack.push(ptr);
        self.return_sinks.push(returns_persisted);
        self.block(body.block(), &mut inner, false);
        self.return_sinks.pop();
        self.call_stack.pop();
        self.call_depth -= 1;
        self.unit = caller_unit;
    }

    /// Walks a function literal inside the handler (callbacks, `pcall` bodies).
    fn nested_function(&mut self, body: &'a FunctionBody, st: &State, returns_persisted: bool) {
        let ptr = body as *const _;
        if self.call_stack.contains(&ptr) {
            return;
        }
        let mut inner = st.clone();
        for p in body.parameters() {
            if let Parameter::Name(n) = p {
                inner.assign(&ident(n), Roots::new());
            }
        }
        let saved = (self.top_line, self.stmt_line);
        self.call_stack.push(ptr);
        self.return_sinks.push(returns_persisted);
        self.block(body.block(), &mut inner, false);
        self.return_sinks.pop();
        self.call_stack.pop();
        (self.top_line, self.stmt_line) = saved;
    }

    // -- guards -------------------------------------------------------------

    fn apply_facts(&mut self, cond: &Expression, positive: bool, st: &mut State) {
        self.record_checks(cond, st);
        let mut facts = Vec::new();
        self.facts(cond, positive, &mut facts, 0, self.unit);
        // `if item then` after `local item = Catalog[key]` proves `key` is known.
        let known: Vec<Fact> = facts
            .iter()
            .filter(|f| f.bits.contains(G::KNOWN))
            .filter_map(|f| st.lookups.get(&f.path))
            .map(|key| Fact {
                path: key.clone(),
                comp: None,
                bits: G::KNOWN,
            })
            .collect();
        facts.extend(known);
        for f in &facts {
            st.apply(f);
        }
        let derived: Vec<&str> = facts
            .iter()
            .filter(|f| f.comp.is_none())
            .map(|f| f.path.as_str())
            .collect();
        st.propagate(&derived);
    }

    /// Facts that hold when `e` evaluates truthy (`positive`) or falsy.
    fn facts(
        &self,
        e: &Expression,
        positive: bool,
        out: &mut Vec<Fact>,
        depth: usize,
        unit: usize,
    ) {
        match strip(e) {
            Expression::UnaryOperator {
                unop: UnOp::Not(_),
                expression,
            } => self.facts(expression, !positive, out, depth, unit),
            Expression::BinaryOperator { lhs, binop, rhs } => match binop {
                BinOp::And(_) if positive => {
                    self.facts(lhs, true, out, depth, unit);
                    self.facts(rhs, true, out, depth, unit);
                }
                BinOp::Or(_) if !positive => {
                    self.facts(lhs, false, out, depth, unit);
                    self.facts(rhs, false, out, depth, unit);
                }
                op => {
                    if let Some(cmp) = Cmp::of(op) {
                        compare_facts(lhs, cmp, rhs, positive, out);
                    }
                }
            },
            // A truthy `Catalog[key]` proves `key` is one of the catalog's keys; a truthy
            // name may be a lookup result (see `apply_facts`).
            Expression::Var(v) if positive => {
                if let Some(key) = lookup_key(e) {
                    out.push(Fact {
                        path: key,
                        comp: None,
                        bits: G::KNOWN,
                    });
                } else if let Some(p) = var_path(v) {
                    out.push(Fact {
                        path: p,
                        comp: None,
                        bits: G::KNOWN,
                    });
                }
            }
            Expression::FunctionCall(call) => {
                let suffixes: Vec<&Suffix> = call.suffixes().collect();
                // A validation library's check proves only what its source checks,
                // and only when its result guards the branch (this function is only
                // reached for conditions).
                if let Some((check, args)) = library_check(call.prefix(), &suffixes) {
                    if positive {
                        if let Some(s) = args.first().and_then(|a| subject(a)) {
                            out.push(Fact {
                                path: s.path,
                                comp: s.comp,
                                bits: check.bits,
                            });
                        }
                    }
                    return;
                }
                let Some((text, args)) = split_call(call.prefix(), &suffixes) else {
                    return;
                };
                let arg_subject = args.first().and_then(|a| subject(a));
                match (text.as_str(), arg_subject) {
                    ("math.isnan", Some(s)) if !positive => out.push(Fact {
                        path: s.path,
                        comp: s.comp,
                        bits: G::NAN,
                    }),
                    ("math.isfinite", Some(s)) if positive => out.push(Fact {
                        path: s.path,
                        comp: s.comp,
                        bits: G::NAN | G::INF,
                    }),
                    ("table.find", _) if positive => {
                        if let Some(s) = args.get(1).and_then(|a| subject(a)) {
                            out.push(Fact {
                                path: s.path,
                                comp: None,
                                bits: G::KNOWN,
                            });
                        }
                    }
                    ("tonumber", Some(s)) if positive => out.push(Fact {
                        path: s.path,
                        comp: None,
                        bits: G::TYPE_NUM,
                    }),
                    _ if positive && depth < MAX_CALL_DEPTH => {
                        if let Some((unit, body)) = self.program.resolve(unit, &text) {
                            self.validator_facts(body, &args, out, depth + 1, unit);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// Facts a validator (`local function isValid(x) ... end`, or one a required
    /// module exports) establishes about its arguments when it returns truthy.
    fn validator_facts(
        &self,
        body: &FunctionBody,
        args: &[&Expression],
        out: &mut Vec<Fact>,
        depth: usize,
        unit: usize,
    ) {
        let params: Vec<String> = body
            .parameters()
            .iter()
            .map(|p| match p {
                Parameter::Name(n) => ident(n),
                _ => String::new(),
            })
            .collect();
        let mut local = Vec::new();
        for stmt in body.block().stmts() {
            if let Stmt::If(i) = stmt {
                if i.else_if().is_none() && i.else_block().is_none() && returns_falsy(i.block()) {
                    self.facts(i.condition(), false, &mut local, depth, unit);
                }
            }
        }
        if let Some(LastStmt::Return(r)) = body.block().last_stmt() {
            if let Some(e) = r.returns().iter().next() {
                if !is_symbol(e, "true") {
                    self.facts(e, true, &mut local, depth, unit);
                }
            }
        }
        for f in local {
            let (head, tail) = match f.path.find('.') {
                Some(pos) => (&f.path[..pos], &f.path[pos..]),
                None => (f.path.as_str(), ""),
            };
            let Some(i) = params.iter().position(|p| p == head) else {
                continue;
            };
            let Some(arg_path) = args.get(i).and_then(|a| path_of(a)) else {
                continue;
            };
            out.push(Fact {
                path: format!("{arg_path}{tail}"),
                comp: f.comp,
                bits: f.bits,
            });
        }
    }
}

fn returns_falsy(block: &Block) -> bool {
    if block.stmts().next().is_some() {
        return false;
    }
    match block.last_stmt() {
        Some(LastStmt::Return(r)) => r
            .returns()
            .iter()
            .all(|e| is_symbol(e, "false") || is_symbol(e, "nil")),
        _ => false,
    }
}

fn joined(vals: Vec<Roots>) -> Roots {
    let mut out = Roots::new();
    for v in vals {
        join(&mut out, v);
    }
    out
}

fn var_text(v: &Var) -> String {
    match v {
        Var::Name(n) => ident(n),
        Var::Expression(ve) => {
            let mut text = match ve.prefix() {
                Prefix::Name(n) => ident(n),
                _ => "(expr)".to_string(),
            };
            for s in ve.suffixes() {
                match s {
                    Suffix::Index(Index::Dot { name, .. }) => {
                        text.push('.');
                        text.push_str(&ident(name));
                    }
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        text.push('.');
                        text.push_str(&string_literal(expression).unwrap_or_else(|| "[]".into()));
                    }
                    _ => text.push_str(".()"),
                }
            }
            text
        }
        _ => String::new(),
    }
}

fn collect_paths(e: &Expression, out: &mut Vec<String>) {
    if let Some(p) = path_of(e) {
        out.push(p);
        return;
    }
    match e {
        Expression::BinaryOperator { lhs, rhs, .. } => {
            collect_paths(lhs, out);
            collect_paths(rhs, out);
        }
        Expression::UnaryOperator { expression, .. }
        | Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => collect_paths(expression, out),
        Expression::FunctionCall(call) => {
            if let Prefix::Expression(inner) = call.prefix() {
                collect_paths(inner, out);
            }
            for s in call.suffixes() {
                let args = match s {
                    Suffix::Call(Call::AnonymousCall(a)) => args_of(a),
                    Suffix::Call(Call::MethodCall(m)) => args_of(m.args()),
                    _ => continue,
                };
                for a in args {
                    collect_paths(a, out);
                }
            }
            if let Prefix::Name(n) = call.prefix() {
                // `name:len()` style receivers.
                out.push(ident(n));
            }
        }
        Expression::Var(Var::Expression(ve)) => {
            if let Prefix::Expression(inner) = ve.prefix() {
                collect_paths(inner, out);
            }
        }
        _ => {}
    }
}

/// Dotted path of `prefix.a.b` in a call chain ending in a method call.
fn chain_path(prefix: &Prefix, suffixes: &[&Suffix]) -> Option<String> {
    let Prefix::Name(n) = prefix else {
        return None;
    };
    let mut path = ident(n);
    for s in suffixes {
        path.push('.');
        path.push_str(&index_key(s)?);
    }
    Some(path)
}

/// Paths whose location `e` checks: the receiver of `IsDescendantOf` and the
/// `FindFirstAncestor*` methods, the argument of `IsAncestorOf` and
/// `GetPlayerFromCharacter`, `x.Parent == folder`, and `x == other` (not `nil`).
fn location_checks(e: &Expression, out: &mut Vec<String>) {
    match strip(e) {
        Expression::BinaryOperator { lhs, binop, rhs } => {
            if matches!(binop, BinOp::TwoEqual(_) | BinOp::TildeEqual(_)) {
                for (a, b) in [(lhs, rhs), (rhs, lhs)] {
                    if is_symbol(b, "nil") {
                        continue;
                    }
                    if let Some(p) = path_of(a) {
                        if string_literal(b).is_some() || number_literal(b).is_some() {
                            continue;
                        }
                        if let Some(owner) = p.strip_suffix(".Parent") {
                            out.push(owner.to_string());
                        } else if !p.contains('.')
                            && (path_of(b).is_some()
                                || matches!(strip(b), Expression::FunctionCall(_)))
                        {
                            out.push(p);
                        }
                    }
                }
            }
            location_checks(lhs, out);
            location_checks(rhs, out);
        }
        Expression::UnaryOperator { expression, .. }
        | Expression::Parentheses { expression, .. } => location_checks(expression, out),
        Expression::FunctionCall(call) => {
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            // `table.find(allowed, x)`: x is one of a server list.
            if let Some((text, args)) = split_call(call.prefix(), &suffixes) {
                if text == "table.find" {
                    if let Some(p) = args.get(1).and_then(|a| path_of(a)) {
                        out.push(p);
                    }
                }
            }
            for (i, s) in suffixes.iter().enumerate() {
                let Suffix::Call(Call::MethodCall(m)) = s else {
                    continue;
                };
                let name = ident(m.name());
                match name.as_str() {
                    "IsDescendantOf"
                    | "FindFirstAncestor"
                    | "FindFirstAncestorOfClass"
                    | "FindFirstAncestorWhichIsA" => {
                        if let Some(p) = chain_path(call.prefix(), &suffixes[..i]) {
                            out.push(p);
                        }
                    }
                    "IsAncestorOf" | "GetPlayerFromCharacter" | "GetPlayerFromCharacterAsync" => {
                        for a in args_of(m.args()) {
                            if let Some(p) = path_of(a) {
                                out.push(p);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Facts from `lhs <cmp> rhs` being true (`positive`) or false.
fn compare_facts(
    lhs: &Expression,
    cmp: Cmp,
    rhs: &Expression,
    positive: bool,
    out: &mut Vec<Fact>,
) {
    // typeof(x) == "number"
    for (call_side, lit_side) in [(lhs, rhs), (rhs, lhs)] {
        if let (Some((f, arg)), Some(ty)) = (unary_call(call_side), string_literal(lit_side)) {
            if f == "typeof" || f == "type" {
                let holds = matches!((cmp, positive), (Cmp::Eq, true) | (Cmp::Ne, false));
                if let (true, Some(s)) = (holds, subject(arg)) {
                    out.push(Fact {
                        path: s.path,
                        comp: None,
                        bits: type_bits(&ty),
                    });
                }
                return;
            }
        }
    }

    // `math.floor(x) == x` and `x % 1 == 0` hold (or their `~=` forms fail).
    let equal_holds = matches!((cmp, positive), (Cmp::Eq, true) | (Cmp::Ne, false));
    // `x == true` / `x == false`: x is a boolean.
    for (a, b) in [(lhs, rhs), (rhs, lhs)] {
        if equal_holds && (is_symbol(b, "true") || is_symbol(b, "false")) {
            if let Some(s) = subject(a) {
                out.push(Fact {
                    path: s.path,
                    comp: None,
                    bits: G::TYPE_BOOL,
                });
            }
        }
    }
    // Shape checks.
    for (a, b) in [(lhs, rhs), (rhs, lhs)] {
        if let Some((f, arg)) = unary_call(a) {
            let Some(s) = subject(arg) else { continue };
            let bits = match f.as_str() {
                // `math.floor(math.huge) == math.huge`: an integer, not a finite one.
                "math.floor" | "math.ceil" | "math.round"
                    if subject(b).is_some_and(|t| t.path == s.path) =>
                {
                    if !equal_holds {
                        return;
                    }
                    G::INT
                }
                "#" | "string.len" => G::LEN,
                "utf8.len" => G::LEN | G::UTF8,
                "buffer.len" => G::BUFLEN,
                _ => continue,
            };
            out.push(Fact {
                path: s.path,
                comp: None,
                bits,
            });
            return;
        }
        // x % 1 == 0
        if let Expression::BinaryOperator {
            lhs: l,
            binop: BinOp::Percent(_),
            rhs: r,
        } = strip(a)
        {
            // `math.huge % 1` and `nan % 1` are NaN, and NaN ~= 0, so the check
            // excludes NaN and infinity as well as fractions.
            if number_literal(r) == Some(1.0) && number_literal(b) == Some(0.0) && equal_holds {
                if let Some(s) = subject(l) {
                    out.push(Fact {
                        path: s.path,
                        comp: None,
                        bits: G::INT | G::NAN | G::INF,
                    });
                }
            }
            return;
        }
    }

    let (ls, rs) = (subject(lhs), subject(rhs));
    // x ~= x (NaN self-comparison)
    if let (Some(l), Some(r)) = (&ls, &rs) {
        if l.path == r.path && l.comp == r.comp && !l.abs && !r.abs {
            if matches!((cmp, positive), (Cmp::Ne, false) | (Cmp::Eq, true)) {
                out.push(Fact {
                    path: l.path.clone(),
                    comp: l.comp,
                    bits: G::NAN,
                });
            }
            return;
        }
    }

    // Orient as `subject <op> other`. When both sides are values (`coins < cost`),
    // the comparison constrains both of them.
    if let Some(s) = ls {
        bound_facts(s, rhs, cmp, positive, out);
    }
    if let Some(s) = rs {
        bound_facts(s, lhs, cmp.flip(), positive, out);
    }
}

/// Facts about `s` from `s <cmp> other` being true (`positive`) or false.
fn bound_facts(s: Subject, other: &Expression, cmp: Cmp, positive: bool, out: &mut Vec<Fact>) {
    let huge = is_math_huge(other);
    let mut bits = G::empty();
    // Every ordering/equality comparison with NaN is false, so requiring one to hold
    // (or `~=` to fail) excludes NaN.
    let nan_excluded = match (cmp, positive) {
        (Cmp::Ne, false) => true,
        (Cmp::Ne, true) => false,
        (_, true) => true,
        (_, false) => false,
    };
    if nan_excluded {
        bits |= G::NAN;
    }
    if huge && matches!((cmp, positive), (Cmp::Eq, false) | (Cmp::Ne, true)) {
        bits |= G::INF;
    }
    let effective = if positive { cmp } else { cmp.negate() };
    let literal = number_literal(other);
    match effective {
        Cmp::Lt | Cmp::Le => {
            bits |= G::UPPER;
            if s.abs {
                bits |= G::LOWER;
            }
        }
        Cmp::Gt | Cmp::Ge if !huge => {
            if literal.is_none_or(|c| c >= 0.0) {
                bits |= G::LOWER;
            }
        }
        Cmp::Eq if literal.is_some() => bits |= G::LOWER | G::UPPER,
        _ => {}
    }
    if !bits.is_empty() {
        out.push(Fact {
            path: s.path,
            comp: s.comp,
            bits,
        });
    }
}

fn is_math_huge(e: &Expression) -> bool {
    match strip(e) {
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => is_math_huge(expression),
        other => path_of(other).as_deref() == Some("math.huge"),
    }
}

// ---------------------------------------------------------------------------
// Read-only index for other AST rule modules
// ---------------------------------------------------------------------------

/// A handler registration as this module resolves it, for rule modules that walk
/// handler bodies themselves (`ast_rules`).
pub(crate) struct HandlerView<'a> {
    pub anchor_line: usize,
    /// `None` when the callback could not be resolved in this script.
    pub body: Option<&'a FunctionBody>,
    /// `ProximityPrompt.Triggered`: Roblox enforces the activation distance and passes
    /// no client arguments.
    pub engine_bounded: bool,
    /// Click, prompt-hold, drag and touch events: no client arguments, and no
    /// distance check by the engine.
    pub instance_event: bool,
    /// Parameters that carry client data (all but the player).
    pub client_params: Vec<String>,
}

/// Handler registrations and same-script functions of one parsed script, indexed
/// exactly as the taint engine indexes them.
pub(crate) struct IndexView<'a> {
    pub handlers: Vec<HandlerView<'a>>,
    pub functions: HashMap<String, &'a FunctionBody>,
}

#[cfg(test)]
pub(crate) fn index_view<'a>(ast: &'a Ast, script_path: &str) -> IndexView<'a> {
    index_view_with(ast, script_path, &[])
}

/// [`index_view`] with the project's action registrars, so each action registered
/// through one (`PlayerService.onIntent("SellCar", fn)`) is a handler of its own.
pub(crate) fn index_view_with<'a>(
    ast: &'a Ast,
    script_path: &str,
    registrars: &[Registrar],
) -> IndexView<'a> {
    let mut index = ScriptIndex {
        script_path: script_path.to_string(),
        registrars: registrars
            .iter()
            .map(|r| (r.method.clone(), r.remote.clone()))
            .collect(),
        ..ScriptIndex::default()
    };
    index.collect(ast.nodes());
    IndexView {
        handlers: index
            .sites
            .iter()
            .map(|s| {
                let params: Vec<String> = s
                    .body
                    .map(|b| {
                        b.parameters()
                            .iter()
                            .filter_map(|p| match p {
                                Parameter::Name(n) => Some(ident(n)),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let client_params = match s.layout {
                    ParamLayout::PlayerFirst => params.into_iter().skip(1).collect(),
                    ParamLayout::PlayerLast => {
                        let n = params.len().saturating_sub(1);
                        params.into_iter().take(n).collect()
                    }
                    ParamLayout::NoClientParams | ParamLayout::InstanceEvent => Vec::new(),
                };
                HandlerView {
                    anchor_line: s.anchor_line,
                    body: s.body,
                    engine_bounded: s.layout == ParamLayout::NoClientParams,
                    instance_event: s.layout == ParamLayout::InstanceEvent,
                    client_params,
                }
            })
            .collect(),
        functions: index.functions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str) -> AstAnalysis {
        analyze(src, &[]).expect("parses")
    }

    fn rules(src: &str) -> Vec<(AstRule, usize, String, Vec<String>)> {
        run(src)
            .findings
            .into_iter()
            .map(|f| (f.rule, f.line, f.target, f.remaining_taint))
            .collect()
    }

    const DEMO_SHOP: &str = r#"local ReplicatedStorage = game:GetService("ReplicatedStorage")
local BuyItem = ReplicatedStorage.Remotes.BuyItem

BuyItem.OnServerEvent:Connect(function(player, itemId, qty)
    local item = Catalog[itemId]
    if not item or qty <= 0 then return end
    local cost = item.Price * qty
    if profile.Data.Coins >= cost then
        profile.Data.Coins -= cost
        Inventory.Grant(player, itemId, qty)
    end
end)
"#;

    #[test]
    fn demo_shop_reports_naive_guard_line_with_heuristic_labels() {
        let r = rules(DEMO_SHOP);
        assert_eq!(r.len(), 1, "{r:?}");
        let (rule, line, target, labels) = &r[0];
        assert_eq!(
            (*rule, *line, target.as_str()),
            (AstRule::Economy, 6, "qty")
        );
        // `Coins >= cost` is false for a NaN `cost = item.Price * qty`, so the grant
        // only runs for a non-NaN `qty`; type, infinity and fractions stay open.
        assert_eq!(
            labels,
            &["UNTRUSTED_TYPE", "MAY_BE_INF", "MAY_BE_FRACTIONAL"]
        );
        let a = run(DEMO_SHOP);
        assert!(a.complete);
        assert_eq!(
            (
                a.handlers[0].anchor_line,
                a.handlers[0].start_line,
                a.handlers[0].end_line
            ),
            (4, 4, 12)
        );
    }

    #[test]
    fn full_guard_clears_economy_finding() {
        let src = r#"
Remote.OnServerEvent:Connect(function(player, qty)
    if typeof(qty) ~= "number" or qty ~= qty or qty <= 0 or qty == math.huge or math.floor(qty) ~= qty then return end
    profile.Data.Coins -= qty * 10
end)
"#;
        assert!(rules(src).is_empty(), "{:?}", rules(src));
    }

    #[test]
    fn guard_in_another_handler_does_not_protect_this_one() {
        let src = r#"
A.OnServerEvent:Connect(function(player, amount)
    if typeof(amount) ~= "number" or amount ~= amount or amount < 1 or amount > 100 then return end
    profile.Data.Coins += amount
end)
B.OnServerEvent:Connect(function(player, amount)
    profile.Data.Gems += amount
end)
"#;
        let r = rules(src);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].1, 7);
    }

    #[test]
    fn positive_form_condition_excludes_nan_but_refutation_does_not() {
        // `if qty > 0 then <sink>` is false for NaN; `if qty <= 0 then return end` is not.
        let positive = r#"
R.OnServerEvent:Connect(function(player, qty)
    if typeof(qty) == "number" and qty > 0 and qty < 100 then
        profile.Data.Coins -= qty
    end
end)
"#;
        assert!(rules(positive).is_empty(), "{:?}", rules(positive));
        let negative = r#"
R.OnServerEvent:Connect(function(player, qty)
    if typeof(qty) ~= "number" then return end
    if qty <= 0 or qty > 100 then return end
    profile.Data.Coins -= qty
end)
"#;
        let r = rules(negative);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].3, ["MAY_BE_NAN", "MAY_BE_FRACTIONAL"]);
    }

    #[test]
    fn local_validator_and_configured_sanitizer_are_honoured() {
        let src = r#"
local function isValidQty(n)
    if typeof(n) ~= "number" then return false end
    return n == n and n > 0 and n <= 99 and math.floor(n) == n
end
R.OnServerEvent:Connect(function(player, qty)
    if not isValidQty(qty) then return end
    profile.Data.Coins -= qty
end)
S.OnServerEvent:Connect(function(player, amount)
    local clean = Sanitize.amount(amount)
    profile.Data.Coins += clean
end)
"#;
        let a = analyze(src, &["Sanitize.amount".to_string()]).unwrap();
        assert!(a.findings.is_empty(), "{:?}", a.findings);
    }

    /// What each `t` / `Guard` check proves, from the libraries' source.
    fn economy_labels(src: &str, sanitizers: &[&str]) -> Option<Vec<String>> {
        let sanitizers: Vec<String> = sanitizers.iter().map(|s| s.to_string()).collect();
        let a = analyze(src, &sanitizers).unwrap();
        let mut found = a
            .findings
            .into_iter()
            .filter(|f| f.rule == AstRule::Economy);
        let first = found.next().map(|f| f.remaining_taint);
        assert!(found.next().is_none());
        first
    }

    #[test]
    fn library_number_checks_prove_only_what_they_check() {
        // t.number rejects NaN but passes math.huge.
        let t_number = r#"
R.OnServerEvent:Connect(function(player, qty)
    if not t.number(qty) or qty < 1 then return end
    profile.Data.Coins -= qty
end)
"#;
        assert_eq!(
            economy_labels(t_number, &[]),
            Some(vec![
                "MAY_BE_INF".to_string(),
                "MAY_BE_FRACTIONAL".to_string()
            ])
        );
        // Listing it as a sanitizer in arbiter.toml no longer clears everything.
        assert!(economy_labels(t_number, &["t.number"]).is_some());

        // t.integer rejects NaN, inf and fractions; the bounds do the rest.
        let t_integer = r#"
R.OnServerEvent:Connect(function(player, qty)
    if not t.integer(qty) or qty < 1 or qty > 99 then return end
    profile.Data.Coins -= qty
end)
"#;
        assert_eq!(economy_labels(t_integer, &[]), None);

        // Curried range check with finite literal bounds.
        let constrained = r#"
R.OnServerEvent:Connect(function(player, qty)
    assert(t.numberConstrained(1, 99)(qty))
    profile.Data.Coins -= qty
end)
"#;
        assert_eq!(economy_labels(constrained, &[]), None);

        // A t check whose result is thrown away proves nothing.
        let discarded = r#"
R.OnServerEvent:Connect(function(player, qty)
    t.integer(qty)
    if qty < 1 or qty > 99 then return end
    profile.Data.Coins -= qty
end)
"#;
        let labels = economy_labels(discarded, &[]).unwrap();
        assert!(labels.contains(&"MAY_BE_NAN".to_string()), "{labels:?}");
    }

    #[test]
    fn guard_checks_return_the_value_or_error() {
        // Guard.Number passes math.huge, so the result is still unbounded above.
        let number = r#"
R.OnServerEvent:Connect(function(player, qty)
    local n = Guard.Number(qty)
    if n < 1 then return end
    profile.Data.Coins -= n
end)
"#;
        assert_eq!(
            economy_labels(number, &[]),
            Some(vec![
                "MAY_BE_INF".to_string(),
                "MAY_BE_FRACTIONAL".to_string()
            ])
        );
        // Guard.Integer errors on NaN and inf; called as a statement it still
        // stops the handler, so `qty` is checked from there on.
        let integer = r#"
R.OnServerEvent:Connect(function(player, qty)
    Guard.Integer(qty)
    if qty < 1 or qty > 99 then return end
    profile.Data.Coins -= qty
end)
"#;
        assert_eq!(economy_labels(integer, &[]), None);
    }

    #[test]
    fn library_string_checks_do_not_bound_length_or_utf8() {
        let src = r#"
R.OnServerEvent:Connect(function(player, newName)
    if not t.string(newName) then return end
    DataStore:SetAsync(player.UserId, newName)
end)
"#;
        let a = analyze(src, &["t.string".to_string()]).unwrap();
        assert!(
            a.findings.iter().any(|f| f.rule == AstRule::Utf8DataStore),
            "{:?}",
            a.findings
        );
    }

    #[test]
    fn availability_sinks_accept_capped_or_literal_use() {
        let src = r#"
R.OnServerEvent:Connect(function(player, count, query, id)
    for i = 1, math.min(count, 10) do print(i) end
    for i = 1, #query do print(i) end
    local rows = table.create(math.clamp(count, 0, 50))
    if string.find(Names, query, 1, true) then print(rows) end
    if tostring(id):match("^%d+$") then print(id) end
    local n = tonumber(id)
    if n and string.find(Names, n) then print(n) end
end)
"#;
        let r = rules(src);
        assert!(
            r.iter()
                .all(|f| f.0 != AstRule::Pattern && f.0 != AstRule::Allocation),
            "{r:?}"
        );
        let src = r#"
R.OnServerEvent:Connect(function(player, count, query)
    local buf = buffer.create(count)
    for _ in string.gmatch(Names, query) do print(buf) end
end)
"#;
        let r: Vec<_> = rules(src).into_iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(
            r,
            vec![
                (AstRule::Allocation, "count".to_string()),
                (AstRule::Pattern, "query".to_string())
            ]
        );
    }

    #[test]
    fn taint_is_followed_into_same_script_helpers_and_reported_at_the_call() {
        let src = r#"
local function grant(player, amount)
    profile.Data.Coins += amount
end
R.OnServerEvent:Connect(function(player, qty)
    if qty <= 0 then return end
    grant(player, qty)
end)
"#;
        let r = rules(src);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!((r[0].1, r[0].2.as_str()), (6, "qty"));
    }

    #[test]
    fn named_handler_and_alias_spans() {
        let src = r#"local buy = Remotes:WaitForChild("BuyItem")
local function onBuy(player, qty)
    profile.Data.Coins -= qty
end
buy.OnServerEvent:Connect(onBuy)
"#;
        let a = run(src);
        assert!(a.complete);
        assert_eq!(a.handlers.len(), 1);
        let h = &a.handlers[0];
        assert_eq!((h.anchor_line, h.start_line, h.end_line), (5, 2, 4));
        assert_eq!(a.findings[0].line, 3);
    }

    #[test]
    fn fields_of_parameters_are_reported_by_their_own_path() {
        let src = r#"
packets.buy.listen(function(data, player)
    if typeof(data.qty) ~= "number" then return end
    profile.Data.Coins -= data.qty
    local n = buffer.readu8(data.payload, 0)
end)
"#;
        let r = rules(src);
        let targets: Vec<(AstRule, &str)> = r.iter().map(|f| (f.0, f.2.as_str())).collect();
        assert_eq!(
            targets,
            [
                (AstRule::Economy, "data.qty"),
                (AstRule::BufferRead, "data.payload")
            ]
        );
        assert_eq!(
            r[0].3,
            [
                "MAY_BE_NAN",
                "MAY_BE_INF",
                "MAY_BE_NEGATIVE",
                "MAY_BE_FRACTIONAL"
            ]
        );
    }

    #[test]
    fn unresolvable_callback_marks_analysis_incomplete() {
        let a = run("R.OnServerEvent:Connect(Shop.onBuy)\n");
        assert!(!a.complete);
    }

    #[test]
    fn server_lookups_by_client_key_are_not_client_values() {
        let src = r#"
R.OnServerEvent:Connect(function(player, itemId)
    local price = Prices[itemId]
    profile.Data.Coins -= price
    Inventory.Grant(player, itemId, 1)
end)
"#;
        assert!(rules(src).is_empty(), "{:?}", rules(src));
    }

    #[test]
    fn utf8_rule_tracks_the_persisted_value() {
        let src = r#"
RenamePet.OnServerEvent:Connect(function(player, petId, newName)
    if typeof(newName) ~= "string" then return end
    DataStore:SetAsync(player.UserId .. "_" .. petId, newName)
end)
Rename2.OnServerEvent:Connect(function(player, newName)
    if typeof(newName) ~= "string" or not utf8.len(newName) or #newName > 20 then return end
    DataStore:SetAsync(player.UserId, newName)
end)
Rename3.OnServerEvent:Connect(function(player, bio)
    store:UpdateAsync(player.UserId, function(old)
        return { bio = bio }
    end)
end)
"#;
        let r = rules(src);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!(
            (r[0].0, r[0].1, r[0].2.as_str()),
            (AstRule::Utf8DataStore, 4, "newName")
        );
        assert_eq!(
            (r[1].0, r[1].1, r[1].2.as_str()),
            (AstRule::Utf8DataStore, 12, "bio")
        );
    }

    #[test]
    fn buffer_and_transform_rules() {
        let src = r#"
Move.OnServerEvent:Connect(function(player, targetPos)
    local root = player.Character.HumanoidRootPart
    if (targetPos - root.Position).Magnitude > 50 then return end
    root.CFrame = CFrame.new(targetPos)
end)
Safe.OnServerEvent:Connect(function(player, targetPos)
    if typeof(targetPos) ~= "Vector3" or targetPos ~= targetPos then return end
    if (targetPos - root.Position).Magnitude > 50 then return end
    player.Character:PivotTo(CFrame.new(targetPos))
end)
Packet.OnServerEvent:Connect(function(player, buf)
    local id = buffer.readu16(buf, 0)
end)
SafePacket.OnServerEvent:Connect(function(player, buf)
    if typeof(buf) ~= "buffer" or buffer.len(buf) < 2 then return end
    local id = buffer.readu16(buf, 0)
end)
"#;
        let r = rules(src);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!((r[0].0, r[0].1), (AstRule::Transform, 5));
        assert_eq!(r[0].3, ["MAY_BE_NAN"]);
        assert_eq!(
            (r[1].0, r[1].1, r[1].2.as_str()),
            (AstRule::BufferRead, 13, "buf")
        );
    }

    #[test]
    fn knit_bytenet_and_zap_parameter_layouts() {
        let src = r#"
function ShopService.Client:Buy(player, amount)
    profile.Data.Coins -= amount
end
packets.buy.listen(function(amount, player)
    profile.Data.Coins -= amount
end)
Zap.Buy.SetCallback(function(player, amount)
    profile.Data.Coins -= amount
end)
Prompt.Triggered:Connect(function(player)
    profile.Data.Coins += 5
end)
"#;
        let a = run(src);
        assert_eq!(a.handlers.len(), 4);
        let lines: Vec<usize> = a.findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, [3, 6, 9]);
        assert!(a.findings.iter().all(|f| f.target == "amount"));
    }

    #[test]
    fn call_fan_out_is_bounded_and_falls_back() {
        // 4 levels x 40 calls each would walk 40^4 statements without a budget.
        let mut src = String::from("local function f0(x) profile.Data.Coins += x end\n");
        for level in 1..4 {
            src.push_str(&format!("local function f{level}(x)\n"));
            for _ in 0..40 {
                src.push_str(&format!("    f{}(x)\n", level - 1));
            }
            src.push_str("end\n");
        }
        src.push_str("R.OnServerEvent:Connect(function(player, amount)\n");
        for _ in 0..40 {
            src.push_str("    f3(amount)\n");
        }
        src.push_str("end)\n");
        let started = std::time::Instant::now();
        let a = run(&src);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(
            !a.complete,
            "an exhausted handler must fall back to heuristics"
        );
    }

    #[test]
    fn guards_on_a_derived_cost_count_for_the_quantity() {
        // The balance check rejects a NaN or infinite cost, and `cost` is `qty` times a
        // server price, so `qty` cannot be NaN or infinite when it reaches the grant.
        let src = r#"
Remote.OnServerEvent:Connect(function(player, itemId, qty)
    if typeof(qty) ~= "number" then return end
    local cost = Catalog[itemId].Price * qty
    if cost ~= cost or cost <= 0 or player.Coins < cost then return end
    player.Coins -= cost
    Inventory.Grant(player, itemId, qty)
end)
"#;
        assert!(rules(src).is_empty(), "{:?}", rules(src));

        // Only a NaN check on `cost`: NaN is ruled out for `qty`, infinity is not.
        let src = r#"
Remote.OnServerEvent:Connect(function(player, itemId, qty)
    local cost = Catalog[itemId].Price * qty
    if cost ~= cost then return end
    Inventory.Grant(player, itemId, qty)
end)
"#;
        let r = rules(src);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            r[0].3,
            [
                "UNTRUSTED_TYPE",
                "MAY_BE_INF",
                "MAY_BE_NEGATIVE",
                "MAY_BE_FRACTIONAL"
            ]
        );
    }

    #[test]
    fn non_relational_derivations_do_not_carry_guards_back() {
        // `total / qty` is 0 for an infinite `qty`, `qty ^ 0` is 1 for NaN, and a
        // string or a function result says nothing about `qty`.
        for derived in [
            "100 / qty",
            "qty ^ 0",
            "tostring(qty)",
            "lookupPrice(qty)",
            "qty .. \"\"",
        ] {
            let src = format!(
                r#"
Remote.OnServerEvent:Connect(function(player, qty)
    local d = {derived}
    if d ~= d or d <= 0 or d > 1000 then return end
    Inventory.Grant(player, qty)
end)
"#
            );
            let r = rules(&src);
            assert_eq!(r.len(), 1, "{derived}: {r:?}");
            assert!(
                r[0].3.iter().any(|l| l == "MAY_BE_NAN"),
                "{derived}: {:?}",
                r[0].3
            );
        }
    }

    #[test]
    fn comparison_between_two_values_constrains_both() {
        // `qty <= stock` rules out NaN for `qty` even though `stock` is on the right.
        let src = r#"
Remote.OnServerEvent:Connect(function(player, qty)
    if typeof(qty) ~= "number" or qty < 1 then return end
    if not (stock >= qty) then return end
    Inventory.Grant(player, qty)
end)
"#;
        assert!(rules(src).is_empty(), "{:?}", rules(src));
    }

    fn with_modules(
        src: &str,
        modules: &[(&str, &str)],
    ) -> Vec<(AstRule, usize, String, Vec<String>)> {
        let lookup = |path: &str| {
            modules
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, s)| s.to_string())
        };
        analyze_in_project(
            src,
            "ServerScriptService/Shop",
            &[],
            &lookup,
            &|_| Vec::new(),
            &[],
        )
        .expect("parses")
        .findings
        .into_iter()
        .map(|f| (f.rule, f.line, f.target, f.remaining_taint))
        .collect()
    }

    #[test]
    fn instance_paths_follow_services_aliases_and_parents() {
        let src = r#"
local SS = game:GetService("ServerStorage")
local Modules = SS:WaitForChild("Modules")
local A = require(Modules.Shop)
local B = require(game.ReplicatedStorage["Shared"].Util)
local C = require(script.Parent.Config)
local D = require(workspace.Lib)
local E = require(1482910421)
local F = require(Modules:FindFirstChild("Deep", true))
"#;
        crate::parse_guard::with_parsed_ast(src, |ast| {
            let p = Program::new(vec![(ast, "ServerScriptService/Economy/Shop")]);
            let mut imports: Vec<(String, String)> = p.units[0]
                .imports
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            imports.sort();
            assert_eq!(
                imports,
                [
                    ("A".into(), "ServerStorage/Modules/Shop".into()),
                    ("B".into(), "ReplicatedStorage/Shared/Util".into()),
                    ("C".into(), "ServerScriptService/Economy/Config".into()),
                    ("D".into(), "Workspace/Lib".into()),
                ]
            );
        })
        .expect("parses");
    }

    const SHOP_HANDLER: &str = r#"local ServerStorage = game:GetService("ServerStorage")
local Shop = require(ServerStorage.Modules.Shop)

Remote.OnServerEvent:Connect(function(player, qty)
    Shop.Process(player, qty)
end)
"#;

    #[test]
    fn taint_is_followed_into_required_modules() {
        // `Process` does not read like an economy call; the sink is inside the module.
        let module = r#"local Shop = {}
local function charge(player, n)
    player.Data.Coins -= n * 10
end
function Shop.Process(player, n)
    charge(player, n)
end
return Shop
"#;
        let r = with_modules(SHOP_HANDLER, &[("ServerStorage/Modules/Shop", module)]);
        let economy: Vec<_> = r.iter().filter(|f| f.0 == AstRule::Economy).collect();
        assert_eq!(economy.len(), 1, "{r:?}");
        assert_eq!((economy[0].1, economy[0].2.as_str()), (5, "qty"));

        // Without the module the call is opaque and nothing is reported.
        assert!(with_modules(SHOP_HANDLER, &[]).is_empty());

        // A guard inside the module covers the value on its way to the sink, and a
        // same-named function in the handler script is not mistaken for the module's.
        let guarded = r#"local M = {}
local function charge(player, n)
    if typeof(n) ~= "number" or n ~= n or n < 1 or n > 100 then return end
    player.Data.Coins -= n * 10
end
M.Process = function(player, n) charge(player, n) end
return M
"#;
        let handler = format!("{SHOP_HANDLER}local function charge(p, n) p.Data.Coins -= n end\n");
        assert!(
            with_modules(&handler, &[("ServerStorage/Modules/Shop", guarded)]).is_empty(),
            "{:?}",
            with_modules(&handler, &[("ServerStorage/Modules/Shop", guarded)])
        );
        let unguarded = guarded.replace(
            "    if typeof(n) ~= \"number\" or n ~= n or n < 1 or n > 100 then return end\n",
            "",
        );
        assert_eq!(
            with_modules(&handler, &[("ServerStorage/Modules/Shop", &unguarded)]).len(),
            1
        );
    }

    #[test]
    fn module_validators_and_method_exports_are_honoured() {
        let handler = r#"local RS = game:GetService("ReplicatedStorage")
local Validate = require(RS.Shared.Validate)
local Inventory = require(RS.Shared.Inventory)

Remote.OnServerEvent:Connect(function(player, qty)
    if not Validate.quantity(qty) then return end
    Inventory:Grant(player, qty)
end)
"#;
        let validate = r#"local function quantity(n)
    if typeof(n) ~= "number" then return false end
    return n == n and n > 0 and n < 100 and math.floor(n) == n
end
return { quantity = quantity }
"#;
        let inventory = r#"local Inventory = {}
function Inventory:Grant(player, n)
    player.Data.Gems += n
end
return Inventory
"#;
        let mods = [
            ("ReplicatedStorage/Shared/Validate", validate),
            ("ReplicatedStorage/Shared/Inventory", inventory),
        ];
        assert!(
            with_modules(handler, &mods).is_empty(),
            "{:?}",
            with_modules(handler, &mods)
        );
        // The same handler with no validator call is reported through the method.
        let unguarded = handler.replace("    if not Validate.quantity(qty) then return end\n", "");
        let r = with_modules(&unguarded, &mods);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            (r[0].0, r[0].1, r[0].2.as_str()),
            (AstRule::Economy, 6, "qty")
        );
    }

    #[test]
    fn economy_named_module_call_without_a_reachable_sink_still_counts() {
        // `Grant` stores through a wrapper the engine does not model; the name keeps
        // the call a sink, as it was before modules were followed.
        let handler = r#"local Inventory = require(game.ServerStorage.Inventory)
Remote.OnServerEvent:Connect(function(player, qty)
    Inventory.Grant(player, qty)
end)
"#;
        let module = r#"local Inventory = {}
function Inventory.Grant(player, n)
    Wrapper.store(player, n)
end
return Inventory
"#;
        let r = with_modules(handler, &[("ServerStorage/Inventory", module)]);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!((r[0].1, r[0].2.as_str()), (3, "qty"));
    }

    #[test]
    fn nested_and_cyclic_requires_are_bounded() {
        let handler = r#"local A = require(game.ServerStorage.A)
Remote.OnServerEvent:Connect(function(player, qty)
    A.run(player, qty)
end)
"#;
        let a = r#"local B = require(game.ServerStorage.B)
local A = {}
function A.run(p, n) B.run(p, n) end
return A
"#;
        let b = r#"local A = require(game.ServerStorage.A)
local B = {}
function B.run(p, n) p.Data.Coins += n end
return B
"#;
        let r = with_modules(handler, &[("ServerStorage/A", a), ("ServerStorage/B", b)]);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!((r[0].0, r[0].1), (AstRule::Economy, 3));
    }

    #[test]
    fn leaderstats_values_and_currency_attributes_are_economy_sinks() {
        for sink in [
            "player.leaderstats.Coins.Value -= qty * 10",
            "player.leaderstats.Gems.Value = player.leaderstats.Gems.Value + qty",
            "player:SetAttribute(\"Cash\", player:GetAttribute(\"Cash\") + qty)",
        ] {
            let src =
                format!("Remote.OnServerEvent:Connect(function(player, qty)\n    {sink}\nend)\n");
            let r = rules(&src);
            assert_eq!(r.len(), 1, "{sink}: {r:?}");
            assert_eq!((r[0].0, r[0].2.as_str()), (AstRule::Economy, "qty"));
        }
        // A non-currency value object is not a sink.
        let src = "Remote.OnServerEvent:Connect(function(player, qty)\n    player.Settings.Volume.Value = qty\nend)\n";
        assert!(rules(src).is_empty());
    }

    #[test]
    fn unparseable_source_returns_none() {
        assert!(analyze("local = = =", &[]).is_none());
    }
}
