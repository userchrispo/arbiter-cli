//! What the fuzzer needs to know about a real game before it fires anything.
//!
//! The scanner reports surfaces by the variable that holds them (`intent`), which is
//! not what a client finds in `ReplicatedStorage` (`TowNet.Intent`). Many games also
//! route every client action through one remote with an action string checked
//! against an allow-list, so a probe action is dropped before any handler runs.
//! This module derives, from the game's own source:
//!
//! - the real instance name (and folder) of each remote,
//! - for dispatcher remotes, the action strings the game accepts and the handler
//!   each action reaches,
//! - the shape of each payload (scalar kind, table fields, literals it is compared
//!   with, values the server sent that must be echoed back),
//! - which player attributes hold economy values worth watching.
//!
//! It works on tokens (see [`crate::luau_lex`]) and only ever adds facts: when a
//! pattern is not recognised the fuzzer falls back to its generic behaviour.

use crate::luau_lex::{
    call_args, dotted_chain_at, dotted_chain_before, index_functions, last_segment, matching_close,
    tokenize, FuncDef, Tk, Token,
};
use arbiter_adapters::{AdapterKind, DiscoveredRemote};
use arbiter_dom::{ExecContext, ProjectGraph};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How deep the payload analysis follows a payload that is passed on to another function.
const MAX_FORWARD_DEPTH: usize = 3;
/// Most literals kept per value (allow-lists can be long; the harness needs a few).
const MAX_LITERALS: usize = 32;

const REMOTE_CLASSES: [&str; 3] = ["RemoteEvent", "RemoteFunction", "UnreliableRemoteEvent"];

/// Words that mark a player attribute or stat as part of the game's economy.
/// Matched against whole camel-case segments of the name (`FuelPower` -> fuel, power).
pub const ECONOMY_WORDS: [&str; 22] = [
    "cash", "coin", "gem", "money", "gold", "silver", "credit", "token", "buck", "diamond",
    "crystal", "shard", "fuel", "power", "xp", "point", "ticket", "star", "energy", "robux",
    "dollar", "currency",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ValueKind {
    /// Nothing tells us what the handler expects.
    #[default]
    Unknown,
    /// The handler takes no value here (it has no such parameter).
    Absent,
    Number,
    String,
    Boolean,
    Table,
}

/// What a handler does with one value it receives from the client.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ValueShape {
    #[serde(default)]
    pub kind: ValueKind,
    /// Fields read from it when it is a table.
    #[serde(default)]
    pub fields: Vec<FieldShape>,
    /// Number literals it is compared with (range checks, valid indices).
    #[serde(default)]
    pub numbers: Vec<f64>,
    /// String literals it is compared with or looked up in (valid ids, actions).
    #[serde(default)]
    pub strings: Vec<String>,
    /// Name of a value the server sent the client that this must match
    /// (`payload.seq == entry.seq` -> "seq").
    #[serde(default)]
    pub echo: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FieldShape {
    pub name: String,
    pub shape: ValueShape,
}

/// How the instance name of a remote was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NameSource {
    /// A remote instance with this exact name exists in the place file.
    PlaceInstance,
    /// The handler's variable was bound by a lookup such as `Net.remote("Intent")`
    /// or `Folder:WaitForChild("Intent")`.
    LookupLiteral,
    /// A remote contract table (`Intent = "RemoteEvent"`) or `Instance.new` names it.
    ContractTable,
    /// Only a case-insensitive match against a place instance.
    CaseInsensitiveMatch,
    /// Nothing better was found; the scanner's surface name is used as is.
    #[default]
    SurfaceName,
}

/// One remote the harness will look up and fire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTarget {
    /// The name the scanner reported (often the variable holding the remote).
    pub surface_name: String,
    /// The instance name to look for in `ReplicatedStorage`.
    pub instance_name: String,
    #[serde(default)]
    pub name_source: NameSource,
    /// Folder the remote lives in, when known (`TowNet`).
    #[serde(default)]
    pub container: Option<String>,
    #[serde(default)]
    pub class_name: Option<String>,
    pub adapter: AdapterKind,
    #[serde(default)]
    pub handler_path: String,
    #[serde(default)]
    pub handler_line: usize,
    /// Shapes of the arguments after `player`, for remotes without action dispatch.
    #[serde(default)]
    pub args: Vec<ValueShape>,
    #[serde(default)]
    pub dispatch: Option<Dispatch>,
}

/// A remote whose first argument picks one of many handlers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dispatch {
    /// Name of the allow-list table the action is checked against, if any.
    #[serde(default)]
    pub allow_list: Option<String>,
    #[serde(default)]
    pub actions: Vec<ActionTarget>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionTarget {
    pub name: String,
    /// The game accepts this action (it is in the allow-list, or there is none).
    pub accepted: bool,
    /// Where the handler for this action starts (`path:line`), when found.
    #[serde(default)]
    pub handler: Option<String>,
    #[serde(default)]
    pub payload: ValueShape,
}

/// Everything the fuzzer derived from the game's source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GameModel {
    #[serde(default)]
    pub remotes: Vec<RemoteTarget>,
    /// Player attributes (and configured invariants) the harness watches.
    #[serde(default)]
    pub economy_stats: Vec<String>,
}

impl GameModel {
    pub fn accepted_action_count(&self) -> usize {
        self.remotes
            .iter()
            .filter_map(|r| r.dispatch.as_ref())
            .map(|d| d.actions.iter().filter(|a| a.accepted).count())
            .sum()
    }
}

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

impl ValueShape {
    fn of(kind: ValueKind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    fn set_kind(&mut self, kind: ValueKind) {
        match (self.kind, kind) {
            (_, ValueKind::Unknown) => {}
            (ValueKind::Unknown | ValueKind::Absent, k) => self.kind = k,
            // A table check wins over scalar hints gathered from its fields.
            (_, ValueKind::Table) => self.kind = ValueKind::Table,
            _ => {}
        }
    }

    fn add_number(&mut self, n: f64) {
        if n.is_finite() && !self.numbers.contains(&n) && self.numbers.len() < MAX_LITERALS {
            self.numbers.push(n);
        }
    }

    fn add_string(&mut self, s: &str) {
        if is_safe_literal(s)
            && !self.strings.iter().any(|x| x == s)
            && self.strings.len() < MAX_LITERALS
        {
            self.strings.push(s.to_string());
        }
    }

    fn field_mut(&mut self, name: &str) -> &mut ValueShape {
        if let Some(pos) = self.fields.iter().position(|f| f.name == name) {
            return &mut self.fields[pos].shape;
        }
        self.fields.push(FieldShape {
            name: name.to_string(),
            shape: ValueShape::default(),
        });
        &mut self.fields.last_mut().expect("just pushed").shape
    }

    /// Folds in what the game's own client sends. A client-side `x.y` argument is only
    /// taken as a value to echo when the server analysis found nothing better: the
    /// client may just be passing its own local state.
    fn merge_client(&mut self, client: &ValueShape) {
        let mut c = client.clone();
        if self.kind == ValueKind::Absent && client.kind == ValueKind::Absent {
            return;
        }
        if self.kind != ValueKind::Unknown || self.echo.is_some() {
            c.echo = None;
        }
        for f in &mut c.fields {
            let known = self
                .fields
                .iter()
                .find(|x| x.name == f.name)
                .is_some_and(|x| x.shape.kind != ValueKind::Unknown || x.shape.echo.is_some());
            if known {
                f.shape.echo = None;
            }
        }
        self.merge(&c);
    }

    /// Folds what another observation of the same value found into this one.
    pub fn merge(&mut self, other: &ValueShape) {
        if self.kind == ValueKind::Absent && other.kind != ValueKind::Absent {
            self.kind = ValueKind::Unknown;
        }
        self.set_kind(other.kind);
        for n in &other.numbers {
            self.add_number(*n);
        }
        for s in &other.strings {
            self.add_string(s);
        }
        if self.echo.is_none() {
            self.echo.clone_from(&other.echo);
        }
        for f in &other.fields {
            self.field_mut(&f.name).merge(&f.shape);
        }
        if !self.fields.is_empty() {
            self.set_kind(ValueKind::Table);
        }
    }
}

/// Literals the harness may embed verbatim: identifier-like ids and action names.
pub(crate) fn is_safe_literal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.' | ':' | '/'))
}

fn parse_number(text: &str) -> Option<f64> {
    let t = text.replace('_', "");
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().map(|v| v as f64);
    }
    if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return u64::from_str_radix(bin, 2).ok().map(|v| v as f64);
    }
    t.parse::<f64>().ok()
}

/// Splits `FuelPower` / `fuel_power` / `GEMS` into lowercase words.
fn name_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let boundary = c.is_ascii_uppercase()
            && i > 0
            && (chars[i - 1].is_ascii_lowercase()
                || chars
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_lowercase() && chars[i - 1].is_ascii_uppercase()));
        if boundary && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// True when a stat or attribute name looks like part of the economy.
pub fn is_economy_name(name: &str) -> bool {
    name_words(name).iter().any(|w| {
        let singular = w.strip_suffix('s').unwrap_or(w);
        ECONOMY_WORDS.contains(&w.as_str()) || ECONOMY_WORDS.contains(&singular)
    })
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

struct Src {
    id: String,
    roblox_path: String,
    client: bool,
    tokens: Vec<Token>,
    funcs: Vec<FuncDef>,
}

fn is_client_script(exec: ExecContext, roblox_path: &str) -> bool {
    if exec == ExecContext::Client {
        return true;
    }
    // ModuleScripts under the client containers only ever run on a client.
    let p = roblox_path.replace('\\', "/");
    [
        "StarterPlayerScripts",
        "StarterCharacterScripts",
        "StarterGui",
        "ReplicatedFirst",
        "src/client",
    ]
    .iter()
    .any(|root| p.contains(root))
}

struct Analyzer<'a> {
    srcs: &'a [Src],
}

/// Builds the game model. `graph` may be `None` (e.g. a report loaded from JSON), in
/// which case only the scanner's own surface data is used.
pub fn derive_game_model(graph: Option<&ProjectGraph>, remotes: &[DiscoveredRemote]) -> GameModel {
    let srcs: Vec<Src> = graph
        .map(|g| {
            g.scripts
                .iter()
                .filter(|s| !s.disabled)
                .map(|s| {
                    let tokens = tokenize(&s.source);
                    let funcs = index_functions(&tokens);
                    Src {
                        id: s.id.clone(),
                        roblox_path: s.roblox_path.clone(),
                        client: is_client_script(s.exec_context, &s.roblox_path),
                        tokens,
                        funcs,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let an = Analyzer { srcs: &srcs };
    let contracts = an.collect_contracts();
    let client_calls = an.collect_client_calls();

    // Adapters that follow dispatch tables also list each action as its own surface
    // ("Intent:BuyHook") and a contracts entry as a Definition of the same remote.
    // Those are rows of one real remote, so they are folded into it, not fired at.
    let handler_names: std::collections::BTreeSet<&str> = remotes
        .iter()
        .filter(|r| r.origin == arbiter_adapters::SurfaceOrigin::Handler)
        .map(|r| r.name.as_str())
        .collect();
    let mut action_rows: Vec<(&str, &str, &DiscoveredRemote)> = Vec::new();
    let mut model = GameModel::default();
    let mut seen = std::collections::BTreeSet::new();
    for r in remotes {
        if let Some((base, action)) = r.name.split_once(':') {
            if handler_names.contains(base) && !action.is_empty() {
                action_rows.push((base, action, r));
                continue;
            }
        }
        if r.origin != arbiter_adapters::SurfaceOrigin::Handler
            && handler_names.contains(r.name.as_str())
        {
            continue;
        }
        if !seen.insert((
            r.name.clone(),
            format!("{:?}", r.adapter),
            r.source_path.clone(),
        )) {
            continue;
        }
        model
            .remotes
            .push(an.build_target(graph, r, &contracts, &client_calls));
    }
    for (base, action, row) in action_rows {
        let Some(t) = model.remotes.iter_mut().find(|t| t.surface_name == base) else {
            continue;
        };
        let d = t.dispatch.get_or_insert_with(Dispatch::default);
        if d.actions.iter().any(|a| a.name == action) || !is_safe_literal(action) {
            continue;
        }
        let accepted = d.allow_list.is_none();
        d.actions.push(ActionTarget {
            name: action.to_string(),
            accepted,
            handler: Some(format!("{}:{}", row.source_path, row.line)),
            payload: ValueShape::default(),
        });
    }
    // Two handlers for the same instance (rare) stay separate targets; identical
    // instance + dispatch duplicates collapse.
    let mut uniq = std::collections::BTreeSet::new();
    model.remotes.retain(|t| {
        uniq.insert((
            t.instance_name.clone(),
            t.container.clone(),
            format!("{:?}", t.adapter),
            t.handler_path.clone(),
            t.handler_line,
        ))
    });

    let mut stats: Vec<String> = Vec::new();
    if let Some(g) = graph {
        for inv in &g.config.conservation_invariants {
            if is_safe_literal(inv) && !stats.contains(inv) {
                stats.push(inv.clone());
            }
        }
    }
    for name in an.collect_economy_attributes() {
        if !stats.contains(&name) {
            stats.push(name);
        }
    }
    model.economy_stats = stats;
    model
}

#[derive(Debug, Clone)]
struct Contract {
    name: String,
    class: String,
    container: Option<String>,
    to_client: bool,
}

impl<'a> Analyzer<'a> {
    // ---------------- remote names ----------------

    /// `Name = "RemoteEvent"` table entries and `Instance.new("RemoteEvent")` + `.Name = "X"`.
    fn collect_contracts(&self) -> Vec<Contract> {
        let mut out = Vec::new();
        for src in self.srcs {
            let t = &src.tokens;
            let folder = folder_name_in(t);
            for i in 0..t.len() {
                // Name = "RemoteEvent" inside a table constructor
                if t[i].kind == Tk::Str
                    && REMOTE_CLASSES.contains(&t[i].text.as_str())
                    && i >= 2
                    && t[i - 1].sym("=")
                    && t[i - 2].kind == Tk::Ident
                    && (i < 3 || t[i - 3].sym("{") || t[i - 3].sym(","))
                {
                    let group = enclosing_table_name(t, i - 2).unwrap_or_default();
                    let g = group.to_ascii_lowercase();
                    out.push(Contract {
                        name: t[i - 2].text.clone(),
                        class: t[i].text.clone(),
                        container: folder.clone(),
                        to_client: g.contains("toclient") || g.contains("s2c"),
                    });
                }
                // Instance.new("RemoteEvent") ... .Name = "X"
                if t[i].kw("Instance")
                    && t.get(i + 1).is_some_and(|x| x.sym("."))
                    && t.get(i + 2).is_some_and(|x| x.kw("new"))
                    && t.get(i + 3).is_some_and(|x| x.sym("("))
                    && t.get(i + 4).is_some_and(|x| {
                        x.kind == Tk::Str && REMOTE_CLASSES.contains(&x.text.as_str())
                    })
                {
                    let end = (i + 40).min(t.len());
                    for j in i + 5..end.saturating_sub(2) {
                        if t[j].sym(".")
                            && t[j + 1].kw("Name")
                            && t[j + 2].sym("=")
                            && t.get(j + 3).is_some_and(|x| x.kind == Tk::Str)
                        {
                            out.push(Contract {
                                name: t[j + 3].text.clone(),
                                class: t[i + 4].text.clone(),
                                container: folder.clone(),
                                to_client: false,
                            });
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn build_target(
        &self,
        graph: Option<&ProjectGraph>,
        r: &DiscoveredRemote,
        contracts: &[Contract],
        client_calls: &BTreeMap<String, ValueShape>,
    ) -> RemoteTarget {
        let mut target = RemoteTarget {
            surface_name: r.name.clone(),
            instance_name: r.name.clone(),
            name_source: NameSource::SurfaceName,
            container: None,
            class_name: None,
            adapter: r.adapter,
            handler_path: r.source_path.clone(),
            handler_line: r.line,
            args: r
                .params
                .iter()
                .skip(1)
                .map(|_| ValueShape::default())
                .collect(),
            dispatch: None,
        };
        let is_remote = matches!(
            r.adapter,
            AdapterKind::RawRemoteEvent
                | AdapterKind::RawRemoteFunction
                | AdapterKind::UnreliableRemoteEvent
        );
        if !is_remote {
            return target;
        }
        let src_idx = self.srcs.iter().position(|s| s.id == r.script_id);
        self.resolve_instance_name(graph, r, src_idx, contracts, &mut target);

        let Some(si) = src_idx else {
            return target;
        };
        let Some(fi) = self.handler_func(si, r.line) else {
            return target;
        };
        let func = &self.srcs[si].funcs[fi];
        target.handler_line = self.srcs[si].tokens[func.kw].line;
        let rest: Vec<String> = func.params.iter().skip(1).cloned().collect();
        target.args = (0..rest.len())
            .map(|k| self.analyze_param(si, fi, k + 1, MAX_FORWARD_DEPTH))
            .collect();
        if let Some(dispatch) = self.detect_dispatch(si, fi, client_calls) {
            target.dispatch = Some(dispatch);
            target.args.clear();
        }
        target
    }

    fn resolve_instance_name(
        &self,
        graph: Option<&ProjectGraph>,
        r: &DiscoveredRemote,
        src_idx: Option<usize>,
        contracts: &[Contract],
        target: &mut RemoteTarget,
    ) {
        let place: &[arbiter_dom::RemoteNode] = graph.map(|g| g.remotes.as_slice()).unwrap_or(&[]);
        let apply_place = |target: &mut RemoteTarget, node: &arbiter_dom::RemoteNode| {
            target.instance_name = node.name.clone();
            target.class_name = Some(node.class_name.clone());
            target.container = parent_segment(&node.roblox_path);
        };
        if let Some(node) = place.iter().find(|n| n.name == r.name) {
            apply_place(target, node);
            target.name_source = NameSource::PlaceInstance;
            return;
        }
        let literal = src_idx.and_then(|si| lookup_literal_for(&self.srcs[si].tokens, &r.name));
        if let Some(lit) = literal {
            target.instance_name = lit.clone();
            target.name_source = NameSource::LookupLiteral;
            if let Some(node) = place.iter().find(|n| n.name == lit) {
                apply_place(target, node);
            } else if let Some(c) = contracts.iter().find(|c| c.name == lit) {
                target.class_name = Some(c.class.clone());
                target.container.clone_from(&c.container);
            }
            return;
        }
        let lower = r.name.to_ascii_lowercase();
        if let Some(c) = contracts
            .iter()
            .filter(|c| !c.to_client)
            .find(|c| c.name.to_ascii_lowercase() == lower)
        {
            target.instance_name = c.name.clone();
            target.class_name = Some(c.class.clone());
            target.container.clone_from(&c.container);
            target.name_source = NameSource::ContractTable;
            return;
        }
        if let Some(node) = place.iter().find(|n| n.name.to_ascii_lowercase() == lower) {
            apply_place(target, node);
            target.name_source = NameSource::CaseInsensitiveMatch;
        }
    }

    /// The function that handles the surface found at `line`.
    fn handler_func(&self, si: usize, line: usize) -> Option<usize> {
        let src = &self.srcs[si];
        if let Some(fi) = src
            .funcs
            .iter()
            .position(|f| src.tokens[f.kw].line == line && f.name.is_none())
        {
            return Some(fi);
        }
        // `remote.OnServerEvent:Connect(onBuy)` / `remote.OnServerInvoke = onBuy`
        let t = &src.tokens;
        for i in 0..t.len() {
            if t[i].line != line {
                continue;
            }
            let callee = if (t[i].kw("Connect") || t[i].kw("Once"))
                && t.get(i + 1).is_some_and(|x| x.sym("("))
            {
                dotted_chain_at(t, i + 2).map(|(n, _)| n)
            } else if t[i].kw("OnServerInvoke") && t.get(i + 1).is_some_and(|x| x.sym("=")) {
                dotted_chain_at(t, i + 2).map(|(n, _)| n)
            } else {
                None
            };
            if let Some(name) = callee {
                if let Some((s, f)) = self.resolve_func(si, &name) {
                    if s == si {
                        return Some(f);
                    }
                }
            }
        }
        src.funcs.iter().position(|f| src.tokens[f.kw].line == line)
    }

    /// Finds a named function, preferring the calling script, then any script with
    /// the exact dotted name, then a unique match on the last name segment.
    fn resolve_func(&self, from: usize, name: &str) -> Option<(usize, usize)> {
        let find_exact = |si: usize| {
            self.srcs[si]
                .funcs
                .iter()
                .position(|f| f.name.as_deref() == Some(name))
                .map(|fi| (si, fi))
        };
        if let Some(hit) = find_exact(from) {
            return Some(hit);
        }
        for (si, src) in self.srcs.iter().enumerate() {
            if si != from && !src.client {
                if let Some(hit) = find_exact(si) {
                    return Some(hit);
                }
            }
        }
        let last = last_segment(name);
        let mut hits = Vec::new();
        for (si, src) in self.srcs.iter().enumerate() {
            if src.client && si != from {
                continue;
            }
            for (fi, f) in src.funcs.iter().enumerate() {
                if f.last_name() == Some(last) {
                    hits.push((si, fi));
                }
            }
        }
        if let Some(local) = hits.iter().find(|(si, _)| *si == from) {
            return Some(*local);
        }
        (hits.len() == 1).then(|| hits[0])
    }

    // ---------------- dispatch ----------------

    fn detect_dispatch(
        &self,
        si: usize,
        fi: usize,
        client_calls: &BTreeMap<String, ValueShape>,
    ) -> Option<Dispatch> {
        let src = &self.srcs[si];
        let func = &src.funcs[fi];
        let action = func.params.get(1)?.clone();
        let payload_param = func.params.get(2).cloned();
        let t = &src.tokens;

        let mut allow_list: Option<String> = None;
        let mut allowed: Vec<String> = Vec::new();
        let mut compared: Vec<String> = Vec::new();
        let mut registries: Vec<String> = Vec::new();

        for i in func.body_start..func.body_end {
            if !is_bare_use(t, i, &action) {
                continue;
            }
            // table.find(List, action)
            if i >= 2 && t[i - 1].sym(",") {
                if let Some(open) = enclosing_call_open(t, i) {
                    if dotted_chain_before(t, open).as_deref() == Some("table.find") {
                        let args = call_args(t, open);
                        if let Some(&(a0, b0)) = args.first() {
                            if let Some((list, end)) = dotted_chain_at(t, a0) {
                                if end == b0 {
                                    allow_list = Some(list.clone());
                                    if let Some((strs, _)) = self.table_literal(last_segment(&list))
                                    {
                                        allowed = strs;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // action == "Name"
            if let Some(next) = t.get(i + 1) {
                if (next.sym("==") || next.sym("~="))
                    && t.get(i + 2).is_some_and(|x| x.kind == Tk::Str)
                {
                    compared.push(t[i + 2].text.clone());
                }
            }
            // Tbl[action]
            if i >= 2 && t[i - 1].sym("[") && t.get(i + 1).is_some_and(|x| x.sym("]")) {
                if let Some(tbl) = dotted_chain_before(t, i - 1) {
                    let tbl = last_segment(&tbl).to_string();
                    if self.is_registry_table(si, &tbl) {
                        registries.push(tbl);
                    } else if allow_list.is_none() {
                        if let Some((strs, keys)) = self.table_literal(&tbl) {
                            allow_list = Some(tbl);
                            allowed = if keys.is_empty() { strs } else { keys };
                        }
                    }
                }
            }
        }
        // An allow-list alone only validates the first argument (`BuyItem(player, itemId)`
        // checked against a catalog): that is a plain argument, not dispatch.
        if compared.is_empty() && registries.is_empty() {
            return None;
        }

        // Which argument of the registered handler receives the payload.
        let handler_arg = payload_param
            .as_deref()
            .and_then(|p| forwarded_arg_index(t, func, p))
            .unwrap_or(1);

        let mut actions: Vec<ActionTarget> = Vec::new();
        let push = |actions: &mut Vec<ActionTarget>, name: &str| -> usize {
            if let Some(pos) = actions.iter().position(|a| a.name == name) {
                return pos;
            }
            actions.push(ActionTarget {
                name: name.to_string(),
                accepted: allow_list.is_none() || allowed.iter().any(|a| a == name),
                handler: None,
                payload: ValueShape::of(ValueKind::Unknown),
            });
            actions.len() - 1
        };
        for a in &allowed {
            if is_safe_literal(a) {
                push(&mut actions, a);
            }
        }
        for reg in &registries {
            for (name, hsi, hfi) in self.registrations(si, reg) {
                if !is_safe_literal(&name) {
                    continue;
                }
                let pos = push(&mut actions, &name);
                if let Some(hfi) = hfi {
                    let hsrc = &self.srcs[hsi];
                    let hf = &hsrc.funcs[hfi];
                    actions[pos].handler =
                        Some(format!("{}:{}", hsrc.roblox_path, hsrc.tokens[hf.kw].line));
                    let shape = if hf.params.len() <= handler_arg {
                        ValueShape::of(ValueKind::Absent)
                    } else {
                        self.analyze_param(hsi, hfi, handler_arg, MAX_FORWARD_DEPTH)
                    };
                    actions[pos].payload = shape;
                }
            }
        }
        if !compared.is_empty() {
            // `if action == "X"` dispatch: the payload is handled inline.
            let inline = match func.params.get(2) {
                Some(_) => self.analyze_param(si, fi, 2, MAX_FORWARD_DEPTH),
                None => ValueShape::of(ValueKind::Absent),
            };
            for c in &compared {
                if is_safe_literal(c) {
                    let pos = push(&mut actions, c);
                    if actions[pos].handler.is_none() {
                        actions[pos].payload.merge(&inline);
                    }
                }
            }
        }
        for a in &mut actions {
            if let Some(client) = client_calls.get(&a.name) {
                a.payload.merge_client(client);
            }
        }
        Some(Dispatch {
            allow_list,
            actions,
        })
    }

    /// A table of handlers: filled with `Tbl[a] = b` in the script, or a constructor
    /// whose entries are functions (`Tbl = { Buy = function(...) end }`).
    fn is_registry_table(&self, si: usize, tbl: &str) -> bool {
        let t = &self.srcs[si].tokens;
        if !constructor_entries(t, tbl).is_empty() {
            return true;
        }
        (0..t.len()).any(|i| {
            t[i].kw(tbl)
                && (i == 0 || !t[i - 1].sym("."))
                && t.get(i + 1).is_some_and(|x| x.sym("["))
                && {
                    let close = matching_close(t, i + 1);
                    t.get(close + 1).is_some_and(|x| x.sym("="))
                        && t.get(close + 2).is_some_and(|x| !x.sym("="))
                }
        })
    }

    /// Actions written into registry table `tbl` (defined in script `si`): through a
    /// registrar function (`function M.onIntent(action, fn) tbl[action] = fn end`
    /// and its calls in any server script) or directly (`tbl["Buy"] = fn`).
    /// Returns (action, handler script, handler function).
    fn registrations(&self, si: usize, tbl: &str) -> Vec<(String, usize, Option<usize>)> {
        let mut out = Vec::new();
        let src = &self.srcs[si];
        let t = &src.tokens;
        // Registrar functions
        let mut registrars: Vec<(String, usize, usize)> = Vec::new();
        for f in &src.funcs {
            let Some(name) = f.last_name() else { continue };
            for i in f.body_start..f.body_end.saturating_sub(4) {
                if t[i].kw(tbl)
                    && t[i + 1].sym("[")
                    && t[i + 2].kind == Tk::Ident
                    && t[i + 3].sym("]")
                    && t[i + 4].sym("=")
                {
                    let key = f.params.iter().position(|p| *p == t[i + 2].text);
                    let val = t
                        .get(i + 5)
                        .and_then(|v| f.params.iter().position(|p| *p == v.text));
                    if let (Some(k), Some(v)) = (key, val) {
                        let offset = usize::from(f.params.first().is_some_and(|p| p == "self"));
                        registrars.push((name.to_string(), k - offset, v - offset));
                    }
                }
            }
        }
        // Direct entries: tbl["X"] = fn / tbl.X = fn
        for i in 0..t.len().saturating_sub(4) {
            if !t[i].kw(tbl) || (i > 0 && t[i - 1].sym(".")) {
                continue;
            }
            let (key, eq) = if t[i + 1].sym("[") && t[i + 2].kind == Tk::Str && t[i + 3].sym("]") {
                (t[i + 2].text.clone(), i + 4)
            } else if t[i + 1].sym(".") && t[i + 2].kind == Tk::Ident {
                (t[i + 2].text.clone(), i + 3)
            } else {
                continue;
            };
            if !t.get(eq).is_some_and(|x| x.sym("=")) || t.get(eq + 1).is_some_and(|x| x.sym("=")) {
                continue;
            }
            let handler = self.handler_expr(si, eq + 1, t.len());
            out.push((key, handler.map_or(si, |h| h.0), handler.map(|h| h.1)));
        }
        for (key, start, end) in constructor_entries(t, tbl) {
            if let Some((hsi, hfi)) = self.handler_expr(si, start, end) {
                out.push((key, hsi, Some(hfi)));
            }
        }
        if registrars.is_empty() {
            return out;
        }
        for (hsi, hsrc) in self.srcs.iter().enumerate() {
            if hsrc.client {
                continue;
            }
            let ht = &hsrc.tokens;
            for i in 0..ht.len() {
                let Some((_, key_arg, fn_arg)) = registrars.iter().find(|(n, _, _)| ht[i].kw(n))
                else {
                    continue;
                };
                if !ht.get(i + 1).is_some_and(|x| x.sym("(")) {
                    continue;
                }
                // Skip the registrar's own definition (`function M.onIntent(`).
                if i >= 2 && ht[i - 2].kw("function") || i >= 1 && ht[i - 1].kw("function") {
                    continue;
                }
                let args = call_args(ht, i + 1);
                let (Some(&(ka, kb)), Some(&(fa, fb))) = (args.get(*key_arg), args.get(*fn_arg))
                else {
                    continue;
                };
                if kb != ka + 1 || ht[ka].kind != Tk::Str {
                    continue;
                }
                let handler = self.handler_expr(hsi, fa, fb);
                out.push((
                    ht[ka].text.clone(),
                    handler.map_or(hsi, |h| h.0),
                    handler.map(|h| h.1),
                ));
            }
        }
        out
    }

    /// Resolves a handler expression (an inline `function` or a dotted name).
    fn handler_expr(&self, si: usize, start: usize, end: usize) -> Option<(usize, usize)> {
        let t = &self.srcs[si].tokens;
        if t.get(start)?.kw("function") {
            let fi = self.srcs[si].funcs.iter().position(|f| f.kw == start)?;
            return Some((si, fi));
        }
        let (name, after) = dotted_chain_at(t, start)?;
        if after > end {
            return None;
        }
        self.resolve_func(si, &name)
    }

    // ---------------- payload shapes ----------------

    /// Shape of parameter `param` of function `fi` in script `si`.
    fn analyze_param(&self, si: usize, fi: usize, param: usize, depth: usize) -> ValueShape {
        let func = &self.srcs[si].funcs[fi];
        let Some(name) = func.params.get(param) else {
            return ValueShape::of(ValueKind::Absent);
        };
        if name == "..." {
            return ValueShape::default();
        }
        let mut shape = ValueShape::default();
        self.analyze_name(
            si,
            func.body_start,
            func.body_end,
            name,
            &mut shape,
            depth,
            true,
        );
        shape
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze_name(
        &self,
        si: usize,
        from: usize,
        to: usize,
        name: &str,
        shape: &mut ValueShape,
        depth: usize,
        allow_alias: bool,
    ) {
        let t = &self.srcs[si].tokens;
        let to = to.min(t.len());
        for i in from..to {
            if !is_bare_use(t, i, name) {
                continue;
            }
            // Field reads: P.f / P["f"]
            let field = if t.get(i + 1).is_some_and(|x| x.sym("."))
                && t.get(i + 2).is_some_and(|x| x.kind == Tk::Ident)
                && !t
                    .get(i + 3)
                    .is_some_and(|x| x.sym("(") || x.kind == Tk::Str || x.sym("{"))
            {
                Some((t[i + 2].text.clone(), i + 3))
            } else if t.get(i + 1).is_some_and(|x| x.sym("["))
                && t.get(i + 2).is_some_and(|x| x.kind == Tk::Str)
                && t.get(i + 3).is_some_and(|x| x.sym("]"))
            {
                Some((t[i + 2].text.clone(), i + 4))
            } else {
                None
            };
            if let Some((fname, end)) = field {
                if !is_safe_literal(&fname) {
                    continue;
                }
                shape.set_kind(ValueKind::Table);
                let fshape = shape.field_mut(&fname);
                self.value_rules(si, i, end, fshape);
                if allow_alias {
                    if let Some(alias) = local_alias(t, i, end) {
                        let mut tmp = fshape.clone();
                        self.analyze_name(si, end, to, &alias, &mut tmp, 0, false);
                        *shape.field_mut(&fname) = tmp;
                    }
                }
                continue;
            }
            self.value_rules(si, i, i + 1, shape);
            if allow_alias {
                if let Some(alias) = local_alias(t, i, i + 1) {
                    self.analyze_name(si, i + 1, to, &alias, shape, depth, false);
                }
            }
            if depth > 0 {
                self.follow_forward(si, i, shape, depth - 1);
            }
        }
    }

    /// Facts from the tokens around one use of a value spanning `[s, e)`.
    fn value_rules(&self, si: usize, s: usize, e: usize, shape: &mut ValueShape) {
        let t = &self.srcs[si].tokens;
        let prev = s.checked_sub(1).and_then(|k| t.get(k));
        let next = t.get(e);

        // type(v) == "number" / typeof(v) ~= "table"
        if prev.is_some_and(|p| p.sym("("))
            && s >= 2
            && (t[s - 2].kw("type") || t[s - 2].kw("typeof"))
            && (s < 3 || !t[s - 3].sym("."))
            && next.is_some_and(|n| n.sym(")"))
            && t.get(e + 1).is_some_and(|x| x.sym("==") || x.sym("~="))
        {
            if let Some(lit) = t.get(e + 2).filter(|x| x.kind == Tk::Str) {
                shape.set_kind(match lit.text.as_str() {
                    "number" => ValueKind::Number,
                    "string" => ValueKind::String,
                    "boolean" => ValueKind::Boolean,
                    "table" => ValueKind::Table,
                    _ => ValueKind::Unknown,
                });
            }
        }

        // v == literal / v ~= other
        if next.is_some_and(|n| n.sym("==") || n.sym("~=")) {
            self.equality_rhs(si, s, e, e + 1, shape);
        }
        if prev.is_some_and(|p| p.sym("==") || p.sym("~=")) && s >= 2 {
            match &t[s - 2] {
                x if x.kind == Tk::Str => {
                    shape.add_string(&x.text);
                    shape.set_kind(ValueKind::String);
                }
                x if x.kind == Tk::Number => {
                    if let Some(n) = parse_number(&x.text) {
                        shape.add_number(n);
                    }
                    shape.set_kind(ValueKind::Number);
                }
                _ => {}
            }
        }

        // Ordering comparisons and arithmetic
        let arith = |x: &Token| {
            x.kind == Tk::Sym
                && matches!(
                    x.text.as_str(),
                    "<" | ">" | "<=" | ">=" | "+" | "-" | "*" | "/" | "//" | "%" | "^"
                )
        };
        if let Some(n) = next.filter(|n| arith(n)) {
            shape.set_kind(ValueKind::Number);
            if matches!(n.text.as_str(), "<" | ">" | "<=" | ">=") {
                if let Some(v) = t.get(e + 1).filter(|x| x.kind == Tk::Number) {
                    if let Some(v) = parse_number(&v.text) {
                        shape.add_number(v);
                    }
                }
            }
        }
        if let Some(p) = prev.filter(|p| arith(p)) {
            // A unary minus after `=`/`(` still means a number.
            shape.set_kind(ValueKind::Number);
            if matches!(p.text.as_str(), "<" | ">" | "<=" | ">=") && s >= 2 {
                if let Some(v) =
                    parse_number(&t[s - 2].text).filter(|_| t[s - 2].kind == Tk::Number)
                {
                    shape.add_number(v);
                }
            }
        }
        if prev.is_some_and(|p| p.sym("#")) {
            shape.set_kind(ValueKind::String);
        }

        // Wrapped in a call: math.floor(v), tonumber(v), utf8.len(v), table.find(list, v)
        if let Some(open) = enclosing_call_open(t, s) {
            if let Some(callee) = dotted_chain_before(t, open) {
                let args = call_args(t, open);
                let pos = args.iter().position(|&(a, b)| a == s && b == e);
                match callee.as_str() {
                    c if c.starts_with("math.") || c == "tonumber" => {
                        shape.set_kind(ValueKind::Number)
                    }
                    c if c.starts_with("string.") || c.starts_with("utf8.") => {
                        if pos == Some(0) {
                            shape.set_kind(ValueKind::String)
                        }
                    }
                    "table.find" if pos == Some(1) => {
                        if let Some(&(a0, b0)) = args.first() {
                            if let Some((list, end)) = dotted_chain_at(t, a0) {
                                if end == b0 {
                                    if let Some((strs, _)) = self.table_literal(last_segment(&list))
                                    {
                                        for x in &strs {
                                            shape.add_string(x);
                                        }
                                        if !strs.is_empty() {
                                            shape.set_kind(ValueKind::String);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // Lookup key: Catalog[v]
        if prev.is_some_and(|p| p.sym("[")) && next.is_some_and(|n| n.sym("]")) && s >= 2 {
            if let Some(tbl) = dotted_chain_before(t, s - 1) {
                if let Some((strs, keys)) = self.table_literal(last_segment(&tbl)) {
                    if !keys.is_empty() {
                        for k in &keys {
                            shape.add_string(k);
                        }
                        shape.set_kind(ValueKind::String);
                    } else if !strs.is_empty() {
                        shape.add_number(1.0);
                        shape.add_number(strs.len() as f64);
                        shape.set_kind(ValueKind::Number);
                    }
                }
            }
        }
    }

    /// `v == <rhs>` where the right-hand side starts at `r`.
    fn equality_rhs(&self, si: usize, s: usize, e: usize, r: usize, shape: &mut ValueShape) {
        let t = &self.srcs[si].tokens;
        let Some(x) = t.get(r) else { return };
        match x.kind {
            Tk::Str => {
                shape.add_string(&x.text);
                shape.set_kind(ValueKind::String);
            }
            Tk::Number => {
                if let Some(n) = parse_number(&x.text) {
                    shape.add_number(n);
                }
                shape.set_kind(ValueKind::Number);
            }
            Tk::Ident if x.text == "true" || x.text == "false" => {
                shape.set_kind(ValueKind::Boolean);
            }
            Tk::Ident if x.text == "nil" => {}
            Tk::Ident => {
                if let Some((chain, _)) = dotted_chain_at(t, r) {
                    let own: Vec<&str> = t[s..e].iter().map(|k| k.text.as_str()).collect();
                    if chain == own.concat() {
                        // v ~= v: a NaN check, so a number is expected
                        shape.set_kind(ValueKind::Number);
                    } else if chain.contains('.') {
                        // payload.seq == entry.seq: the server holds the expected value
                        let key = last_segment(&chain).to_string();
                        if is_safe_literal(&key) && shape.echo.is_none() {
                            shape.echo = Some(key);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// When the bare value at `i` is passed to another function, analyse that
    /// function's matching parameter too.
    fn follow_forward(&self, si: usize, i: usize, shape: &mut ValueShape, depth: usize) {
        let t = &self.srcs[si].tokens;
        let Some(open) = enclosing_call_open(t, i) else {
            return;
        };
        let Some(callee) = dotted_chain_before(t, open) else {
            return;
        };
        let args = call_args(t, open);
        let Some(mut pos) = args.iter().position(|&(a, b)| a == i && b == i + 1) else {
            return;
        };
        let method_call = open >= 2 && t[open - 2].sym(":");
        let mut target_name = callee.clone();
        match callee.as_str() {
            "task.spawn" | "task.defer" | "pcall" | "coroutine.wrap" | "spawn" => {
                if pos == 0 {
                    return;
                }
                let Some(&(a, b)) = args.first() else { return };
                let Some((n, end)) = dotted_chain_at(t, a) else {
                    return;
                };
                if end != b {
                    return;
                }
                target_name = n;
                pos -= 1;
            }
            "task.delay" | "xpcall" => {
                if pos < 2 {
                    return;
                }
                let idx = usize::from(callee == "task.delay");
                let Some(&(a, b)) = args.get(idx) else { return };
                let Some((n, end)) = dotted_chain_at(t, a) else {
                    return;
                };
                if end != b {
                    return;
                }
                target_name = n;
                pos -= 2;
            }
            c if is_builtin_call(c) => return,
            _ => {}
        }
        let Some((tsi, tfi)) = self.resolve_func(si, &target_name) else {
            return;
        };
        let tf = &self.srcs[tsi].funcs[tfi];
        let has_self = tf.params.first().is_some_and(|p| p == "self");
        let param = if has_self && !method_call {
            // `M.f(self_value, ...)` style call to a method definition
            pos
        } else if has_self {
            pos + 1
        } else {
            pos
        };
        if tf.params.get(param).is_none_or(|p| p == "...") {
            return;
        }
        let sub = self.analyze_param(tsi, tfi, param, depth);
        shape.merge(&sub);
    }

    // ---------------- tables, client calls, economy ----------------

    /// Literal table named `name` anywhere in the sources: (array strings, string keys).
    fn table_literal(&self, name: &str) -> Option<(Vec<String>, Vec<String>)> {
        for src in self.srcs {
            let t = &src.tokens;
            for i in 0..t.len().saturating_sub(2) {
                if !t[i].kw(name) || !t[i + 1].sym("=") {
                    continue;
                }
                let mut open = i + 2;
                // table.freeze({ ... })
                if t[open].kw("table")
                    && t.get(open + 1).is_some_and(|x| x.sym("."))
                    && t.get(open + 2).is_some_and(|x| x.kw("freeze"))
                    && t.get(open + 3).is_some_and(|x| x.sym("("))
                {
                    open += 4;
                }
                if !t.get(open).is_some_and(|x| x.sym("{")) {
                    continue;
                }
                let close = matching_close(t, open);
                let mut strs = Vec::new();
                let mut keys = Vec::new();
                let mut depth = 0usize;
                for j in open..close.min(t.len()) {
                    let x = &t[j];
                    if x.sym("{") || x.sym("(") {
                        depth += 1;
                        continue;
                    }
                    if x.sym("}") || x.sym(")") {
                        depth = depth.saturating_sub(1);
                        continue;
                    }
                    if depth != 1 {
                        continue;
                    }
                    let prev_sep = t[j - 1].sym("{") || t[j - 1].sym(",") || t[j - 1].sym(";");
                    if x.kind == Tk::Str
                        && prev_sep
                        && t.get(j + 1)
                            .is_some_and(|n| n.sym(",") || n.sym("}") || n.sym(";"))
                    {
                        if is_safe_literal(&x.text) && strs.len() < MAX_LITERALS * 4 {
                            strs.push(x.text.clone());
                        }
                    } else if x.kind == Tk::Ident
                        && prev_sep
                        && t.get(j + 1).is_some_and(|n| n.sym("="))
                    {
                        if is_safe_literal(&x.text) && keys.len() < MAX_LITERALS * 4 {
                            keys.push(x.text.clone());
                        }
                    } else if x.sym("[")
                        && prev_sep
                        && t.get(j + 1).is_some_and(|n| n.kind == Tk::Str)
                        && t.get(j + 2).is_some_and(|n| n.sym("]"))
                        && is_safe_literal(&t[j + 1].text)
                    {
                        keys.push(t[j + 1].text.clone());
                    }
                }
                if !strs.is_empty() || !keys.is_empty() {
                    return Some((strs, keys));
                }
            }
        }
        None
    }

    /// Client call sites `X:FireServer("Action", payload)`: the payload each action is
    /// sent with by the real client.
    fn collect_client_calls(&self) -> BTreeMap<String, ValueShape> {
        let mut out: BTreeMap<String, ValueShape> = BTreeMap::new();
        for src in self.srcs {
            let t = &src.tokens;
            for i in 1..t.len().saturating_sub(2) {
                if !(t[i].kw("FireServer") || t[i].kw("InvokeServer"))
                    || !t[i - 1].sym(":")
                    || !t[i + 1].sym("(")
                {
                    continue;
                }
                let args = call_args(t, i + 1);
                let Some(&(a0, b0)) = args.first() else {
                    continue;
                };
                if b0 != a0 + 1 || t[a0].kind != Tk::Str || !is_safe_literal(&t[a0].text) {
                    continue;
                }
                let shape = match args.get(1) {
                    Some(&(a, b)) => expression_shape(t, a, b),
                    None => ValueShape::of(ValueKind::Absent),
                };
                out.entry(t[a0].text.clone())
                    .and_modify(|s| s.merge(&shape))
                    .or_insert(shape);
            }
        }
        out
    }

    /// Economy-looking attribute names the server writes (`SetAttribute("Cash", ...)`).
    fn collect_economy_attributes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for src in self.srcs.iter().filter(|s| !s.client) {
            let t = &src.tokens;
            for i in 1..t.len().saturating_sub(2) {
                if (t[i].kw("SetAttribute") || t[i].kw("IncrementAttribute"))
                    && t[i - 1].sym(":")
                    && t[i + 1].sym("(")
                    && t[i + 2].kind == Tk::Str
                {
                    let name = &t[i + 2].text;
                    if is_safe_literal(name) && is_economy_name(name) && !out.contains(name) {
                        out.push(name.clone());
                    }
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// The identifier `name` at `i`, used as a value (not a field `x.name`, not a
/// declaration `local name`, not a parameter list).
fn is_bare_use(t: &[Token], i: usize, name: &str) -> bool {
    t[i].kw(name)
        && (i == 0
            || !(t[i - 1].sym(".")
                || t[i - 1].sym(":")
                || t[i - 1].kw("local")
                || t[i - 1].kw("function")))
}

/// `local alias = <value>` where the value spans `[s, e)` and ends the expression.
fn local_alias(t: &[Token], s: usize, e: usize) -> Option<String> {
    if s < 3 || !t[s - 1].sym("=") || t[s - 2].kind != Tk::Ident || !t[s - 3].kw("local") {
        return None;
    }
    let ends_expr = match t.get(e) {
        None => true,
        Some(n) if n.kind == Tk::Sym => {
            matches!(n.text.as_str(), ";" | ")" | "}" | ",")
        }
        Some(n) => n.kind == Tk::Ident && !matches!(n.text.as_str(), "and" | "or"),
    };
    ends_expr.then(|| t[s - 2].text.clone())
}

/// Index of the `(` of the innermost call whose argument list contains `i`.
fn enclosing_call_open(t: &[Token], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut k = i;
    while k > 0 {
        k -= 1;
        let x = &t[k];
        if x.sym(")") || x.sym("]") || x.sym("}") {
            depth += 1;
        } else if x.sym("(") || x.sym("[") || x.sym("{") {
            if depth == 0 {
                return (x.sym("(") && k > 0 && t[k - 1].kind == Tk::Ident).then_some(k);
            }
            depth -= 1;
        } else if depth == 0
            && x.kind == Tk::Ident
            && matches!(
                x.text.as_str(),
                "then" | "do" | "end" | "function" | "local" | "return" | "if"
            )
        {
            return None;
        }
    }
    None
}

/// Index of the payload parameter among the arguments the dispatcher passes on
/// (`fn(player, payload)` -> 1).
fn forwarded_arg_index(t: &[Token], func: &FuncDef, payload: &str) -> Option<usize> {
    for i in func.body_start..func.body_end.min(t.len()) {
        if !is_bare_use(t, i, payload) {
            continue;
        }
        let Some(open) = enclosing_call_open(t, i) else {
            continue;
        };
        let callee = dotted_chain_before(t, open);
        let indexed_call = open > 0 && t[open - 1].sym("]");
        if callee.as_deref().is_some_and(is_builtin_call) && !indexed_call {
            continue;
        }
        let args = call_args(t, open);
        if let Some(pos) = args.iter().position(|&(a, b)| a == i && b == i + 1) {
            return Some(pos);
        }
    }
    None
}

fn is_builtin_call(c: &str) -> bool {
    matches!(
        c,
        "type"
            | "typeof"
            | "tostring"
            | "tonumber"
            | "print"
            | "warn"
            | "error"
            | "assert"
            | "select"
            | "rawget"
            | "rawequal"
            | "ipairs"
            | "pairs"
            | "next"
            | "unpack"
    ) || [
        "math.", "string.", "table.", "utf8.", "buffer.", "bit32.", "os.", "debug.",
    ]
    .iter()
    .any(|p| c.starts_with(p))
}

/// Shape of a client-side argument expression in `[a, b)`.
fn expression_shape(t: &[Token], a: usize, b: usize) -> ValueShape {
    let mut shape = ValueShape::default();
    if a >= b {
        return shape;
    }
    if b == a + 1 {
        let x = &t[a];
        match x.kind {
            Tk::Str => {
                shape.add_string(&x.text);
                shape.set_kind(ValueKind::String);
            }
            Tk::Number => {
                if let Some(n) = parse_number(&x.text) {
                    shape.add_number(n);
                }
                shape.set_kind(ValueKind::Number);
            }
            Tk::Ident if x.text == "true" || x.text == "false" => {
                shape.set_kind(ValueKind::Boolean)
            }
            _ => {}
        }
        return shape;
    }
    if t[a].sym("{") && matching_close(t, a) + 1 == b {
        shape.set_kind(ValueKind::Table);
        let fields = call_args_like(t, a);
        for (fa, fb) in fields {
            if fb >= fa + 3
                && t[fa].kind == Tk::Ident
                && t[fa + 1].sym("=")
                && is_safe_literal(&t[fa].text)
            {
                let sub = expression_shape(t, fa + 2, fb);
                shape.field_mut(&t[fa].text).merge(&sub);
            }
        }
        return shape;
    }
    if let Some((chain, end)) = dotted_chain_at(t, a) {
        if end == b && chain.contains('.') {
            let key = last_segment(&chain).to_string();
            if is_safe_literal(&key) {
                shape.echo = Some(key);
            }
        }
    }
    shape
}

/// Entries of the table constructor at `open` (same splitting rules as call args).
fn call_args_like(t: &[Token], open: usize) -> Vec<(usize, usize)> {
    let close = matching_close(t, open);
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;
    for (i, x) in t.iter().enumerate().take(close.min(t.len())).skip(open + 1) {
        if x.kind == Tk::Sym {
            match x.text.as_str() {
                "(" | "{" | "[" => depth += 1,
                ")" | "}" | "]" => depth = depth.saturating_sub(1),
                "," | ";" if depth == 0 => {
                    out.push((start, i));
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if start < close {
        out.push((start, close));
    }
    out
}

/// `Key = <function or name>` entries of the constructor `tbl = { ... }` in this script
/// whose values look like handlers: (key, value start, value end).
fn constructor_entries(t: &[Token], tbl: &str) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for i in 0..t.len().saturating_sub(2) {
        if !t[i].kw(tbl) || !t[i + 1].sym("=") || !t[i + 2].sym("{") || (i > 0 && t[i - 1].sym("."))
        {
            continue;
        }
        for (a, b) in call_args_like(t, i + 2) {
            let key = if b > a + 2 && t[a].kind == Tk::Ident && t[a + 1].sym("=") {
                Some((t[a].text.clone(), a + 2))
            } else if b > a + 4
                && t[a].sym("[")
                && t[a + 1].kind == Tk::Str
                && t[a + 2].sym("]")
                && t[a + 3].sym("=")
            {
                Some((t[a + 1].text.clone(), a + 4))
            } else {
                None
            };
            let Some((key, v)) = key else { continue };
            let is_fn = t[v].kw("function")
                || dotted_chain_at(t, v).is_some_and(|(_, end)| end == b && t[v].kind == Tk::Ident);
            if is_fn && is_safe_literal(&key) {
                out.push((key, v, b));
            }
        }
    }
    out
}

/// The `Folder` / `FolderName` string literal a contracts module declares.
fn folder_name_in(t: &[Token]) -> Option<String> {
    (0..t.len().saturating_sub(2)).find_map(|i| {
        let key = &t[i].text;
        (t[i].kind == Tk::Ident
            && (key == "FolderName" || key == "Folder" || key == "FOLDER_NAME")
            && t[i + 1].sym("=")
            && t[i + 2].kind == Tk::Str
            && is_safe_literal(&t[i + 2].text))
        .then(|| t[i + 2].text.clone())
    })
}

/// Name of the table constructor that directly contains token `i`
/// (`ClientToServer = table.freeze({ Intent = ... })` -> "ClientToServer").
fn enclosing_table_name(t: &[Token], i: usize) -> Option<String> {
    let mut depth = 0usize;
    let mut k = i;
    while k > 0 {
        k -= 1;
        if t[k].sym("}") {
            depth += 1;
        } else if t[k].sym("{") {
            if depth == 0 {
                let mut j = k;
                if j >= 1 && t[j - 1].sym("(") {
                    j -= 1;
                    // table.freeze(
                    if j >= 3 && t[j - 1].kw("freeze") && t[j - 2].sym(".") && t[j - 3].kw("table")
                    {
                        j -= 3;
                    }
                }
                if j >= 2 && t[j - 1].sym("=") && t[j - 2].kind == Tk::Ident {
                    return Some(t[j - 2].text.clone());
                }
                return None;
            }
            depth -= 1;
        }
    }
    None
}

/// For `local intent = Net.remote("Intent")` / `x = Folder:WaitForChild("Intent", 5)`,
/// the instance name bound to variable `var`.
fn lookup_literal_for(t: &[Token], var: &str) -> Option<String> {
    for i in 0..t.len().saturating_sub(2) {
        if !t[i].kw(var) || !t[i + 1].sym("=") || t[i + 2].sym("=") {
            continue;
        }
        if i > 0 && t[i - 1].sym(".") {
            continue;
        }
        let line = t[i].line;
        let mut found = None;
        let mut j = i + 2;
        while j + 1 < t.len() && t[j].line == line {
            if t[j].sym("(")
                && t[j + 1].kind == Tk::Str
                && t.get(j + 2).is_some_and(|x| x.sym(")") || x.sym(","))
            {
                found = Some(t[j + 1].text.clone());
            }
            j += 1;
        }
        if let Some(lit) = found.filter(|l| is_safe_literal(l)) {
            return Some(lit);
        }
    }
    None
}

fn parent_segment(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split(['/', '.']).filter(|p| !p.is_empty()).collect();
    (parts.len() >= 2)
        .then(|| parts[parts.len() - 2].to_string())
        .filter(|p| is_safe_literal(p))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use arbiter_adapters::SurfaceOrigin;
    use arbiter_dom::{ArbiterConfig, ScriptUnit};

    fn script(id: &str, path: &str, exec: ExecContext, src: &str) -> ScriptUnit {
        ScriptUnit {
            id: id.into(),
            name: id.into(),
            roblox_path: path.into(),
            disk_path: None,
            exec_context: exec,
            source: src.into(),
            top_service: "ServerScriptService".into(),
            disabled: false,
            is_in_workspace: false,
        }
    }

    fn graph(scripts: Vec<ScriptUnit>) -> ProjectGraph {
        ProjectGraph {
            target_name: "t".into(),
            source_format: "rojo".into(),
            scripts,
            remotes: Vec::new(),
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: ArbiterConfig::default(),
        }
    }

    #[test]
    fn economy_names_match_whole_words() {
        assert!(is_economy_name("Cash"));
        assert!(is_economy_name("FuelPower"));
        assert!(is_economy_name("Gems"));
        assert!(is_economy_name("total_coins"));
        assert!(!is_economy_name("SessionStartedAt"));
        assert!(!is_economy_name("LotSlots"));
        assert!(!is_economy_name("Checkpoint"));
    }

    #[test]
    fn folder_contracts_give_case_correct_names() {
        let contracts = r#"
local NetContracts = {
    FolderName = "TowNet",
    ServerToClient = table.freeze({ Toast = "RemoteEvent" }),
    ClientToServer = table.freeze({ Intent = "RemoteEvent" }),
}
return NetContracts"#;
        let server = "local intent = getRemote()\nintent.OnServerEvent:Connect(function(player, a)\n  print(a)\nend)";
        let g = graph(vec![
            script(
                "c",
                "ReplicatedStorage/Shared/NetContracts",
                ExecContext::Module,
                contracts,
            ),
            script("s", "ServerScriptService/Main", ExecContext::Server, server),
        ]);
        let remote = DiscoveredRemote {
            name: "intent".into(),
            adapter: AdapterKind::RawRemoteEvent,
            source_path: "ServerScriptService/Main".into(),
            line: 2,
            params: vec!["player".into(), "a".into()],
            uses_binary_buffer: false,
            schema_fields: Vec::new(),
            origin: SurfaceOrigin::Handler,
            script_id: "s".into(),
        };
        let m = derive_game_model(Some(&g), &[remote]);
        assert_eq!(m.remotes[0].instance_name, "Intent");
        assert_eq!(m.remotes[0].container.as_deref(), Some("TowNet"));
        assert_eq!(m.remotes[0].name_source, NameSource::ContractTable);
    }

    /// A small game in the "one remote + action router" style: contracts module,
    /// registry in a router module, handlers in other modules, a client call site.
    pub(crate) fn dispatcher_game() -> ProjectGraph {
        let contracts = r#"
local Contracts = {
    Folder = "GameNet",
    Remotes = table.freeze({ Action = "RemoteEvent" }),
    Actions = table.freeze({
        "Buy", -- quantity
        "Claim",
        "Submit",
    }),
}
return Contracts"#;
        let router = r#"
local Router = {}
local handlers = {}
function Router.on(name: string, fn: (Player, any) -> ())
    handlers[name] = fn
end
function Router.init()
    local remote = Net.get("Action")
    remote.OnServerEvent:Connect(function(player: Player, action: any, data: any)
        if type(action) ~= "string" or not table.find(Contracts.Actions, action) then
            return
        end
        local fn = handlers[action]
        if fn then
            fn(player, data)
        end
    end)
end
return Router"#;
        let shop = r#"
local Shop = {}
local function buy(player, qty)
    if type(qty) ~= "number" or qty ~= qty or qty < 1 or qty > 50 then
        return
    end
    local t = if qty > 10 then "bulk" else "single"
    player:SetAttribute("Coins", (player:GetAttribute("Coins") or 0) - qty * 5)
end
function Shop.claim(player, payload)
    if type(payload) ~= "table" or payload.round ~= state.round then
        return
    end
    local raw = payload.score
    local score = if type(raw) == "number" and raw == raw then math.clamp(raw, 0, 100) else 0
    player:SetAttribute("Coins", score)
    player:SetAttribute("LastClaimAt", os.time())
end
function Shop.init()
    Router.on("Buy", function(p, q)
        task.spawn(buy, p, q)
    end)
    Router.on("Claim", Shop.claim)
    Router.on("Debug", function(p) end)
end
return Shop"#;
        let client = r#"
local remote = game.ReplicatedStorage:WaitForChild("GameNet"):WaitForChild("Action")
remote.OnClientEvent:Connect(function(data)
    remote:FireServer("Submit", { round = data.round, answer = "yes" })
end)"#;
        let server_main = "require(script.Router).init()\nrequire(script.Shop).init()";
        graph(vec![
            script(
                "contracts",
                "ReplicatedStorage/Shared/Contracts",
                ExecContext::Module,
                contracts,
            ),
            script(
                "router",
                "ServerScriptService/Server/Router",
                ExecContext::Module,
                router,
            ),
            script(
                "shop",
                "ServerScriptService/Server/Shop",
                ExecContext::Module,
                shop,
            ),
            script(
                "main",
                "ServerScriptService/Server",
                ExecContext::Server,
                server_main,
            ),
            script(
                "client",
                "StarterPlayer/StarterPlayerScripts/Client",
                ExecContext::Client,
                client,
            ),
        ])
    }

    #[test]
    fn dispatcher_actions_and_payload_shapes_come_from_source() {
        let g = dispatcher_game();
        let surfaces = arbiter_adapters::discover_remotes(&g);
        let m = derive_game_model(Some(&g), &surfaces);
        let t = m
            .remotes
            .iter()
            .find(|t| t.instance_name == "Action")
            .expect("router remote resolved by its lookup literal");
        // Found from the lookup literal, or from the contracts table once the adapter
        // already names the surface by its instance (claude/action-dispatch does).
        assert!(
            matches!(
                t.name_source,
                NameSource::LookupLiteral | NameSource::ContractTable
            ),
            "{:?}",
            t.name_source
        );
        assert_eq!(t.container.as_deref(), Some("GameNet"));
        assert_eq!(t.class_name.as_deref(), Some("RemoteEvent"));
        let d = t.dispatch.as_ref().expect("dispatcher detected");
        assert_eq!(d.allow_list.as_deref(), Some("Contracts.Actions"));
        let names: Vec<_> = d
            .actions
            .iter()
            .map(|a| (a.name.as_str(), a.accepted))
            .collect();
        assert_eq!(
            names,
            vec![
                ("Buy", true),
                ("Claim", true),
                ("Submit", true),
                ("Debug", false)
            ]
        );

        // task.spawn(buy, p, q) is followed into buy(player, qty)
        let buy = &d.actions[0];
        assert!(buy
            .handler
            .as_deref()
            .unwrap()
            .starts_with("ServerScriptService/Server/Shop:"));
        assert_eq!(buy.payload.kind, ValueKind::Number);
        assert!(buy.payload.numbers.contains(&1.0) && buy.payload.numbers.contains(&50.0));

        // Table payload: field read through an alias, and a field the server checks
        // against its own state (echo)
        let claim = &d.actions[1].payload;
        assert_eq!(claim.kind, ValueKind::Table);
        let field = |n: &str| claim.fields.iter().find(|f| f.name == n).map(|f| &f.shape);
        assert_eq!(field("score").unwrap().kind, ValueKind::Number);
        assert_eq!(field("round").unwrap().echo.as_deref(), Some("round"));

        // No server handler: the shape comes from the game's own client call
        let submit = &d.actions[2].payload;
        assert_eq!(submit.kind, ValueKind::Table);
        let answer = submit.fields.iter().find(|f| f.name == "answer").unwrap();
        assert_eq!(answer.shape.strings, vec!["yes"]);

        assert_eq!(m.economy_stats, vec!["Coins"]);
        assert_eq!(m.accepted_action_count(), 3);
    }

    #[test]
    fn inline_action_comparisons_count_as_dispatch() {
        let server = r#"
local remote = game.ReplicatedStorage.Remotes.Shop
remote.OnServerEvent:Connect(function(plr, kind, amount)
    if kind == "Sell" then
        if typeof(amount) ~= "number" then return end
        plr.leaderstats.Gold.Value += amount
    elseif kind == "Refund" then
        print(amount)
    end
end)"#;
        let g = graph(vec![script(
            "s",
            "ServerScriptService/Shop",
            ExecContext::Server,
            server,
        )]);
        let surfaces = arbiter_adapters::discover_remotes(&g);
        let m = derive_game_model(Some(&g), &surfaces);
        let d = m.remotes[0].dispatch.as_ref().unwrap();
        let names: Vec<_> = d.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["Sell", "Refund"]);
        assert_eq!(d.actions[0].payload.kind, ValueKind::Number);
        assert!(d.allow_list.is_none());
    }

    #[test]
    fn direct_remote_gets_per_argument_shapes() {
        let server = r#"
local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")
local buyRemote = Remotes:WaitForChild("BuyItem")
local function onBuy(player, itemId: string, count)
    if not Catalog[itemId] then return end
    if count ~= count or count <= 0 then return end
end
buyRemote.OnServerEvent:Connect(onBuy)
local Catalog = { Sword = 10, Shield = 20 }"#;
        let g = graph(vec![script(
            "s",
            "ServerScriptService/Shop",
            ExecContext::Server,
            server,
        )]);
        let surfaces = arbiter_adapters::discover_remotes(&g);
        let m = derive_game_model(Some(&g), &surfaces);
        let t = &m.remotes[0];
        assert_eq!(t.instance_name, "BuyItem");
        assert!(t.dispatch.is_none());
        assert_eq!(t.args.len(), 2);
        assert_eq!(t.args[0].kind, ValueKind::String);
        assert_eq!(t.args[0].strings, vec!["Sword", "Shield"]);
        assert_eq!(t.args[1].kind, ValueKind::Number);
    }

    #[test]
    fn literal_handler_tables_are_dispatch() {
        let server = r#"
local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")
local actionRemote = Remotes:WaitForChild("Act")
local function onSell(player, payload)
    if type(payload) ~= "table" then return end
    local slot = payload.slot
    if slot < 1 or slot > 8 then return end
end
local Handlers = {
    Sell = onSell,
    Ping = function(player) end,
}
actionRemote.OnServerEvent:Connect(function(player, action, payload)
    local fn = Handlers[action]
    if fn then fn(player, payload) end
end)"#;
        let g = graph(vec![script(
            "s",
            "ServerScriptService/Router",
            ExecContext::Server,
            server,
        )]);
        let surfaces = arbiter_adapters::discover_remotes(&g);
        let m = derive_game_model(Some(&g), &surfaces);
        let t = &m.remotes[0];
        assert_eq!(t.instance_name, "Act");
        let d = t.dispatch.as_ref().expect("dispatch");
        let names: Vec<_> = d.actions.iter().map(|a| a.name.as_str()).collect();
        assert!(
            names.contains(&"Sell") && names.contains(&"Ping"),
            "{names:?}"
        );
        let sell = d.actions.iter().find(|a| a.name == "Sell").unwrap();
        assert_eq!(sell.payload.kind, ValueKind::Table);
        let slot = sell
            .payload
            .fields
            .iter()
            .find(|f| f.name == "slot")
            .unwrap();
        assert_eq!(slot.shape.kind, ValueKind::Number);
    }

    #[test]
    fn per_action_surfaces_fold_into_their_remote() {
        let g = dispatcher_game();
        let mut surfaces = arbiter_adapters::discover_remotes(&g);
        let base = surfaces
            .iter()
            .find(|r| r.origin == SurfaceOrigin::Handler)
            .expect("router surface")
            .clone();
        let row = |name: &str, origin: SurfaceOrigin| DiscoveredRemote {
            name: name.into(),
            origin,
            params: Vec::new(),
            ..base.clone()
        };
        // What an adapter that follows dispatch tables lists beside the handler.
        surfaces.push(row(&base.name, SurfaceOrigin::Definition));
        surfaces.push(row(&format!("{}:Buy", base.name), SurfaceOrigin::Handler));
        surfaces.push(row(
            &format!("{}:Refund", base.name),
            SurfaceOrigin::Handler,
        ));
        let m = derive_game_model(Some(&g), &surfaces);
        assert_eq!(
            m.remotes.len(),
            1,
            "{:?}",
            m.remotes
                .iter()
                .map(|t| &t.surface_name)
                .collect::<Vec<_>>()
        );
        let d = m.remotes[0].dispatch.as_ref().unwrap();
        assert_eq!(d.actions.iter().filter(|a| a.name == "Buy").count(), 1);
        let refund = d
            .actions
            .iter()
            .find(|a| a.name == "Refund")
            .expect("new action kept");
        assert!(!refund.accepted, "not in the allow-list");
        assert_eq!(m.accepted_action_count(), 3);
    }
}
