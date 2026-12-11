//! Sequence fuzzer: fake players play the game through its real handlers, and every
//! rule break is shrunk to the shortest sequence that still shows it.
//!
//! The fuzzer works in four passes, all on the mock server in [`crate::world`]:
//!
//! 1. **Explore.** Two or three fake players send random action sequences built from
//!    the game model (remote names, dispatcher actions, payload shapes, literals the
//!    server compares with, values it sent that must be echoed back), mixed with bad
//!    values: NaN, infinities, negatives, huge numbers, broken strings. Players also
//!    walk to parts the server scripts name, trigger prompts, wait and rejoin. After
//!    every step the economy is checked (no NaN or infinite currency, no negative
//!    balance, no overflow past 2^53, no save the DataStore would reject).
//! 2. **Reach.** Every action that never did anything is retried after the steps that
//!    made other actions work (standing on a part, an earlier action, a wait), so
//!    multi-step flows like "commit a pull, then report the grab" are covered.
//! 3. **Probe.** Differential checks on the actions that worked: does a number the
//!    client chooses pick the reward (ARB-019)? does a negative amount pay out? does a
//!    purchase signal grant without a receipt or an ownership check, or grant twice?
//!    does a receipt grant twice? do two concurrent requests beat the same two in a
//!    row, under each order their yields can resume in (double spend)?
//! 4. **Shrink.** Each failure is cut down (delta debugging) to the shortest sequence
//!    that still reproduces it in a fresh world, and written out as a replay.
//!
//! Everything is deterministic for a seed: the world's random numbers, latencies and
//! injected failures all come from the run's seed and scripted choices.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use arbiter_fuzzer::game_model::{is_economy_name, GameModel, ValueKind, ValueShape};
use serde::{Deserialize, Serialize};

use crate::world::{Handler, InboxMessage, Snapshot, World, WorldConfig, WorldError};
use crate::{Program, Val};

/// Fake players, in join order.
pub const PLAYERS: [(i64, &str); 3] = [(1001, "Alice"), (1002, "Bob"), (1003, "Cara")];
/// Seconds of game time after each client action (most games rate-limit ~4 sends/s).
const STEP_SETTLE: f64 = 0.35;
/// Seconds after players join, for profiles to load.
const JOIN_SETTLE: f64 = 3.0;
const WAITS: [f64; 5] = [1.0, 5.0, 15.0, 30.0, 60.0];
/// Largest integer a double holds exactly; currency past it silently loses precision.
const MAX_SAFE: f64 = 9_007_199_254_740_992.0;
/// Numbers tried for a client-chosen value in the reward probe.
const PROBE_VALUES: [f64; 11] = [0.0, 0.25, 0.5, 0.75, 1.0, 3.0, 6.0, 10.0, 100.0, 1e6, -5.0];
/// Field names that read as a score the client reports about itself.
const SCORE_WORDS: [&str; 20] = [
    "score",
    "hits",
    "hit",
    "cursor",
    "timing",
    "accuracy",
    "result",
    "damage",
    "distance",
    "time",
    "percent",
    "points",
    "combo",
    "streak",
    "kills",
    "rank",
    "grade",
    "speed",
    "power",
    "multiplier",
];
/// Inbox fields that read as a reward worth comparing (besides economy names).
const REWARD_WORDS: [&str; 10] = [
    "luck", "income", "reward", "bonus", "payout", "prize", "mult", "earn", "earned", "gain",
];

// ---------------------------------------------------------------------------
// Steps and runs
// ---------------------------------------------------------------------------

/// One thing that happens in a run. Arguments may hold `{"$echo": "name"}`, which is
/// replaced at run time by the last value the server sent this player under `name`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Step {
    /// `RemoteEvent:FireServer(args...)` from a player.
    Fire {
        player: usize,
        remote: Vec<String>,
        args: Vec<Val>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        surface: Option<String>,
    },
    /// `RemoteFunction:InvokeServer(args...)` from a player.
    Invoke {
        player: usize,
        remote: Vec<String>,
        args: Vec<Val>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        surface: Option<String>,
    },
    /// The player's character walks onto a part (optionally touching it).
    MoveTo {
        player: usize,
        target: Vec<String>,
        #[serde(default)]
        touch: bool,
    },
    /// The player triggers a ProximityPrompt, ClickDetector or Tool.
    Trigger { player: usize, target: Vec<String> },
    /// Game time passes.
    Wait { seconds: f64 },
    /// `MarketplaceService.PromptGamePassPurchaseFinished(player, passId, purchased)`.
    PassFinished {
        player: usize,
        pass_id: f64,
        purchased: bool,
    },
    /// `MarketplaceService.PromptProductPurchaseFinished(userId, productId, purchased)`.
    ProductFinished {
        player: usize,
        product_id: f64,
        purchased: bool,
    },
    /// The player owns a game pass from now on (`UserOwnsGamePassAsync` returns true).
    OwnPass { player: usize, pass_id: f64 },
    /// Roblox calls `ProcessReceipt` for a developer product purchase.
    Receipt {
        player: usize,
        product_id: f64,
        purchase_id: String,
    },
    /// The player leaves and joins again.
    Rejoin { player: usize },
    /// Several steps sent before any game time passes (concurrent requests).
    Together { steps: Vec<Step> },
    /// The next yielding calls of `kind` (`"*"`: any) take these options (1 = first:
    /// shortest latency or no failure).
    Choose { kind: String, picks: Vec<u32> },
}

impl Step {
    pub fn player(&self) -> Option<usize> {
        match self {
            Step::Fire { player, .. }
            | Step::Invoke { player, .. }
            | Step::MoveTo { player, .. }
            | Step::Trigger { player, .. }
            | Step::PassFinished { player, .. }
            | Step::ProductFinished { player, .. }
            | Step::OwnPass { player, .. }
            | Step::Receipt { player, .. }
            | Step::Rejoin { player } => Some(*player),
            Step::Together { steps } => steps.first().and_then(Step::player),
            Step::Wait { .. } | Step::Choose { .. } => None,
        }
    }

    /// The same step done by another player.
    pub fn as_player(&self, p: usize) -> Step {
        let mut s = self.clone();
        match &mut s {
            Step::Fire { player, .. }
            | Step::Invoke { player, .. }
            | Step::MoveTo { player, .. }
            | Step::Trigger { player, .. }
            | Step::PassFinished { player, .. }
            | Step::ProductFinished { player, .. }
            | Step::OwnPass { player, .. }
            | Step::Receipt { player, .. }
            | Step::Rejoin { player } => *player = p,
            Step::Together { steps } => {
                for x in steps.iter_mut() {
                    *x = x.as_player(p);
                }
            }
            Step::Wait { .. } | Step::Choose { .. } => {}
        }
        s
    }

    /// Whether an argument echoes a value the server sent (`{"$echo": ...}`).
    pub fn echoes(&self) -> bool {
        fn has(v: &Val) -> bool {
            match v {
                Val::Map(m) => m.iter().any(|(k, v)| k == "$echo" || has(v)),
                Val::Arr(a) => a.iter().any(has),
                _ => false,
            }
        }
        self.args().is_some_and(|a| a.iter().any(has))
    }

    /// The ledger surface this step exercises, when it is a client action.
    pub fn surface(&self) -> Option<String> {
        match self {
            Step::Fire {
                surface, remote, ..
            }
            | Step::Invoke {
                surface, remote, ..
            } => surface.clone().or_else(|| remote.last().cloned()),
            Step::Trigger { target, .. } => target.last().cloned(),
            Step::PassFinished { .. } => {
                Some("MarketplaceService.PromptGamePassPurchaseFinished".into())
            }
            Step::ProductFinished { .. } => {
                Some("MarketplaceService.PromptProductPurchaseFinished".into())
            }
            Step::Receipt { .. } => Some("MarketplaceService.ProcessReceipt".into()),
            Step::Together { steps } => steps.first().and_then(Step::surface),
            _ => None,
        }
    }

    fn args_mut(&mut self) -> Option<&mut Vec<Val>> {
        match self {
            Step::Fire { args, .. } | Step::Invoke { args, .. } => Some(args),
            _ => None,
        }
    }

    fn args(&self) -> Option<&Vec<Val>> {
        match self {
            Step::Fire { args, .. } | Step::Invoke { args, .. } => Some(args),
            _ => None,
        }
    }

    /// One line a person can read: `Alice fires ReplicatedStorage.TowNet.Intent("CommitTiming", 0.5)`.
    pub fn describe(&self) -> String {
        let who = |p: &usize| PLAYERS.get(*p).map(|x| x.1).unwrap_or("?").to_string();
        let args = |a: &[Val]| a.iter().map(show).collect::<Vec<_>>().join(", ");
        match self {
            Step::Fire {
                player,
                remote,
                args: a,
                ..
            } => format!("{} fires {}({})", who(player), remote.join("."), args(a)),
            Step::Invoke {
                player,
                remote,
                args: a,
                ..
            } => format!("{} invokes {}({})", who(player), remote.join("."), args(a)),
            Step::MoveTo {
                player,
                target,
                touch,
            } => format!(
                "{} {} {}",
                who(player),
                if *touch { "touches" } else { "stands on" },
                target.join(".")
            ),
            Step::Trigger { player, target } => {
                format!("{} triggers {}", who(player), target.join("."))
            }
            Step::Wait { seconds } => format!("wait {seconds}s"),
            Step::PassFinished {
                player,
                pass_id,
                purchased,
            } => format!(
                "PromptGamePassPurchaseFinished fires for {} (pass {}, purchased = {})",
                who(player),
                pass_id,
                purchased
            ),
            Step::ProductFinished {
                player,
                product_id,
                purchased,
            } => format!(
                "PromptProductPurchaseFinished fires for {} (product {}, purchased = {})",
                who(player),
                product_id,
                purchased
            ),
            Step::OwnPass { player, pass_id } => {
                format!("{} owns game pass {}", who(player), pass_id)
            }
            Step::Receipt {
                player,
                product_id,
                purchase_id,
            } => format!(
                "ProcessReceipt: {} bought product {} (PurchaseId {})",
                who(player),
                product_id,
                purchase_id
            ),
            Step::Rejoin { player } => format!("{} leaves and rejoins", who(player)),
            Step::Together { steps } => format!(
                "at the same moment: {}",
                steps
                    .iter()
                    .map(Step::describe)
                    .collect::<Vec<_>>()
                    .join(" + ")
            ),
            Step::Choose { kind, picks } => {
                format!("the next {kind} yields resume in order {picks:?}")
            }
        }
    }
}

/// A short, Luau-like rendering of a value.
pub fn show(v: &Val) -> String {
    match v {
        Val::Nil => "nil".into(),
        Val::Bool(b) => b.to_string(),
        Val::Num(n) => {
            if n.is_nan() {
                "0/0".into()
            } else if n.is_infinite() {
                if *n > 0.0 { "math.huge" } else { "-math.huge" }.into()
            } else {
                fmt_num(*n)
            }
        }
        Val::Str(b) => {
            if b.len() > 40 {
                format!("<{} bytes>", b.len())
            } else {
                format!("{:?}", String::from_utf8_lossy(b))
            }
        }
        Val::Arr(a) => format!("{{{}}}", a.iter().map(show).collect::<Vec<_>>().join(", ")),
        Val::Map(m) => {
            if let [(k, Val::Str(name))] = m.as_slice() {
                if k == "$echo" {
                    return format!("<{} from server>", String::from_utf8_lossy(name));
                }
            }
            format!(
                "{{{}}}",
                m.iter()
                    .map(|(k, v)| format!("{k} = {}", show(v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    }
}

fn fmt_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else if n.abs() >= 1e15 {
        format!("{n:e}")
    } else {
        let s = format!("{n:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// How a world is set up for a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunConfig {
    pub seed: u64,
    pub players: usize,
    #[serde(default)]
    pub studio: bool,
    #[serde(default)]
    pub datastore_failures: bool,
}

impl RunConfig {
    pub fn world(&self) -> WorldConfig {
        WorldConfig {
            seed: self.seed,
            studio: self.studio,
            datastore_failures: self.datastore_failures,
            ..WorldConfig::default()
        }
    }
}

/// A world with players in it, running steps.
pub struct Runner {
    pub world: World,
    players: usize,
    echo: Vec<BTreeMap<String, Val>>,
    /// Steps run so far (`Together` counts once).
    pub steps_run: usize,
}

/// What one step produced.
#[derive(Debug, Default)]
pub struct StepOutcome {
    /// Messages each player received during the step.
    pub inbox: Vec<Vec<InboxMessage>>,
    /// The remote call's result, an invoke's return value or a receipt's decision.
    pub reply: Option<Val>,
}

impl Runner {
    pub fn start(program: &Rc<Program>, cfg: &RunConfig) -> Result<Runner, WorldError> {
        let world = World::boot(program.clone(), cfg.world())?;
        world.advance(1.0)?;
        let players = cfg.players.clamp(1, PLAYERS.len());
        for (uid, name) in PLAYERS.iter().take(players) {
            world.add_player(*uid, name)?;
        }
        world.advance(JOIN_SETTLE)?;
        let mut r = Runner {
            world,
            players,
            echo: vec![BTreeMap::new(); players],
            steps_run: 0,
        };
        r.drain()?;
        r.world.take_events();
        Ok(r)
    }

    fn uid(&self, p: usize) -> i64 {
        PLAYERS[p.min(self.players - 1)].0
    }

    fn resolve(&self, p: usize, v: &Val) -> Val {
        match v {
            Val::Map(m) => {
                if let [(k, Val::Str(name))] = m.as_slice() {
                    if k == "$echo" {
                        let name = String::from_utf8_lossy(name).to_string();
                        return self
                            .echo
                            .get(p)
                            .and_then(|e| e.get(&name))
                            .cloned()
                            .unwrap_or(Val::Nil);
                    }
                }
                Val::Map(
                    m.iter()
                        .map(|(k, v)| (k.clone(), self.resolve(p, v)))
                        .collect(),
                )
            }
            Val::Arr(a) => Val::Arr(a.iter().map(|v| self.resolve(p, v)).collect()),
            other => other.clone(),
        }
    }

    pub fn run(&mut self, step: &Step) -> Result<StepOutcome, WorldError> {
        let reply = self.run_inner(step, true)?;
        self.steps_run += 1;
        let inbox = self.drain()?;
        Ok(StepOutcome { inbox, reply })
    }

    fn settle(&self, settle: bool) -> Result<(), WorldError> {
        if settle {
            self.world.advance(STEP_SETTLE)?;
        }
        Ok(())
    }

    fn run_inner(&mut self, step: &Step, settle: bool) -> Result<Option<Val>, WorldError> {
        let reply = match step {
            Step::Fire {
                player,
                remote,
                args,
                ..
            } => {
                let args: Vec<Val> = args.iter().map(|a| self.resolve(*player, a)).collect();
                let r = self.world.fire(self.uid(*player), remote, &args)?;
                self.settle(settle)?;
                Some(r)
            }
            Step::Invoke {
                player,
                remote,
                args,
                ..
            } => {
                let args: Vec<Val> = args.iter().map(|a| self.resolve(*player, a)).collect();
                let r = self.world.invoke(self.uid(*player), remote, &args)?;
                self.settle(settle)?;
                Some(r)
            }
            Step::MoveTo {
                player,
                target,
                touch,
            } => {
                let r = self.world.move_to(self.uid(*player), target, *touch)?;
                self.settle(settle)?;
                Some(r)
            }
            Step::Trigger { player, target } => {
                let r = self.world.trigger(self.uid(*player), target)?;
                self.settle(settle)?;
                Some(r)
            }
            Step::Wait { seconds } => {
                self.world.advance(seconds.clamp(0.0, 600.0))?;
                None
            }
            Step::PassFinished {
                player,
                pass_id,
                purchased,
            } => {
                self.world
                    .pass_finished(self.uid(*player), *pass_id, *purchased)?;
                self.settle(settle)?;
                None
            }
            Step::ProductFinished {
                player,
                product_id,
                purchased,
            } => {
                self.world
                    .product_finished(self.uid(*player), *product_id, *purchased)?;
                self.settle(settle)?;
                None
            }
            Step::OwnPass { player, pass_id } => {
                self.world
                    .set_owns_pass(self.uid(*player), *pass_id, true)?;
                None
            }
            Step::Receipt {
                player,
                product_id,
                purchase_id,
            } => Some(
                self.world
                    .receipt(self.uid(*player), *product_id, purchase_id)?,
            ),
            Step::Rejoin { player } => {
                let p = (*player).min(self.players - 1);
                let (uid, name) = PLAYERS[p];
                self.world.remove_player(uid)?;
                self.world.advance(2.0)?;
                self.world.add_player(uid, name)?;
                self.world.advance(JOIN_SETTLE)?;
                if let Some(e) = self.echo.get_mut(p) {
                    e.clear();
                }
                None
            }
            Step::Together { steps } => {
                for s in steps {
                    if !matches!(
                        s,
                        Step::Wait { .. } | Step::Together { .. } | Step::Rejoin { .. }
                    ) {
                        self.run_inner(s, false)?;
                    }
                }
                self.world.advance(STEP_SETTLE)?;
                None
            }
            Step::Choose { kind, picks } => {
                self.world.script_next_choices(kind, picks);
                None
            }
        };
        Ok(reply)
    }

    /// Reads every player's inbox and remembers the values the server sent, for echoes.
    fn drain(&mut self) -> Result<Vec<Vec<InboxMessage>>, WorldError> {
        let mut out = Vec::with_capacity(self.players);
        for p in 0..self.players {
            let msgs = self.world.inbox(self.uid(p))?;
            for m in &msgs {
                for a in &m.args {
                    remember(&mut self.echo[p], a, 0);
                }
            }
            out.push(msgs);
        }
        Ok(out)
    }
}

fn remember(into: &mut BTreeMap<String, Val>, v: &Val, depth: usize) {
    if depth > 4 {
        return;
    }
    match v {
        Val::Map(m) => {
            for (k, v) in m {
                match v {
                    Val::Num(_) | Val::Str(_) | Val::Bool(_) => {
                        into.insert(k.clone(), v.clone());
                    }
                    _ => remember(into, v, depth + 1),
                }
            }
        }
        Val::Arr(a) => {
            for v in a {
                remember(into, v, depth + 1);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// What counts as the economy, and how outcomes are compared
// ---------------------------------------------------------------------------

/// Which player values are economy values.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Economy {
    /// Names the game model marked as economy stats.
    pub names: BTreeSet<String>,
}

impl Economy {
    pub fn from_model(model: &GameModel) -> Economy {
        Economy {
            names: model.economy_stats.iter().cloned().collect(),
        }
    }

    pub fn is_economy(&self, name: &str) -> bool {
        self.names.contains(name) || is_economy_name(name)
    }
}

fn word_list(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn has_word(name: &str, list: &[&str]) -> bool {
    word_list(name).iter().any(|w| {
        let s = w.strip_suffix('s').unwrap_or(w);
        list.contains(&w.as_str()) || list.contains(&s)
    })
}

fn is_reward_key(econ: &Economy, key: &str) -> bool {
    econ.is_economy(key) || has_word(key, &REWARD_WORDS)
}

fn is_clock_key(key: &str) -> bool {
    let w = word_list(key);
    matches!(
        w.last().map(String::as_str),
        Some("at" | "time" | "clock" | "tick" | "seq" | "stamp" | "ts" | "version")
    )
}

/// Outcome of a tail of steps for one player, as named numbers ("more is better").
/// Keys are attribute or leaderstat names (changes), `"Name (text)"` for text
/// attributes that changed (wide measures only) and `"sent Remote.path"` for reward
/// values the server sent the player.
pub type Measure = BTreeMap<String, f64>;

fn measure(
    econ: &Economy,
    before: &Snapshot,
    after: &Snapshot,
    uid: i64,
    inbox: &[InboxMessage],
    wide: bool,
) -> Measure {
    let mut m = Measure::new();
    let b = before.players.iter().find(|p| p.user_id == uid);
    let a = after.players.iter().find(|p| p.user_id == uid);
    let (Some(b), Some(a)) = (b, a) else {
        return m;
    };
    let wanted = |k: &str| !is_clock_key(k) && (wide || is_reward_key(econ, k));
    let num_before: BTreeMap<&str, f64> = b.numbers().collect();
    for (k, v) in a.numbers() {
        if wanted(k) {
            let d = v - num_before.get(k).copied().unwrap_or(0.0);
            if d.is_finite() {
                m.insert(k.to_string(), d);
            }
        }
    }
    for k in num_before.keys() {
        if wanted(k) {
            m.entry(k.to_string()).or_insert(0.0);
        }
    }
    if wide {
        let text = |v: &Val| matches!(v, Val::Str(_) | Val::Bool(_));
        let sb: BTreeMap<&str, &Val> = b
            .attrs
            .iter()
            .filter(|(_, v)| text(v))
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        for (k, v) in a.attrs.iter().filter(|(_, v)| text(v)) {
            if is_clock_key(k) {
                continue;
            }
            let old = sb.get(k.as_str());
            let changed = old.is_none_or(|o| *o != v);
            // A list-like text attribute ("A,B,C") grows when something is granted.
            let grew = match (old, v) {
                (Some(Val::Str(o)), Val::Str(n)) => n.len() as f64 - o.len() as f64,
                (None, Val::Str(n)) => n.len() as f64,
                _ => 0.0,
            };
            m.insert(
                format!("{k} (text)"),
                if changed { grew.max(1.0) } else { 0.0 },
            );
        }
    }
    for msg in inbox {
        for a in &msg.args {
            leaves(a, &msg.remote, &mut |path, key, n| {
                if is_reward_key(econ, key) && n.is_finite() {
                    let e = m.entry(format!("sent {path}")).or_insert(f64::MIN);
                    *e = e.max(n);
                }
            });
        }
    }
    m
}

fn leaves(v: &Val, path: &str, f: &mut dyn FnMut(&str, &str, f64)) {
    match v {
        Val::Map(m) => {
            for (k, v) in m {
                let p = format!("{path}.{k}");
                match v {
                    Val::Num(n) => f(&p, k, *n),
                    _ => leaves(v, &p, f),
                }
            }
        }
        Val::Arr(a) => {
            for v in a.iter().take(8) {
                leaves(v, path, f);
            }
        }
        _ => {}
    }
}

/// `Some(key)` when `a` is at least as good as `b` everywhere and strictly better in
/// `key` (the largest relative gain). Values the server sent only count when both
/// runs got them.
pub fn dominates(a: &Measure, b: &Measure) -> Option<String> {
    let mut best: Option<(String, f64)> = None;
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for k in keys {
        let sent = k.starts_with("sent ");
        let (x, y) = match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) => (*x, *y),
            (Some(x), None) if !sent => (*x, 0.0),
            (None, Some(y)) if !sent => (0.0, *y),
            _ => continue,
        };
        let tol = 1e-9 * x.abs().max(y.abs()).max(1.0);
        if x + tol < y {
            return None;
        }
        if x > y + tol {
            let gain = (x - y) / y.abs().max(1.0);
            if best.as_ref().is_none_or(|(_, g)| gain > *g) {
                best = Some((k.clone(), gain));
            }
        }
    }
    best.map(|(k, _)| k)
}

fn changed(m: &Measure) -> bool {
    m.iter().any(|(k, v)| !k.starts_with("sent ") && *v != 0.0)
}

fn did_something(m: &Measure) -> bool {
    changed(m) || m.keys().any(|k| k.starts_with("sent "))
}

fn changes(m: &Measure) -> String {
    let parts: Vec<String> = m
        .iter()
        .filter(|(k, v)| !k.starts_with("sent ") && **v != 0.0)
        .take(4)
        .map(|(k, v)| match k.strip_suffix(" (text)") {
            Some(name) => format!("{name} changed"),
            None => format!("{k} {}{}", if *v > 0.0 { "+" } else { "" }, fmt_num(*v)),
        })
        .collect();
    if parts.is_empty() {
        "a reward value sent to the client".into()
    } else {
        parts.join(", ")
    }
}

// ---------------------------------------------------------------------------
// Findings and replays
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FindingKind {
    /// An economy value became NaN or infinite.
    NonFinite,
    /// An economy value went below zero.
    Negative,
    /// An economy value passed 2^53, where doubles stop counting exactly.
    Overflow,
    /// A save the DataStore would reject (invalid UTF-8, mixed tables, ...): progress is lost.
    SaveRejected,
    /// NaN or infinity was written to the DataStore.
    NonFiniteSaved,
    /// A server call never returned (infinite loop on client input).
    Hang,
    /// A number the client picks decides how big the reward is.
    ClientChosenReward,
    /// A negative amount pays the player where a positive one charges them.
    ReversedTrade,
    /// `PromptGamePassPurchaseFinished` grants without checking ownership.
    UnverifiedPassGrant,
    /// Re-firing a purchase signal grants again.
    RepeatGrant,
    /// A developer product is granted outside `ProcessReceipt`.
    GrantOutsideReceipt,
    /// The same receipt (`PurchaseId`) grants twice.
    ReceiptReplay,
    /// Two requests at the same moment get more than the same two in a row.
    Race,
}

impl FindingKind {
    pub fn severity(self) -> &'static str {
        match self {
            FindingKind::GrantOutsideReceipt
            | FindingKind::ReceiptReplay
            | FindingKind::NonFinite
            | FindingKind::ReversedTrade
            | FindingKind::Race => "Critical",
            FindingKind::Negative
            | FindingKind::Overflow
            | FindingKind::SaveRejected
            | FindingKind::NonFiniteSaved
            | FindingKind::ClientChosenReward
            | FindingKind::RepeatGrant
            | FindingKind::Hang => "High",
            FindingKind::UnverifiedPassGrant => "High",
        }
    }

    /// The static rule this kind confirms, when there is one.
    pub fn rule(self) -> Option<&'static str> {
        match self {
            FindingKind::ClientChosenReward => Some("ARB-019"),
            FindingKind::NonFinite | FindingKind::ReversedTrade | FindingKind::Negative => {
                Some("ARB-001")
            }
            FindingKind::SaveRejected | FindingKind::NonFiniteSaved => Some("ARB-023"),
            FindingKind::ReceiptReplay => Some("ARB-006"),
            FindingKind::Race => Some("ARB-018"),
            FindingKind::Hang => Some("ARB-021"),
            FindingKind::UnverifiedPassGrant
            | FindingKind::RepeatGrant
            | FindingKind::GrantOutsideReceipt => Some("ARB-022"),
            FindingKind::Overflow => None,
        }
    }
}

/// What the replay showed the last time it ran.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// One line: what happened.
    pub summary: String,
    /// The exploit run's outcome (differential findings).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exploit: Measure,
    /// The honest run's outcome (differential findings).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub baseline: Measure,
}

/// A rule break the runtime saw happen, with the steps that make it happen again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFinding {
    pub id: String,
    pub kind: FindingKind,
    pub severity: String,
    /// Ledger surface name (`Intent:CommitTiming`, `MarketplaceService.ProcessReceipt`).
    pub surface: String,
    /// The static rule this confirms, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub title: String,
    /// The player the exploit is for (index into [`PLAYERS`]).
    pub player: usize,
    /// The value involved, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat: Option<String>,
    pub config: RunConfig,
    /// Steps that set the scene (and, for state findings, show the break).
    pub prefix: Vec<Step>,
    /// Differential findings: the exploit steps, compared with `baseline`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tail: Vec<Step>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Vec<Step>>,
    /// Compare every attribute, not only economy and reward values.
    #[serde(default)]
    pub wide: bool,
    pub evidence: Evidence,
    /// True when the shrunk replay reproduced the finding in a fresh world.
    #[serde(default)]
    pub reproduced: bool,
}

impl RuntimeFinding {
    /// The steps of the exploit, in order.
    pub fn steps(&self) -> Vec<Step> {
        self.prefix
            .iter()
            .chain(self.tail.iter())
            .cloned()
            .collect()
    }
}

/// A replay file: everything needed to run a finding again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Replay {
    pub arbiter_replay: u32,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub economy: Economy,
    pub finding: RuntimeFinding,
}

impl Replay {
    pub fn new(project: &str, economy: &Economy, finding: &RuntimeFinding) -> Replay {
        Replay {
            arbiter_replay: 1,
            project: project.to_string(),
            economy: economy.clone(),
            finding: finding.clone(),
        }
    }
}

/// A state rule broken after a step.
#[derive(Debug, Clone, PartialEq)]
struct Violation {
    kind: FindingKind,
    player: usize,
    stat: String,
    detail: String,
}

fn violations(econ: &Economy, snap: &Snapshot, start: &Snapshot) -> Vec<Violation> {
    let mut out = Vec::new();
    for (pi, p) in snap.players.iter().enumerate() {
        let player = PLAYERS.iter().position(|x| x.0 == p.user_id).unwrap_or(pi);
        let start_p = start.players.iter().find(|s| s.user_id == p.user_id);
        for (k, v) in p.numbers() {
            if !econ.is_economy(k) {
                continue;
            }
            let was = start_p.and_then(|s| s.number(k));
            let mut push = |kind, detail: String| {
                out.push(Violation {
                    kind,
                    player,
                    stat: k.to_string(),
                    detail,
                })
            };
            if !v.is_finite() {
                if was.is_none_or(f64::is_finite) {
                    push(
                        FindingKind::NonFinite,
                        format!("{k} became {}", show(&Val::Num(v))),
                    );
                }
            } else if v < 0.0 && was.is_none_or(|w| w >= 0.0) {
                push(FindingKind::Negative, format!("{k} went to {}", fmt_num(v)));
            } else if v.abs() > MAX_SAFE && was.is_none_or(|w| w.abs() <= MAX_SAFE) {
                push(FindingKind::Overflow, format!("{k} reached {v:e}"));
            }
        }
    }
    out
}

fn event_violations(world: &World) -> Vec<Violation> {
    let mut out = Vec::new();
    for e in world.take_events() {
        let kind = match e.kind.as_str() {
            "datastore_rejected" => FindingKind::SaveRejected,
            "datastore_nonfinite" => FindingKind::NonFiniteSaved,
            _ => continue,
        };
        let store = e.data.get("store").and_then(Val::as_str).unwrap_or("?");
        let why = match e.data.get("reason").or_else(|| e.data.get("path")) {
            Some(Val::Str(b)) => String::from_utf8_lossy(b).into_owned(),
            Some(v) => show(v),
            None => String::new(),
        };
        out.push(Violation {
            kind,
            player: 0,
            stat: store.to_string(),
            detail: format!("DataStore \"{store}\": {why}"),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// The fuzzer
// ---------------------------------------------------------------------------

/// `ARBITER_RUNTIME_DEBUG=1` prints what each probe saw, for tuning.
fn debug_on() -> bool {
    std::env::var_os("ARBITER_RUNTIME_DEBUG").is_some()
}

/// A static finding the runtime should try to confirm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suspect {
    pub surface: String,
    pub rule_id: String,
}

#[derive(Debug, Clone)]
pub struct FuzzOptions {
    pub seed: u64,
    pub players: usize,
    /// Wall-clock budget for exploring and probing (shrinking may take up to a minute more).
    pub budget: Duration,
    pub episodes: usize,
    pub episode_len: usize,
    /// Most fresh-world replays spent shrinking one finding.
    pub shrink_budget: usize,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        FuzzOptions {
            seed: 1,
            players: 2,
            budget: Duration::from_secs(240),
            episodes: 6,
            episode_len: 60,
            shrink_budget: 60,
        }
    }
}

/// A client action the fuzzer can send, with how to build its arguments.
#[derive(Debug, Clone)]
struct Action {
    surface: String,
    remote: Vec<String>,
    invoke: bool,
    /// Literal leading arguments (a dispatcher's action name).
    fixed: Vec<Val>,
    /// Shapes of the arguments after `fixed`.
    shapes: Vec<ValueShape>,
    /// The handler's parameter names for those arguments, when its source shows them.
    params: Vec<String>,
}

/// What the runtime found and covered.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FuzzReport {
    pub findings: Vec<RuntimeFinding>,
    /// Handlers the running game registered.
    pub handlers: Vec<String>,
    /// Client actions that changed something.
    pub reached: Vec<String>,
    /// Client actions the fuzzer never got to do anything.
    pub unreached: Vec<String>,
    /// Distinct script errors: (where, message, count).
    pub script_errors: Vec<(String, String, usize)>,
    /// Engine members the scripts used that the mock does not model.
    pub unmodelled: Vec<String>,
    pub worlds: usize,
    pub steps: usize,
    pub elapsed_ms: u128,
    /// Things the run could not do, in plain words.
    pub notes: Vec<String>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> Option<&'a T> {
        if xs.is_empty() {
            None
        } else {
            Some(&xs[self.below(xs.len())])
        }
    }
}

/// Runs the whole fuzzer on a loaded program.
pub struct Fuzzer {
    program: Rc<Program>,
    model: GameModel,
    pub economy: Economy,
    suspects: Vec<Suspect>,
    opts: FuzzOptions,
    rng: Rng,
    deadline: Instant,
    /// End of the current pass; each pass gets a share of the budget.
    phase_end: Instant,
    started: Instant,
    actions: Vec<Action>,
    move_targets: Vec<Vec<String>>,
    touch_targets: Vec<Vec<String>>,
    triggers: Vec<Vec<String>>,
    passes: BTreeSet<u64>,
    products: BTreeSet<u64>,
    has_receipt: bool,
    has_pass_finished: bool,
    has_product_finished: bool,
    /// Surface -> steps that made it do something (ending with that action).
    reached: BTreeMap<String, Vec<Step>>,
    findings: Vec<RuntimeFinding>,
    seen: BTreeSet<(FindingKind, String, String)>,
    report: FuzzReport,
    errors: BTreeMap<(String, String), usize>,
    unmodelled: BTreeSet<String>,
}

impl Fuzzer {
    pub fn new(
        program: Rc<Program>,
        model: GameModel,
        suspects: Vec<Suspect>,
        opts: FuzzOptions,
    ) -> Fuzzer {
        let economy = Economy::from_model(&model);
        let now = Instant::now();
        Fuzzer {
            rng: Rng(opts.seed ^ 0xA5A5_5A5A_1234_5678),
            deadline: now + opts.budget,
            phase_end: now + opts.budget,
            started: now,
            program,
            model,
            economy,
            suspects,
            opts,
            actions: Vec::new(),
            move_targets: Vec::new(),
            touch_targets: Vec::new(),
            triggers: Vec::new(),
            passes: BTreeSet::new(),
            products: BTreeSet::new(),
            has_receipt: false,
            has_pass_finished: false,
            has_product_finished: false,
            reached: BTreeMap::new(),
            findings: Vec::new(),
            seen: BTreeSet::new(),
            report: FuzzReport::default(),
            errors: BTreeMap::new(),
            unmodelled: BTreeSet::new(),
        }
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline.min(self.phase_end)
    }

    /// Gives the next pass the budget up to `until` (a share of the whole). Time a pass
    /// leaves unused goes to the next one.
    fn phase(&mut self, name: &str, until: f64) {
        self.phase_end = self.started + self.opts.budget.mul_f64(until);
        if debug_on() {
            for (k, v) in &self.reached {
                eprintln!("[rt]   reached {k} in {} steps", v.len());
            }
            eprintln!(
                "[rt] {name} from {:.1}s (worlds {}, steps {})",
                self.started.elapsed().as_secs_f64(),
                self.report.worlds,
                self.report.steps
            );
        }
    }

    fn config(&self, n: u64) -> RunConfig {
        RunConfig {
            seed: self.opts.seed.wrapping_mul(1000).wrapping_add(n),
            players: self.opts.players,
            studio: false,
            datastore_failures: false,
        }
    }

    fn start(&mut self, cfg: &RunConfig) -> Result<Runner, WorldError> {
        self.report.worlds += 1;
        Runner::start(&self.program, cfg)
    }

    /// Collects what the world shows after a run (errors, unmodelled members).
    fn absorb(&mut self, r: &Runner) {
        self.report.steps += r.steps_run;
        for e in r.world.errors() {
            let first = e.message.lines().next().unwrap_or("").to_string();
            *self.errors.entry((e.context.clone(), first)).or_default() += 1;
        }
        for (c, m) in r.world.state.borrow().unmodelled.iter() {
            self.unmodelled.insert(format!("{c}.{m}"));
        }
    }

    /// Runs every pass and returns the report.
    pub fn run(mut self) -> FuzzReport {
        if let Err(e) = self.discover() {
            self.report
                .notes
                .push(format!("The game did not start in the runtime: {e}"));
            return self.finish();
        }
        self.phase("explore", 0.25);
        self.explore();
        self.phase("reach", 0.45);
        self.reach();
        self.phase("rewards", 0.75);
        self.probe_rewards();
        self.phase("purchases", 0.87);
        self.probe_purchases();
        self.phase("races", 1.0);
        self.probe_races();
        self.phase("shrink", 1.0);
        self.shrink_all();
        self.finish()
    }

    fn finish(mut self) -> FuzzReport {
        let mut errs: Vec<(String, String, usize)> = self
            .errors
            .iter()
            .map(|((c, m), n)| (c.clone(), m.clone(), *n))
            .collect();
        errs.sort_by_key(|e| std::cmp::Reverse(e.2));
        errs.truncate(30);
        self.report.script_errors = errs;
        self.report.unmodelled = self.unmodelled.iter().take(60).cloned().collect();
        self.report.reached = self.reached.keys().cloned().collect();
        let mut unreached: Vec<String> = self
            .actions
            .iter()
            .map(|a| a.surface.clone())
            .filter(|s| !self.reached.contains_key(s))
            .collect();
        unreached.dedup();
        self.report.unreached = unreached;
        for (i, f) in self.findings.iter_mut().enumerate() {
            f.id = format!("RT-{:03}", i + 1);
        }
        self.report.findings = self.findings;
        self.report.elapsed_ms = self.started.elapsed().as_millis();
        self.report
    }

    // ----- discovery --------------------------------------------------------

    fn discover(&mut self) -> Result<(), WorldError> {
        let cfg = self.config(0);
        let r = self.start(&cfg)?;
        let handlers = r.world.handlers()?;
        self.report.handlers = handlers
            .iter()
            .map(|h| format!("{} {}", h.name(), h.event))
            .collect();
        for h in &handlers {
            self.add_handler(h);
        }
        self.find_move_targets();
        self.absorb(&r);
        if self.actions.is_empty() && self.triggers.is_empty() && self.touch_targets.is_empty() {
            self.report
                .notes
                .push("No client-reachable handler was registered when the game started.".into());
        }
        Ok(())
    }

    fn add_handler(&mut self, h: &Handler) {
        match h.class.as_str() {
            "RemoteEvent" | "UnreliableRemoteEvent" | "RemoteFunction" => {
                if h.listeners == 0 {
                    return;
                }
                let invoke = h.class == "RemoteFunction";
                let name = h.path.last().cloned().unwrap_or_default();
                let parent = h.path.iter().rev().nth(1).cloned();
                let target = self
                    .model
                    .remotes
                    .iter()
                    .find(|t| {
                        t.instance_name == name && (t.container.is_none() || t.container == parent)
                    })
                    .or_else(|| self.model.remotes.iter().find(|t| t.instance_name == name))
                    .cloned();
                let surface_base = target
                    .as_ref()
                    .map(|t| t.surface_name.clone())
                    .unwrap_or_else(|| name.clone());
                match target.as_ref().and_then(|t| t.dispatch.as_ref()) {
                    Some(d) if d.actions.iter().any(|a| a.accepted) => {
                        for a in d.actions.iter().filter(|a| a.accepted) {
                            let shapes = if a.payload.kind == ValueKind::Absent {
                                Vec::new()
                            } else {
                                vec![a.payload.clone()]
                            };
                            self.actions.push(Action {
                                surface: format!("{surface_base}:{}", a.name),
                                remote: h.path.clone(),
                                invoke,
                                fixed: vec![Val::str(&a.name)],
                                shapes,
                                params: Vec::new(),
                            });
                        }
                    }
                    _ => {
                        let mut shapes = target.map(|t| t.args).unwrap_or_default();
                        if shapes.is_empty() {
                            shapes = vec![ValueShape::default(), ValueShape::default()];
                        }
                        while shapes.last().is_some_and(|s| s.kind == ValueKind::Absent) {
                            shapes.pop();
                        }
                        let params = h
                            .origin
                            .as_ref()
                            .map(|(src, line)| self.param_names(src, *line))
                            .unwrap_or_default();
                        self.actions.push(Action {
                            surface: surface_base,
                            remote: h.path.clone(),
                            invoke,
                            fixed: Vec::new(),
                            shapes,
                            params,
                        });
                    }
                }
            }
            "MarketplaceService" => match h.event.as_str() {
                "ProcessReceipt" => self.has_receipt = true,
                "PromptGamePassPurchaseFinished" => self.has_pass_finished = true,
                "PromptProductPurchaseFinished" => self.has_product_finished = true,
                _ => {}
            },
            _ => {
                if h.event == "Touched" {
                    self.touch_targets.push(h.path.clone());
                } else {
                    self.triggers.push(h.path.clone());
                }
            }
        }
    }

    /// Names of a handler's parameters after `player`, read from the line its function
    /// starts on (`function(player, score)`).
    fn param_names(&self, src: &str, line: u32) -> Vec<String> {
        let Some(script) = self.program.scripts.iter().find(|s| s.path == src) else {
            return Vec::new();
        };
        let Some(text) = script.source.lines().nth(line.saturating_sub(1) as usize) else {
            return Vec::new();
        };
        let Some(start) = text.find("function") else {
            return Vec::new();
        };
        let rest = &text[start..];
        let (Some(open), Some(close)) = (rest.find('('), rest.find(')')) else {
            return Vec::new();
        };
        if close < open {
            return Vec::new();
        }
        rest[open + 1..close]
            .split(',')
            .skip(1)
            .map(|p| p.split(':').next().unwrap_or("").trim().to_string())
            .collect()
    }

    /// The name a value at `path` in an action's arguments goes by: a table field, or
    /// the handler's parameter.
    fn arg_name(&self, surface: &str, args: &[Val], path: &[usize]) -> Option<String> {
        path_name(args, path).or_else(|| {
            let a = self.actions.iter().find(|a| a.surface == surface)?;
            let i = path.first()?.checked_sub(a.fixed.len())?;
            a.params
                .get(i)
                .filter(|n| !n.is_empty() && *n != "...")
                .cloned()
        })
    }

    /// Parts in Workspace whose names appear as string literals in server scripts
    /// (`WorldSetup.anchor("LaunchLine", "Anchor_LaunchLine")`): places a handler may
    /// expect the player to stand.
    fn find_move_targets(&mut self) {
        let mut names = BTreeSet::new();
        for s in self.program.server_sources() {
            for lit in string_literals(&s.source) {
                if lit
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == ' ')
                {
                    names.insert(lit);
                }
            }
        }
        let workspace = self
            .program
            .nodes
            .iter()
            .position(|n| n.class == "Workspace")
            .map(|i| i as u32);
        let mut out = Vec::new();
        for n in &names {
            for &id in self.program.find_by_name(n).iter().take(3) {
                if self.program.is_part(id) && self.program.service_of(id) == workspace {
                    out.push(self.program.name_path(id));
                }
            }
        }
        out.sort();
        out.dedup();
        out.truncate(40);
        self.move_targets = out;
    }

    // ----- value generation -------------------------------------------------

    fn bad_number(&mut self) -> f64 {
        let xs = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            -100.0,
            -1e9,
            1e9,
            1e18,
            MAX_SAFE * 4.0,
            0.5,
            -0.0,
            1e308,
        ];
        *self.rng.pick(&xs).unwrap()
    }

    fn number(&mut self, shape: &ValueShape) -> f64 {
        if !shape.numbers.is_empty() && self.rng.chance(0.4) {
            return *self.rng.pick(&shape.numbers).unwrap();
        }
        if self.rng.chance(0.45) {
            return self.bad_number();
        }
        let xs = [0.0, 1.0, 2.0, 3.0, 5.0, 10.0, 100.0, 0.25, 0.75];
        *self.rng.pick(&xs).unwrap()
    }

    fn string(&mut self, shape: &ValueShape) -> Val {
        if !shape.strings.is_empty() && self.rng.chance(0.75) {
            return Val::str(self.rng.pick(&shape.strings).unwrap());
        }
        match self.rng.below(6) {
            0 => Val::str(""),
            1 => Val::Str(vec![0xFF, 0xFE, b'x']),
            2 => Val::Str(vec![b'A'; 100_000]),
            3 => Val::str("\0nul"),
            4 => Val::str("nil"),
            _ => Val::str("Test"),
        }
    }

    fn value(&mut self, shape: &ValueShape, depth: usize) -> Val {
        if let Some(e) = &shape.echo {
            if self.rng.chance(0.85) {
                return Val::Map(vec![("$echo".into(), Val::str(e))]);
            }
        }
        // Sometimes the wrong type entirely.
        if self.rng.chance(0.08) {
            return match self.rng.below(4) {
                0 => Val::Nil,
                1 => Val::Num(self.bad_number()),
                2 => Val::str("x"),
                _ => Val::Map(vec![]),
            };
        }
        match shape.kind {
            ValueKind::Absent => Val::Nil,
            ValueKind::Number => Val::Num(self.number(shape)),
            ValueKind::String => self.string(shape),
            ValueKind::Boolean => Val::Bool(self.rng.chance(0.5)),
            ValueKind::Table if shape.fields.is_empty() => {
                Val::Arr(vec![Val::Num(self.number(shape))])
            }
            ValueKind::Table => {
                let mut m = Vec::new();
                for f in &shape.fields {
                    if depth < 4 && !self.rng.chance(0.05) {
                        m.push((f.name.clone(), self.value(&f.shape, depth + 1)));
                    }
                }
                Val::Map(m)
            }
            ValueKind::Unknown => match self.rng.below(5) {
                0 => Val::Num(self.number(shape)),
                1 => self.string(shape),
                2 => Val::Bool(true),
                3 => Val::Nil,
                _ => Val::Map(vec![("amount".into(), Val::Num(self.bad_number()))]),
            },
        }
    }

    fn make_step(a: &Action, player: usize, args: Vec<Val>) -> Step {
        if a.invoke {
            Step::Invoke {
                player,
                remote: a.remote.clone(),
                args,
                surface: Some(a.surface.clone()),
            }
        } else {
            Step::Fire {
                player,
                remote: a.remote.clone(),
                args,
                surface: Some(a.surface.clone()),
            }
        }
    }

    fn action_step(&mut self, a: &Action, player: usize) -> Step {
        let mut args = a.fixed.clone();
        for s in &a.shapes {
            args.push(self.value(s, 0));
        }
        Self::make_step(a, player, args)
    }

    /// The action with ordinary values: literals first, small numbers, echoes.
    fn action_step_plain(a: &Action, player: usize) -> Step {
        let mut args = a.fixed.clone();
        args.extend(a.shapes.iter().map(|s| plain_value(s, 0)));
        Self::make_step(a, player, args)
    }

    fn random_step(&mut self, unreached_bias: bool) -> Step {
        let player = self.rng.below(self.opts.players.max(1));
        let roll = self.rng.below(100);
        if roll < 58 && !self.actions.is_empty() {
            let idx = if unreached_bias && self.rng.chance(0.6) {
                let un: Vec<usize> = (0..self.actions.len())
                    .filter(|i| !self.reached.contains_key(&self.actions[*i].surface))
                    .collect();
                match self.rng.pick(&un) {
                    Some(i) => *i,
                    None => self.rng.below(self.actions.len()),
                }
            } else {
                self.rng.below(self.actions.len())
            };
            let a = self.actions[idx].clone();
            let s = self.action_step(&a, player);
            if self.rng.chance(0.06) {
                return Step::Together {
                    steps: vec![s.clone(), s],
                };
            }
            return s;
        }
        if roll < 70 && !self.move_targets.is_empty() {
            let target = self.rng.pick(&self.move_targets).unwrap().clone();
            return Step::MoveTo {
                player,
                target,
                touch: false,
            };
        }
        if roll < 75 && !self.touch_targets.is_empty() {
            let target = self.rng.pick(&self.touch_targets).unwrap().clone();
            return Step::MoveTo {
                player,
                target,
                touch: true,
            };
        }
        if roll < 81 && !self.triggers.is_empty() {
            let target = self.rng.pick(&self.triggers).unwrap().clone();
            return Step::Trigger { player, target };
        }
        if roll < 84 && self.has_receipt && !self.products.is_empty() {
            let ids: Vec<u64> = self.products.iter().copied().collect();
            let id = *self.rng.pick(&ids).unwrap();
            let n = self.rng.below(4);
            return Step::Receipt {
                player,
                product_id: id as f64,
                purchase_id: format!("P{n}"),
            };
        }
        if roll < 86 {
            return Step::Rejoin { player };
        }
        let seconds = if self.rng.chance(0.7) {
            WAITS[self.rng.below(2)]
        } else {
            *self.rng.pick(&WAITS).unwrap()
        };
        Step::Wait { seconds }
    }

    /// Remembers purchase ids the game prompted, from the world's events.
    fn note_prompts(&mut self, world: &World) {
        let state = world.state.borrow();
        for e in state.events.iter().filter(|e| e.kind == "prompt") {
            let id = e.data.get("id").and_then(Val::as_f64).unwrap_or(0.0);
            if !(id.is_finite() && id >= 1.0) {
                continue;
            }
            match e.data.get("kind").and_then(Val::as_str) {
                Some("GamePass") => {
                    self.passes.insert(id as u64);
                }
                Some("Product") => {
                    self.products.insert(id as u64);
                }
                _ => {}
            }
        }
    }

    fn record(&mut self, f: RuntimeFinding) {
        let key = (
            f.kind,
            f.surface.clone(),
            f.stat.clone().unwrap_or_default(),
        );
        if self.seen.insert(key) {
            self.findings.push(f);
        }
    }

    fn state_finding(
        &self,
        v: &Violation,
        surface: Option<String>,
        cfg: &RunConfig,
        steps: Vec<Step>,
    ) -> RuntimeFinding {
        let surface = surface.unwrap_or_else(|| "(game loop)".into());
        let title = match v.kind {
            FindingKind::NonFinite => format!("{} can be made NaN or infinite", v.stat),
            FindingKind::Negative => format!("{} can be made negative", v.stat),
            FindingKind::Overflow => {
                format!("{} can grow past what a number holds exactly", v.stat)
            }
            FindingKind::SaveRejected => {
                "A client value makes a DataStore save fail, so that save is lost".into()
            }
            FindingKind::NonFiniteSaved => "NaN or infinity gets written to the DataStore".into(),
            FindingKind::Hang => "A client request makes the server hang".into(),
            _ => v.detail.clone(),
        };
        RuntimeFinding {
            id: String::new(),
            kind: v.kind,
            severity: v.kind.severity().into(),
            surface,
            rule_id: v.kind.rule().map(String::from),
            title,
            player: v.player,
            stat: (!v.stat.is_empty()).then(|| v.stat.clone()),
            config: cfg.clone(),
            prefix: steps,
            tail: Vec::new(),
            baseline: None,
            wide: false,
            evidence: Evidence {
                summary: v.detail.clone(),
                ..Evidence::default()
            },
            reproduced: false,
        }
    }

    // ----- pass 1: explore --------------------------------------------------

    fn explore(&mut self) {
        for ep in 0..self.opts.episodes {
            if self.out_of_time() {
                self.report
                    .notes
                    .push("Exploration stopped early: the time budget was used.".into());
                break;
            }
            let cfg = self.config(1 + ep as u64);
            let mut r = match self.start(&cfg) {
                Ok(r) => r,
                Err(e) => {
                    self.report
                        .notes
                        .push(format!("A world failed to start: {e}"));
                    break;
                }
            };
            let start = r.world.snapshot().unwrap_or_default();
            let mut steps = Vec::new();
            for _ in 0..self.opts.episode_len {
                if self.out_of_time() {
                    break;
                }
                let step = self.random_step(ep % 2 == 1);
                steps.push(step.clone());
                if !self.run_observed(&mut r, &cfg, &start, &step, &steps) {
                    break;
                }
            }
            self.absorb(&r);
        }
    }

    /// Runs one step, checking every rule. Returns false when the world can't go on.
    fn run_observed(
        &mut self,
        r: &mut Runner,
        cfg: &RunConfig,
        start: &Snapshot,
        step: &Step,
        steps: &[Step],
    ) -> bool {
        let Ok(before) = r.world.snapshot() else {
            return false;
        };
        let out = match r.run(step) {
            Ok(o) => o,
            Err(WorldError::TimeLimit(_)) | Err(WorldError::MemoryLimit) => {
                let v = Violation {
                    kind: FindingKind::Hang,
                    player: step.player().unwrap_or(0),
                    stat: String::new(),
                    detail: format!("{} never returned (time or memory limit)", step.describe()),
                };
                let f = self.state_finding(&v, step.surface(), cfg, steps.to_vec());
                self.record(f);
                return false;
            }
            Err(_) => return false,
        };
        self.note_prompts(&r.world);
        let Ok(after) = r.world.snapshot() else {
            return false;
        };
        if let (Some(p), Some(surface)) = (step.player(), step.surface()) {
            let uid = PLAYERS[p.min(PLAYERS.len() - 1)].0;
            let inbox = out.inbox.get(p).map(Vec::as_slice).unwrap_or(&[]);
            let m = measure(&self.economy, &before, &after, uid, inbox, true);
            if (changed(&m) || !inbox.is_empty()) && !self.reached.contains_key(&surface) {
                self.reached.insert(surface, steps.to_vec());
            }
        }
        let old = violations(&self.economy, &before, start);
        let mut vs = violations(&self.economy, &after, start);
        vs.retain(|v| !old.contains(v));
        vs.extend(event_violations(&r.world));
        for v in vs {
            let f = self.state_finding(&v, step.surface(), cfg, steps.to_vec());
            self.record(f);
        }
        true
    }

    // ----- pass 2: reach ------------------------------------------------------

    /// Retries actions that never did anything, after setups that made others work.
    fn reach(&mut self) {
        let actions = self.actions.clone();
        let mut n = 100;
        for a in actions {
            if self.out_of_time() {
                break;
            }
            if self.reached.contains_key(&a.surface) {
                continue;
            }
            n += 1;
            let cfg = self.config(n);
            let Ok(mut r) = self.start(&cfg) else { break };
            let start = r.world.snapshot().unwrap_or_default();
            let mut setups: Vec<Vec<Step>> = vec![Vec::new()];
            for target in self.move_targets.clone() {
                setups.push(vec![Step::MoveTo {
                    player: 0,
                    target,
                    touch: false,
                }]);
            }
            let prior: Vec<Vec<Step>> = self.reached.values().take(8).cloned().collect();
            for p in prior {
                for w in [1.0, 15.0] {
                    let mut s: Vec<Step> = p
                        .iter()
                        .filter(|s| s.player().is_none_or(|x| x == 0))
                        .cloned()
                        .collect();
                    s.push(Step::Wait { seconds: w });
                    setups.push(s);
                }
            }
            let mut steps: Vec<Step> = Vec::new();
            'setups: for setup in setups {
                if self.out_of_time() {
                    break;
                }
                for s in setup {
                    steps.push(s.clone());
                    if !self.run_observed(&mut r, &cfg, &start, &s, &steps) {
                        break 'setups;
                    }
                }
                let step = Self::action_step_plain(&a, 0);
                steps.push(step.clone());
                if !self.run_observed(&mut r, &cfg, &start, &step, &steps) {
                    break;
                }
                if self.reached.contains_key(&a.surface) {
                    break;
                }
            }
            self.absorb(&r);
        }
        // The probes cut each action's setup down to what it needs, flagged ones first.
    }

    /// Does the last step of `steps` still do something after these steps?
    fn reaches(&mut self, steps: &[Step]) -> bool {
        let Some(last) = steps.last() else {
            return false;
        };
        let player = last.player().unwrap_or(0);
        let cfg = self.config(400);
        let prefix = &steps[..steps.len() - 1];
        let Some((m, _, inbox)) =
            self.measure_run(&cfg, prefix, &steps[steps.len() - 1..], player, true)
        else {
            return false;
        };
        if !changed(&m) && inbox == 0 {
            return false;
        }
        // Against the same time passing without the action: income ticking or a pump
        // left running is not the action doing something.
        let idle = [Step::Wait {
            seconds: STEP_SETTLE,
        }];
        match self.measure_run(&cfg, prefix, &idle, player, true) {
            Some((mb, _, ib)) => m != mb || inbox > ib,
            None => true,
        }
    }

    /// Cuts the steps that lead to an action down to the ones it needs (delta debugging
    /// over the setup, keeping the action last), within `budget` worlds.
    fn shrink_reach(&mut self, steps: Vec<Step>, budget: usize) -> Vec<Step> {
        let last = steps.last().cloned().unwrap();
        let alone = vec![last.clone()];
        if steps.len() == 1 || self.reaches(&alone) {
            return alone;
        }
        // An action that echoes a server value (a pull's seq) usually just needs the
        // action that sends it first: try the shortest other reached setups by the same
        // player, with a short and a long wait, before cutting the long one.
        let me = last.player().unwrap_or(0);
        let mine = last.surface();
        // The action with ordinary values, echoing what the server sent.
        let plain = self
            .actions
            .iter()
            .find(|a| Some(&a.surface) == mine.as_ref())
            .map(|a| Self::action_step_plain(a, me))
            .filter(Step::echoes);
        if let Some(act) = plain.or_else(|| last.echoes().then(|| last.clone())) {
            let mut others: Vec<Vec<Step>> = self
                .reached
                .iter()
                .filter(|(k, v)| Some(k.as_str()) != mine.as_deref() && v.len() <= 3)
                .map(|(_, v)| v.iter().map(|s| s.as_player(me)).collect())
                .collect();
            others.sort_by_key(Vec::len);
            let mut tries = 0;
            for o in others {
                for w in [1.0, 15.0] {
                    if tries >= 16 || self.out_of_time() {
                        break;
                    }
                    tries += 1;
                    let mut cand = o.clone();
                    cand.push(Step::Wait { seconds: w });
                    cand.push(act.clone());
                    if self.reaches(&cand) {
                        return cand;
                    }
                }
            }
        }
        let mut setup = steps[..steps.len() - 1].to_vec();
        let with = |setup: &[Step]| {
            let mut v = setup.to_vec();
            v.push(last.clone());
            v
        };
        let mut spent = 1usize;
        let mut n = 2usize;
        while !setup.is_empty() && spent < budget && !self.out_of_time() {
            let len = setup.len();
            let chunk = len.div_ceil(n);
            let mut reduced = false;
            let mut start = 0;
            while start < len && spent < budget && !self.out_of_time() {
                let end = (start + chunk).min(len);
                let mut cand = setup.clone();
                cand.drain(start..end);
                spent += 1;
                if self.reaches(&with(&cand)) {
                    setup = cand;
                    reduced = true;
                    break;
                }
                start = end;
            }
            if reduced {
                n = (n - 1).max(2);
            } else if chunk <= 1 {
                break;
            } else {
                n = (n * 2).min(len);
            }
        }
        with(&setup)
    }

    // ----- pass 3: probes -----------------------------------------------------

    /// Runs `prefix` then `tail` in a fresh world and measures the tail. Also returns
    /// the replies and how many messages the player got.
    fn measure_run(
        &mut self,
        cfg: &RunConfig,
        prefix: &[Step],
        tail: &[Step],
        player: usize,
        wide: bool,
    ) -> Option<(Measure, Vec<Option<Val>>, usize)> {
        self.report.worlds += 1;
        let run = measure_run(
            &self.program,
            &self.economy,
            cfg,
            prefix,
            tail,
            player,
            wide,
        )?;
        self.absorb(&run.runner);
        self.note_prompts(&run.runner.world);
        Some((run.measure, run.replies, run.messages))
    }

    /// Does a number the client picks decide the reward? Tries a spread of values for
    /// each numeric argument of each action that worked. Also catches a negative
    /// amount that pays out where a positive one charges.
    fn probe_rewards(&mut self) {
        let mut reached: Vec<(String, Vec<Step>)> = self
            .reached
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // Statically flagged actions first, then the cheapest to reach.
        reached.sort_by_key(|(k, v)| (!self.suspects.iter().any(|s| s.surface == *k), v.len()));
        let flagged: BTreeSet<String> = self.suspects.iter().map(|s| s.surface.clone()).collect();
        let is_suspect = |k: &str| flagged.contains(k);
        let mut weights: f64 = reached
            .iter()
            .map(|(k, _)| if is_suspect(k) { 3.0 } else { 1.0 })
            .sum();
        let phase_end = self.phase_end;
        for (surface, steps) in reached {
            self.phase_end = phase_end;
            if self.out_of_time() {
                break;
            }
            // Each action gets a share of what is left (flagged ones three shares), so
            // one slow action can't starve the rest.
            let w = if is_suspect(&surface) { 3.0 } else { 1.0 };
            let left = phase_end.saturating_duration_since(Instant::now());
            self.phase_end = phase_end.min(Instant::now() + left.mul_f64(w / weights.max(1.0)));
            weights -= w;
            let steps = if steps.len() > 4 {
                let budget = if self.suspects.iter().any(|s| s.surface == surface) {
                    16
                } else {
                    8
                };
                let cut = self.shrink_reach(steps, budget);
                self.reached.insert(surface.clone(), cut.clone());
                cut
            } else {
                steps
            };
            let Some(last) = steps.last().cloned() else {
                continue;
            };
            let Some(args) = last.args().cloned() else {
                continue;
            };
            let player = last.player().unwrap_or(0);
            let suspect = self.suspects.iter().find(|s| s.surface == surface).cloned();
            if debug_on() {
                let d: Vec<String> = steps.iter().map(|s| s.describe()).collect();
                eprintln!(
                    "[rt] probe {surface} (suspect {}) via: {}",
                    suspect.is_some(),
                    d.join(" | ")
                );
            }
            let mut paths = Vec::new();
            for (i, a) in args.iter().enumerate() {
                numeric_paths(a, &mut vec![i], &mut paths);
            }
            for path in paths {
                let name = self.arg_name(&surface, &args, &path);
                let scoreish =
                    suspect.is_some() || name.as_deref().is_some_and(|n| has_word(n, &SCORE_WORDS));
                for extra in [0.0, 15.0, 30.0] {
                    if self.out_of_time() {
                        break;
                    }
                    let mut prefix = steps[..steps.len() - 1].to_vec();
                    if extra > 0.0 {
                        prefix.push(Step::Wait { seconds: extra });
                    }
                    let cfg = self.config(500);
                    let mut results: Vec<(f64, Measure)> = Vec::new();
                    for v in PROBE_VALUES {
                        let tail = vec![with_value(&last, &path, v), Step::Wait { seconds: 1.0 }];
                        if let Some((m, _, _)) =
                            self.measure_run(&cfg, &prefix, &tail, player, false)
                        {
                            results.push((v, m));
                        }
                    }
                    if debug_on() {
                        for (v, m) in &results {
                            eprintln!("[rt]   {path:?}={v} wait {extra}: {m:?}");
                        }
                    }
                    if self.check_reversed(&surface, player, &cfg, &prefix, &last, &path, &results)
                    {
                        break;
                    }
                    if scoreish
                        && self.check_chosen_reward(
                            &surface, player, &cfg, &prefix, &last, &path, &name, &suspect,
                            &results,
                        )
                    {
                        break;
                    }
                    // Waiting longer only matters when nothing differed at all.
                    let distinct: BTreeSet<String> =
                        results.iter().map(|(_, m)| format!("{m:?}")).collect();
                    if distinct.len() > 1 {
                        break;
                    }
                }
            }
        }
        self.phase_end = phase_end;
    }

    #[allow(clippy::too_many_arguments)]
    fn check_reversed(
        &mut self,
        surface: &str,
        player: usize,
        cfg: &RunConfig,
        prefix: &[Step],
        last: &Step,
        path: &[usize],
        results: &[(f64, Measure)],
    ) -> bool {
        let get = |x: f64| results.iter().find(|(v, _)| *v == x).map(|(_, m)| m);
        let Some(neg) = get(-5.0) else { return false };
        for posv in [6.0, 3.0, 1.0] {
            let Some(pos) = get(posv) else { continue };
            let stat = neg.iter().find(|(k, d)| {
                !k.starts_with("sent ") && **d > 0.0 && pos.get(*k).is_some_and(|p| *p < 0.0)
            });
            if let Some((stat, _)) = stat {
                let summary = format!(
                    "sending -5 changes {stat} by {}, sending {} changes it by {}",
                    signed(neg[stat]),
                    fmt_num(posv),
                    signed(pos[stat])
                );
                let f = self.diff_finding(
                    FindingKind::ReversedTrade,
                    surface,
                    format!("A negative amount pays out {stat} on {surface}"),
                    player,
                    Some(stat.clone()),
                    cfg,
                    prefix.to_vec(),
                    with_value(last, path, -5.0),
                    with_value(last, path, posv),
                    neg.clone(),
                    pos.clone(),
                    summary,
                );
                self.record(f);
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn check_chosen_reward(
        &mut self,
        surface: &str,
        player: usize,
        cfg: &RunConfig,
        prefix: &[Step],
        last: &Step,
        path: &[usize],
        name: &Option<String>,
        suspect: &Option<Suspect>,
        results: &[(f64, Measure)],
    ) -> bool {
        // Only values the server acted on; a rejected value is not a reward choice.
        let accepted: Vec<&(f64, Measure)> =
            results.iter().filter(|(_, m)| did_something(m)).collect();
        let mut best: Option<(f64, f64, String, f64)> = None;
        for (va, ma) in &accepted {
            for (vb, mb) in &accepted {
                if va == vb {
                    continue;
                }
                let Some(k) = dominates(ma, mb) else { continue };
                let gain = ma[&k] - mb.get(&k).copied().unwrap_or(0.0);
                if best.as_ref().is_none_or(|b| gain > b.3) {
                    best = Some((*va, *vb, k, gain));
                }
            }
        }
        let Some((hi, lo, key, _)) = best else {
            return false;
        };
        let mh = results.iter().find(|(v, _)| *v == hi).unwrap().1.clone();
        let ml = results.iter().find(|(v, _)| *v == lo).unwrap().1.clone();
        let what = name.clone().unwrap_or_else(|| "the number".into());
        let summary = match key.strip_prefix("sent ") {
            // A value the server sent back (a result's luck or payout), not a stat change.
            Some(leaf) => format!(
                "sending {} as {what} makes the server send {leaf} = {}, sending {} makes it {}",
                show(&Val::Num(hi)),
                fmt_num(mh[&key]),
                show(&Val::Num(lo)),
                fmt_num(ml.get(&key).copied().unwrap_or(0.0)),
            ),
            None => format!(
                "sending {} as {what} gives {key} {}, sending {} gives {}",
                show(&Val::Num(hi)),
                signed(mh[&key]),
                show(&Val::Num(lo)),
                signed(ml.get(&key).copied().unwrap_or(0.0)),
            ),
        };
        let mut f = self.diff_finding(
            FindingKind::ClientChosenReward,
            surface,
            format!("The client's own number decides the reward on {surface}"),
            player,
            Some(key.clone()),
            cfg,
            prefix.to_vec(),
            with_value(last, path, hi),
            with_value(last, path, lo),
            mh,
            ml,
            summary,
        );
        if let Some(s) = suspect {
            f.rule_id = Some(s.rule_id.clone());
        }
        self.record(f);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_finding(
        &self,
        kind: FindingKind,
        surface: &str,
        title: String,
        player: usize,
        stat: Option<String>,
        cfg: &RunConfig,
        prefix: Vec<Step>,
        exploit: Step,
        baseline: Step,
        me: Measure,
        mb: Measure,
        summary: String,
    ) -> RuntimeFinding {
        RuntimeFinding {
            id: String::new(),
            kind,
            severity: kind.severity().into(),
            surface: surface.to_string(),
            rule_id: kind.rule().map(String::from),
            title,
            player,
            stat,
            config: cfg.clone(),
            prefix,
            tail: vec![exploit, Step::Wait { seconds: 1.0 }],
            baseline: Some(vec![baseline, Step::Wait { seconds: 1.0 }]),
            wide: false,
            evidence: Evidence {
                summary,
                exploit: me,
                baseline: mb,
            },
            reproduced: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tail_finding(
        &self,
        kind: FindingKind,
        surface: &str,
        title: String,
        cfg: &RunConfig,
        prefix: Vec<Step>,
        tail: Vec<Step>,
        baseline: Vec<Step>,
        wide: bool,
        ev: Evidence,
    ) -> RuntimeFinding {
        RuntimeFinding {
            id: String::new(),
            kind,
            severity: kind.severity().into(),
            surface: surface.to_string(),
            rule_id: kind.rule().map(String::from),
            title,
            player: 0,
            stat: dominates(&ev.exploit, &ev.baseline),
            config: cfg.clone(),
            prefix,
            tail,
            baseline: Some(baseline),
            wide,
            evidence: ev,
            reproduced: false,
        }
    }

    /// Purchase signals and receipts: grants without a receipt, without an ownership
    /// check, or twice.
    fn probe_purchases(&mut self) {
        let cfg = self.config(700);
        let prefix = vec![Step::Wait { seconds: 1.0 }];
        let settle = Step::Wait { seconds: 2.0 };
        if self.has_pass_finished && self.passes.is_empty() {
            self.report.notes.push(
                "The game grants from PromptGamePassPurchaseFinished, but no game pass was prompted during the run, so pass grants were not checked.".into(),
            );
        }
        if self.has_pass_finished {
            for id in self.passes.clone().into_iter().take(6) {
                if self.out_of_time() {
                    break;
                }
                let id = id as f64;
                let fired = |purchased: bool| Step::PassFinished {
                    player: 0,
                    pass_id: id,
                    purchased,
                };
                let tail = vec![fired(true), settle.clone()];
                let base = vec![fired(false), settle.clone()];
                let (Some((me, _, _)), Some((mb, _, _))) = (
                    self.measure_run(&cfg, &prefix, &tail, 0, true),
                    self.measure_run(&cfg, &prefix, &base, 0, true),
                ) else {
                    continue;
                };
                if dominates(&me, &mb).is_some() {
                    let ev = Evidence {
                        summary: format!(
                            "the signal alone unlocks game pass {} ({}), though the player does not own it in the run",
                            fmt_num(id),
                            changes(&me)
                        ),
                        exploit: me,
                        baseline: mb,
                    };
                    let f = self.tail_finding(
                        FindingKind::UnverifiedPassGrant,
                        "MarketplaceService.PromptGamePassPurchaseFinished",
                        "Game pass perks are granted from PromptGamePassPurchaseFinished without checking ownership".into(),
                        &cfg,
                        prefix.clone(),
                        tail,
                        base,
                        true,
                        ev,
                    );
                    self.record(f);
                }
                // Re-fired by a player who does own the pass.
                let owned = vec![
                    Step::Wait { seconds: 1.0 },
                    Step::OwnPass {
                        player: 0,
                        pass_id: id,
                    },
                    fired(true),
                    settle.clone(),
                ];
                let again = vec![fired(true), settle.clone()];
                let base2 = vec![settle.clone()];
                if let (Some((me, _, _)), Some((mb, _, _))) = (
                    self.measure_run(&cfg, &owned, &again, 0, false),
                    self.measure_run(&cfg, &owned, &base2, 0, false),
                ) {
                    if dominates(&me, &mb).is_some() {
                        let ev = Evidence {
                            summary: format!(
                                "firing the signal again for pass {} grants again ({})",
                                fmt_num(id),
                                changes(&me)
                            ),
                            exploit: me,
                            baseline: mb,
                        };
                        let f = self.tail_finding(
                            FindingKind::RepeatGrant,
                            "MarketplaceService.PromptGamePassPurchaseFinished",
                            "Re-firing PromptGamePassPurchaseFinished grants the pass reward again"
                                .into(),
                            &cfg,
                            owned,
                            again,
                            base2,
                            false,
                            ev,
                        );
                        self.record(f);
                    }
                }
            }
        }
        let products: Vec<u64> = self.products.iter().copied().take(8).collect();
        if (self.has_receipt || self.has_product_finished) && products.is_empty() {
            self.report.notes.push(
                "No developer product was prompted during the run, so receipts were not checked."
                    .into(),
            );
        }
        for id in products {
            if self.out_of_time() {
                break;
            }
            let id = id as f64;
            if self.has_product_finished {
                let fired = |purchased: bool| Step::ProductFinished {
                    player: 0,
                    product_id: id,
                    purchased,
                };
                let tail = vec![fired(true), settle.clone()];
                let base = vec![fired(false), settle.clone()];
                if let (Some((me, _, _)), Some((mb, _, _))) = (
                    self.measure_run(&cfg, &prefix, &tail, 0, true),
                    self.measure_run(&cfg, &prefix, &base, 0, true),
                ) {
                    if dominates(&me, &mb).is_some() {
                        let ev = Evidence {
                            summary: format!(
                                "product {} is granted ({}) from the prompt-finished signal, with no receipt",
                                fmt_num(id),
                                changes(&me)
                            ),
                            exploit: me,
                            baseline: mb,
                        };
                        let f = self.tail_finding(
                            FindingKind::GrantOutsideReceipt,
                            "MarketplaceService.PromptProductPurchaseFinished",
                            "A developer product is granted from PromptProductPurchaseFinished, which does not prove a purchase".into(),
                            &cfg,
                            prefix.clone(),
                            tail,
                            base,
                            true,
                            ev,
                        );
                        self.record(f);
                    }
                }
            }
            if self.has_receipt {
                let receipt = |pid: &str| Step::Receipt {
                    player: 0,
                    product_id: id,
                    purchase_id: pid.to_string(),
                };
                let Some((granted, _, _)) =
                    self.measure_run(&cfg, &prefix, &[receipt("R-1")], 0, true)
                else {
                    continue;
                };
                if !did_something(&granted) {
                    continue;
                }
                let mut first = prefix.clone();
                first.push(receipt("R-1"));
                let tail = vec![receipt("R-1")];
                let base = vec![Step::Wait { seconds: 0.25 }];
                if let (Some((me, _, _)), Some((mb, _, _))) = (
                    self.measure_run(&cfg, &first, &tail, 0, false),
                    self.measure_run(&cfg, &first, &base, 0, false),
                ) {
                    if dominates(&me, &mb).is_some() {
                        let ev = Evidence {
                            summary: format!(
                                "the same PurchaseId for product {} grants a second time ({})",
                                fmt_num(id),
                                changes(&me)
                            ),
                            exploit: me,
                            baseline: mb,
                        };
                        let f = self.tail_finding(
                            FindingKind::ReceiptReplay,
                            "MarketplaceService.ProcessReceipt",
                            "ProcessReceipt grants again when Roblox repeats a receipt".into(),
                            &cfg,
                            first,
                            tail,
                            base,
                            false,
                            ev,
                        );
                        self.record(f);
                    }
                }
            }
        }
    }

    /// Two copies of a request at the same moment, against the same two in a row,
    /// under each order their yields can resume in.
    fn probe_races(&mut self) {
        let reached: Vec<(String, Vec<Step>)> = self
            .reached
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let cfg = self.config(900);
        for (surface, steps) in reached {
            if self.out_of_time() {
                break;
            }
            let Some(last) = steps.last().cloned() else {
                continue;
            };
            if !matches!(last, Step::Fire { .. } | Step::Invoke { .. }) {
                continue;
            }
            let player = last.player().unwrap_or(0);
            let prefix = steps[..steps.len() - 1].to_vec();
            let base = vec![last.clone(), last.clone(), Step::Wait { seconds: 2.0 }];
            let Some((mb, _, _)) = self.measure_run(&cfg, &prefix, &base, player, false) else {
                continue;
            };
            for picks in [vec![], vec![2, 1], vec![1, 2, 2], vec![2, 2, 1]] {
                let mut tail = Vec::new();
                if !picks.is_empty() {
                    tail.push(Step::Choose {
                        kind: "*".into(),
                        picks: picks.clone(),
                    });
                }
                tail.push(Step::Together {
                    steps: vec![last.clone(), last.clone()],
                });
                tail.push(Step::Wait { seconds: 2.0 });
                let Some((me, _, _)) = self.measure_run(&cfg, &prefix, &tail, player, false) else {
                    continue;
                };
                let Some(k) = dominates(&me, &mb) else {
                    continue;
                };
                if k.starts_with("sent ") {
                    continue;
                }
                let ev = Evidence {
                    summary: format!(
                        "two requests at once change {k} by {}, the same two one after another by {}",
                        signed(me[&k]),
                        signed(mb.get(&k).copied().unwrap_or(0.0))
                    ),
                    exploit: me,
                    baseline: mb.clone(),
                };
                let mut f = self.tail_finding(
                    FindingKind::Race,
                    &surface,
                    format!(
                        "Two requests at the same moment on {surface} get more than the same two in a row"
                    ),
                    &cfg,
                    prefix.clone(),
                    tail,
                    base.clone(),
                    false,
                    ev,
                );
                f.player = player;
                self.record(f);
                break;
            }
        }
    }

    // ----- pass 4: shrink ---------------------------------------------------

    fn shrink_all(&mut self) {
        let mut findings = std::mem::take(&mut self.findings);
        let hard_stop = self.deadline + Duration::from_secs(90);
        for f in findings.iter_mut() {
            let budget = if Instant::now() >= hard_stop {
                self.report.notes.push(format!(
                    "\"{}\" was not shrunk: the time budget was used.",
                    f.title
                ));
                0
            } else {
                self.opts.shrink_budget
            };
            if budget > 0 {
                self.report.worlds += shrink(&self.program, &self.economy, f, budget);
            }
            self.report.worlds += 2;
            match verify(&self.program, &self.economy, f) {
                Some(ev) => {
                    f.reproduced = true;
                    if !ev.summary.is_empty() {
                        f.evidence = ev;
                    }
                }
                None => f.reproduced = false,
            }
        }
        let rank = |s: &str| match s {
            "Critical" => 0,
            "High" => 1,
            _ => 2,
        };
        findings.sort_by_key(|f| (!f.reproduced, rank(&f.severity), f.surface.clone()));
        self.findings = findings;
    }
}

fn signed(n: f64) -> String {
    if n > 0.0 {
        format!("+{}", fmt_num(n))
    } else {
        fmt_num(n)
    }
}

fn plain_value(shape: &ValueShape, depth: usize) -> Val {
    if let Some(e) = &shape.echo {
        return Val::Map(vec![("$echo".into(), Val::str(e))]);
    }
    match shape.kind {
        ValueKind::Number => Val::Num(shape.numbers.first().copied().unwrap_or(1.0)),
        ValueKind::String => Val::str(shape.strings.first().map(String::as_str).unwrap_or("Test")),
        ValueKind::Boolean => Val::Bool(true),
        ValueKind::Table if depth < 4 && !shape.fields.is_empty() => Val::Map(
            shape
                .fields
                .iter()
                .map(|f| (f.name.clone(), plain_value(&f.shape, depth + 1)))
                .collect(),
        ),
        ValueKind::Table => Val::Arr(vec![Val::Num(1.0)]),
        ValueKind::Unknown => Val::Num(1.0),
        ValueKind::Absent => Val::Nil,
    }
}

/// String literals in Luau source (single or double quotes, one line, up to 48 bytes).
fn string_literals(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q == b'-' && b.get(i + 1) == Some(&b'-') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if q != b'"' && q != b'\'' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        while j < b.len() && b[j] != q && b[j] != b'\n' {
            if b[j] == b'\\' {
                j += 1;
            }
            j += 1;
        }
        if j < b.len() && b[j] == q && j > start && j - start <= 48 {
            if let Ok(t) = std::str::from_utf8(&b[start..j]) {
                out.push(t.to_string());
            }
        }
        i = j + 1;
    }
    out
}

fn numeric_paths(v: &Val, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    match v {
        Val::Num(_) => out.push(path.clone()),
        Val::Map(m) => {
            for (i, (k, v)) in m.iter().enumerate() {
                if k == "$echo" {
                    continue;
                }
                path.push(i);
                numeric_paths(v, path, out);
                path.pop();
            }
        }
        Val::Arr(a) => {
            for (i, v) in a.iter().enumerate().take(4) {
                path.push(i);
                numeric_paths(v, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn path_name(args: &[Val], path: &[usize]) -> Option<String> {
    let mut cur = args.get(*path.first()?)?;
    let mut name = None;
    for &i in &path[1..] {
        match cur {
            Val::Map(m) => {
                let (k, v) = m.get(i)?;
                name = Some(k.clone());
                cur = v;
            }
            Val::Arr(a) => cur = a.get(i)?,
            _ => return name,
        }
    }
    name
}

fn set_path(args: &mut [Val], path: &[usize], val: Val) {
    let Some(first) = path.first() else { return };
    let Some(mut cur) = args.get_mut(*first) else {
        return;
    };
    for &i in &path[1..] {
        cur = match cur {
            Val::Map(m) => match m.get_mut(i) {
                Some((_, v)) => v,
                None => return,
            },
            Val::Arr(a) => match a.get_mut(i) {
                Some(v) => v,
                None => return,
            },
            _ => return,
        };
    }
    *cur = val;
}

fn with_value(step: &Step, path: &[usize], v: f64) -> Step {
    let mut s = step.clone();
    if let Some(a) = s.args_mut() {
        set_path(a, path, Val::Num(v));
    }
    s
}

struct MeasuredRun {
    measure: Measure,
    replies: Vec<Option<Val>>,
    messages: usize,
    runner: Runner,
}

/// Runs `prefix` then `tail` in a fresh world and measures what `tail` did for `player`.
fn measure_run(
    program: &Rc<Program>,
    econ: &Economy,
    cfg: &RunConfig,
    prefix: &[Step],
    tail: &[Step],
    player: usize,
    wide: bool,
) -> Option<MeasuredRun> {
    let mut r = Runner::start(program, cfg).ok()?;
    for s in prefix {
        r.run(s).ok()?;
    }
    let before = r.world.snapshot().ok()?;
    let mut inbox = Vec::new();
    let mut replies = Vec::new();
    for s in tail {
        let out = r.run(s).ok()?;
        if let Some(m) = out.inbox.into_iter().nth(player) {
            inbox.extend(m);
        }
        replies.push(out.reply);
    }
    let after = r.world.snapshot().ok()?;
    let uid = PLAYERS[player.min(PLAYERS.len() - 1)].0;
    Some(MeasuredRun {
        measure: measure(econ, &before, &after, uid, &inbox, wide),
        replies,
        messages: inbox.len(),
        runner: r,
    })
}

/// Runs a finding again in a fresh world. `Some` with what it showed when it reproduces.
pub fn verify(program: &Rc<Program>, econ: &Economy, f: &RuntimeFinding) -> Option<Evidence> {
    let Some(base) = &f.baseline else {
        return verify_state(program, econ, f);
    };
    let me = measure_run(
        program, econ, &f.config, &f.prefix, &f.tail, f.player, f.wide,
    )?
    .measure;
    let mb = measure_run(program, econ, &f.config, &f.prefix, base, f.player, f.wide)?.measure;
    let ok = match f.kind {
        FindingKind::ReversedTrade => {
            let stat = f.stat.as_deref()?;
            me.get(stat).is_some_and(|x| *x > 0.0) && mb.get(stat).is_some_and(|x| *x < 0.0)
        }
        FindingKind::ClientChosenReward => {
            did_something(&me) && did_something(&mb) && dominates(&me, &mb).is_some()
        }
        _ => dominates(&me, &mb).is_some(),
    };
    if !ok {
        return None;
    }
    let mut ev = f.evidence.clone();
    ev.exploit = me;
    ev.baseline = mb;
    Some(ev)
}

fn verify_state(program: &Rc<Program>, econ: &Economy, f: &RuntimeFinding) -> Option<Evidence> {
    let mut r = Runner::start(program, &f.config).ok()?;
    let start = r.world.snapshot().ok()?;
    for s in &f.prefix {
        match r.run(s) {
            Ok(_) => {}
            Err(WorldError::TimeLimit(_)) | Err(WorldError::MemoryLimit)
                if f.kind == FindingKind::Hang =>
            {
                return Some(Evidence {
                    summary: format!("{} never returned (time or memory limit)", s.describe()),
                    ..Evidence::default()
                });
            }
            Err(_) => return None,
        }
        let snap = r.world.snapshot().ok()?;
        let mut vs = violations(econ, &snap, &start);
        vs.extend(event_violations(&r.world));
        if let Some(v) = vs
            .iter()
            .find(|v| v.kind == f.kind && f.stat.as_deref().is_none_or(|s| s == v.stat))
        {
            return Some(Evidence {
                summary: v.detail.clone(),
                ..Evidence::default()
            });
        }
    }
    None
}

/// Delta debugging over the prefix: removes chunks of steps while the finding still
/// reproduces in a fresh world, then merges runs of waits. Returns the worlds used.
pub fn shrink(
    program: &Rc<Program>,
    econ: &Economy,
    f: &mut RuntimeFinding,
    budget: usize,
) -> usize {
    let mut spent = 0usize;
    let mut n = 2usize;
    while !f.prefix.is_empty() && spent < budget {
        let len = f.prefix.len();
        let chunk = len.div_ceil(n);
        let mut reduced = false;
        let mut start = 0;
        while start < len && spent < budget {
            let end = (start + chunk).min(len);
            let mut cand = f.clone();
            cand.prefix.drain(start..end);
            spent += 1;
            if verify(program, econ, &cand).is_some() {
                *f = cand;
                reduced = true;
                break;
            }
            start = end;
        }
        if reduced {
            n = (n - 1).max(2);
        } else if chunk <= 1 {
            break;
        } else {
            n = (n * 2).min(len);
        }
    }
    // Runs of waits read better as one wait.
    let mut merged: Vec<Step> = Vec::new();
    for s in &f.prefix {
        if let (Some(Step::Wait { seconds: a }), Step::Wait { seconds: b }) = (merged.last_mut(), s)
        {
            *a += b;
            continue;
        }
        merged.push(s.clone());
    }
    if merged.len() < f.prefix.len() && spent < budget + 1 {
        let mut cand = f.clone();
        cand.prefix = merged;
        spent += 1;
        if verify(program, econ, &cand).is_some() {
            *f = cand;
        }
    }
    spent * 2
}

/// Re-runs a replay file. Returns what it showed when it still reproduces.
pub fn run_replay(program: &Rc<Program>, replay: &Replay) -> Option<Evidence> {
    verify(program, &replay.economy, &replay.finding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(xs: &[(&str, f64)]) -> Measure {
        xs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn dominance_needs_better_somewhere_and_worse_nowhere() {
        assert_eq!(
            dominates(&m(&[("Cash", 10.0)]), &m(&[("Cash", 5.0)])).as_deref(),
            Some("Cash")
        );
        assert_eq!(dominates(&m(&[("Cash", 5.0)]), &m(&[("Cash", 5.0)])), None);
        // More gems but more cash spent: a trade, not a free reward.
        assert_eq!(
            dominates(
                &m(&[("Gems", 10.0), ("Cash", -100.0)]),
                &m(&[("Gems", 1.0), ("Cash", -10.0)])
            ),
            None
        );
        // Values sent to the client only count when both runs got them.
        assert_eq!(dominates(&m(&[("sent R.luck", 3.0)]), &m(&[])), None);
        assert_eq!(
            dominates(&m(&[("sent R.luck", 3.0)]), &m(&[("sent R.luck", 2.0)])).as_deref(),
            Some("sent R.luck")
        );
    }

    #[test]
    fn steps_round_trip_through_json() {
        let s = Step::Fire {
            player: 0,
            remote: vec!["ReplicatedStorage".into(), "Buy".into()],
            args: vec![
                Val::Num(f64::NAN),
                Val::Map(vec![("$echo".into(), Val::str("seq"))]),
            ],
            surface: Some("Buy".into()),
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: Step = serde_json::from_str(&j).unwrap();
        match back {
            Step::Fire { args, .. } => {
                assert!(args[0].as_f64().unwrap().is_nan());
                assert_eq!(show(&args[1]), "<seq from server>");
            }
            _ => panic!("wrong step"),
        }
    }

    #[test]
    fn literals_skip_comments() {
        let l = string_literals("local a = \"LaunchLine\" -- \"Nope\"\nb('x y')");
        assert_eq!(l, vec!["LaunchLine".to_string(), "x y".to_string()]);
    }
}
