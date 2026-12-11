//! One running server: a sandboxed Luau VM with the mock Roblox prelude loaded and the
//! game's server scripts started. A world is cheap to throw away; the fuzzer boots a
//! fresh one for every sequence it tries so runs never leak into each other.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

use mlua::chunk::ChunkMode;
use mlua::{Function, Lua, LuaOptions, MultiValue, StdLib, Table, Value as LuaValue, VmState};
use serde::{Deserialize, Serialize};

use crate::program::{Program, Prop};
use crate::value::Val;

const CORE: &str = include_str!("luau/core.luau");
const INSTANCES: &str = include_str!("luau/instances.luau");
const SERVICES: &str = include_str!("luau/services.luau");
const ENV: &str = include_str!("luau/env.luau");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorldConfig {
    pub seed: u64,
    /// What `RunService:IsStudio()` answers. Off by default so games take their live
    /// code paths (real DataStores rather than Studio mocks).
    #[serde(default)]
    pub studio: bool,
    /// Lets the host make DataStore calls fail (decided through `choices`).
    #[serde(default)]
    pub datastore_failures: bool,
    /// Answers for the scheduler's choices, in the order they are asked. Missing
    /// answers default to option 1 (the fastest latency, no failure).
    #[serde(default)]
    pub choices: Vec<u32>,
    #[serde(default = "default_place_id")]
    pub place_id: i64,
    /// Bytes the game's Luau may allocate.
    #[serde(default = "default_memory")]
    pub memory_limit: usize,
    /// Wall-clock budget for one call into the world (boot, one action...).
    #[serde(default = "default_call_ms")]
    pub call_time_ms: u64,
}

fn default_place_id() -> i64 {
    1_818
}
fn default_memory() -> usize {
    768 * 1024 * 1024
}
fn default_call_ms() -> u64 {
    20_000
}

impl Default for WorldConfig {
    fn default() -> Self {
        WorldConfig {
            seed: 1,
            studio: false,
            datastore_failures: false,
            choices: Vec::new(),
            place_id: default_place_id(),
            memory_limit: default_memory(),
            call_time_ms: default_call_ms(),
        }
    }
}

/// Something observable that happened inside the world.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorldEvent {
    pub kind: String,
    pub data: Val,
    pub at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScriptError {
    pub message: String,
    pub traceback: String,
    pub context: String,
    pub at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Choice {
    pub kind: String,
    pub options: u32,
    pub picked: u32,
}

#[derive(Debug, Default)]
pub struct HostState {
    pub events: Vec<WorldEvent>,
    pub errors: Vec<ScriptError>,
    pub logs: Vec<(String, String)>,
    pub notes: BTreeSet<String>,
    pub unmodelled: BTreeSet<(String, String)>,
    pub choices: Vec<Choice>,
    scripted: Vec<u32>,
    /// Picks for the next choices of a kind (`"*"`: any kind), used before `scripted`
    /// (see [`World::script_next_choices`]).
    pending: HashMap<String, VecDeque<u32>>,
    pub now: f64,
}

#[derive(Debug, thiserror::Error)]
pub enum WorldError {
    #[error("Luau error: {0}")]
    Lua(#[from] mlua::Error),
    #[error("the game ran past its time limit ({0} ms) in one step")]
    TimeLimit(u64),
    #[error("the game used more than its memory limit")]
    MemoryLimit,
}

pub struct World {
    lua: Lua,
    api: Table,
    pub state: Rc<RefCell<HostState>>,
    deadline: Rc<Cell<Option<Instant>>>,
    timed_out: Rc<Cell<bool>>,
    config: WorldConfig,
    pub program: Rc<Program>,
}

impl World {
    /// Builds the VM, loads the mock server and runs the game's server scripts.
    pub fn boot(program: Rc<Program>, config: WorldConfig) -> Result<World, WorldError> {
        let lua = Lua::new_with(StdLib::ALL_SAFE, LuaOptions::default())?;
        {
            // mlua's default `require` reads files; `loadstring` would let game code
            // compile new code. Neither exists on a Roblox server by default.
            let g = lua.globals();
            g.raw_remove("require")?;
            g.raw_remove("loadstring")?;
        }
        lua.set_memory_limit(config.memory_limit)?;
        let state = Rc::new(RefCell::new(HostState {
            scripted: config.choices.clone(),
            ..Default::default()
        }));
        let deadline: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
        let timed_out = Rc::new(Cell::new(false));
        {
            let deadline = deadline.clone();
            let timed_out = timed_out.clone();
            let sampling = std::env::var_os("ARBITER_RUNTIME_PROFILE").is_some();
            let ticks = Cell::new(0u64);
            lua.set_interrupt(move |lua| {
                if sampling {
                    ticks.set(ticks.get() + 1);
                    if ticks.get().is_multiple_of(16) {
                        sample_stack(lua);
                    }
                }
                if let Some(d) = deadline.get() {
                    if Instant::now() > d {
                        timed_out.set(true);
                        return Err(mlua::Error::runtime(
                            "Script timeout: exhausted allowed execution time",
                        ));
                    }
                }
                Ok(VmState::Continue)
            });
        }
        let host = make_host(&lua, program.clone(), state.clone(), &config)?;
        lua.sandbox(true)?;
        let mut world = World {
            api: lua.create_table()?,
            lua,
            state,
            deadline,
            timed_out,
            config,
            program,
        };
        world.arm();
        let r: Table = world.lua.load(CORE).set_name("=arbiter/core").call(host)?;
        world
            .lua
            .load(INSTANCES)
            .set_name("=arbiter/instances")
            .call::<()>(r.clone())?;
        world
            .lua
            .load(SERVICES)
            .set_name("=arbiter/services")
            .call::<()>(r.clone())?;
        world
            .lua
            .load(ENV)
            .set_name("=arbiter/env")
            .call::<()>(r.clone())?;
        world.api = r.get("api")?;
        let cfg = world.lua.create_table()?;
        cfg.set("studio", world.config.studio)?;
        cfg.set("datastoreFailures", world.config.datastore_failures)?;
        cfg.set("placeId", world.config.place_id)?;
        cfg.set("gameId", world.config.place_id + 1)?;
        let scripts = world.lua.create_table()?;
        for (i, id) in world.program.boot_scripts.iter().enumerate() {
            let path = world.program.path(*id);
            scripts.raw_set(i + 1, world.lua.create_sequence_from(path)?)?;
        }
        cfg.set("scripts", scripts)?;
        world.call::<LuaValue>("boot", cfg)?;
        Ok(world)
    }

    fn arm(&self) {
        self.deadline.set(Some(
            Instant::now() + Duration::from_millis(self.config.call_time_ms),
        ));
    }

    fn disarm(&self) {
        self.deadline.set(None);
    }

    /// Calls `R.api[name]` under the time limit.
    pub fn call<R: mlua::FromLuaMulti>(
        &self,
        name: &str,
        args: impl mlua::IntoLuaMulti,
    ) -> Result<R, WorldError> {
        if self.timed_out.get() {
            return Err(WorldError::TimeLimit(self.config.call_time_ms));
        }
        let f: Function = self.api.get(name)?;
        self.arm();
        let r = f.call::<R>(args);
        self.disarm();
        if let Ok(now) = self
            .api
            .get::<Function>("now")
            .and_then(|f| f.call::<f64>(()))
        {
            self.state.borrow_mut().now = now;
        }
        match r {
            Ok(v) => Ok(v),
            Err(_) if self.timed_out.get() => Err(WorldError::TimeLimit(self.config.call_time_ms)),
            Err(mlua::Error::MemoryError(_)) => Err(WorldError::MemoryLimit),
            Err(e) => Err(e.into()),
        }
    }

    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    pub fn timed_out(&self) -> bool {
        self.timed_out.get()
    }

    pub fn now(&self) -> f64 {
        self.state.borrow().now
    }

    pub fn add_player(&self, user_id: i64, name: &str) -> Result<(), WorldError> {
        self.call::<LuaValue>("addPlayer", (user_id, name))
            .map(|_| ())
    }

    pub fn remove_player(&self, user_id: i64) -> Result<(), WorldError> {
        self.call::<LuaValue>("removePlayer", user_id).map(|_| ())
    }

    pub fn advance(&self, seconds: f64) -> Result<f64, WorldError> {
        self.call("advance", seconds)
    }

    fn val_call(&self, name: &str, args: MultiValue) -> Result<Val, WorldError> {
        let v: LuaValue = self.call(name, args)?;
        Ok(Val::from_lua(&v))
    }

    fn args(&self, vals: &[Val]) -> Result<MultiValue, WorldError> {
        let mut mv = Vec::with_capacity(vals.len());
        for v in vals {
            mv.push(v.to_lua(&self.lua)?);
        }
        Ok(MultiValue::from_iter(mv))
    }

    pub fn fire(&self, user_id: i64, remote: &[String], args: &[Val]) -> Result<Val, WorldError> {
        let a = self.args(&[
            Val::Num(user_id as f64),
            path_val(remote),
            Val::Arr(args.to_vec()),
        ])?;
        self.val_call("fire", a)
    }

    pub fn invoke(&self, user_id: i64, remote: &[String], args: &[Val]) -> Result<Val, WorldError> {
        let a = self.args(&[
            Val::Num(user_id as f64),
            path_val(remote),
            Val::Arr(args.to_vec()),
            Val::Num(30.0),
        ])?;
        self.val_call("invoke", a)
    }

    pub fn move_to(&self, user_id: i64, target: &[String], touch: bool) -> Result<Val, WorldError> {
        let a = self.args(&[Val::Num(user_id as f64), path_val(target), Val::Bool(touch)])?;
        self.val_call("moveTo", a)
    }

    pub fn trigger(&self, user_id: i64, target: &[String]) -> Result<Val, WorldError> {
        let a = self.args(&[Val::Num(user_id as f64), path_val(target)])?;
        self.val_call("trigger", a)
    }

    pub fn pass_finished(
        &self,
        user_id: i64,
        pass_id: f64,
        purchased: bool,
    ) -> Result<(), WorldError> {
        self.call::<LuaValue>("passFinished", (user_id, pass_id, purchased))
            .map(|_| ())
    }

    pub fn product_finished(
        &self,
        user_id: i64,
        product_id: f64,
        purchased: bool,
    ) -> Result<(), WorldError> {
        self.call::<LuaValue>("productFinished", (user_id, product_id, purchased))
            .map(|_| ())
    }

    pub fn set_owns_pass(&self, user_id: i64, pass_id: f64, owns: bool) -> Result<(), WorldError> {
        self.call::<LuaValue>("setOwnsPass", (user_id, pass_id, owns))
            .map(|_| ())
    }

    pub fn receipt(
        &self,
        user_id: i64,
        product_id: f64,
        purchase_id: &str,
    ) -> Result<Val, WorldError> {
        let a = self.args(&[
            Val::Num(user_id as f64),
            Val::Num(product_id),
            Val::str(purchase_id),
            Val::Num(100.0),
        ])?;
        self.val_call("receipt", a)
    }

    pub fn close(&self) -> Result<(), WorldError> {
        self.call::<LuaValue>("close", ()).map(|_| ())
    }

    pub fn snapshot(&self) -> Result<Snapshot, WorldError> {
        let v = self.val_call("snapshot", MultiValue::new())?;
        Ok(Snapshot::from_val(&v))
    }

    pub fn inbox(&self, user_id: i64) -> Result<Vec<InboxMessage>, WorldError> {
        let v = self.val_call("inbox", self.args(&[Val::Num(user_id as f64)])?)?;
        Ok(v.items()
            .iter()
            .map(|m| InboxMessage {
                remote: m
                    .get("remote")
                    .and_then(Val::as_str)
                    .unwrap_or_default()
                    .to_string(),
                args: m
                    .get("args")
                    .map(|a| a.items().to_vec())
                    .unwrap_or_default(),
                at: m.get("t").and_then(Val::as_f64).unwrap_or(0.0),
            })
            .collect())
    }

    pub fn handlers(&self) -> Result<Vec<Handler>, WorldError> {
        let v = self.val_call("handlers", MultiValue::new())?;
        Ok(v.items()
            .iter()
            .map(|h| Handler {
                path: h
                    .get("path")
                    .map(|p| {
                        p.items()
                            .iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                class: h
                    .get("class")
                    .and_then(Val::as_str)
                    .unwrap_or_default()
                    .to_string(),
                event: h
                    .get("event")
                    .and_then(Val::as_str)
                    .unwrap_or_default()
                    .to_string(),
                listeners: h.get("count").and_then(Val::as_f64).unwrap_or(0.0) as u32,
                origin: h.get("origin").and_then(|o| {
                    Some((
                        o.get("src")?.as_str()?.to_string(),
                        o.get("line")?.as_f64()? as u32,
                    ))
                }),
            })
            .collect())
    }

    /// Wall-clock seconds spent per thread origin, when ARBITER_RUNTIME_PROFILE is set.
    pub fn profile_dump(&self) -> Result<Val, WorldError> {
        self.val_call("profileDump", MultiValue::new())
    }

    pub fn datastore_dump(&self) -> Result<Val, WorldError> {
        self.val_call("dsDump", MultiValue::new())
    }

    /// Runs Luau source with the game's globals (tests, debugging).
    pub fn eval(&self, source: &str) -> Result<Val, WorldError> {
        self.arm();
        let f = self.lua.load(source).set_name("=eval").into_function();
        self.disarm();
        let f = f?;
        let v: LuaValue = self.call("eval", f)?;
        Ok(Val::from_lua(&v))
    }

    pub fn take_events(&self) -> Vec<WorldEvent> {
        std::mem::take(&mut self.state.borrow_mut().events)
    }

    pub fn errors(&self) -> Vec<ScriptError> {
        self.state.borrow().errors.clone()
    }

    /// Makes the next `picks.len()` replayable choices of `kind` (`"latency"`,
    /// `"datastore_fail"`, ... or `"*"` for any kind) take these options, whatever the
    /// config's choice list says.
    pub fn script_next_choices(&self, kind: &str, picks: &[u32]) {
        self.state
            .borrow_mut()
            .pending
            .insert(kind.to_string(), picks.iter().copied().collect());
    }

    pub fn choices(&self) -> Vec<Choice> {
        self.state.borrow().choices.clone()
    }
}

fn path_val(segs: &[String]) -> Val {
    Val::Arr(segs.iter().map(|s| Val::str(s)).collect())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PlayerState {
    pub user_id: i64,
    /// Player attributes (numbers, strings, booleans).
    pub attrs: Vec<(String, Val)>,
    /// `leaderstats` values.
    pub stats: Vec<(String, Val)>,
}

impl PlayerState {
    /// Every number the player has, attribute or leaderstat, by name.
    pub fn numbers(&self) -> impl Iterator<Item = (&str, f64)> {
        self.attrs
            .iter()
            .chain(self.stats.iter())
            .filter_map(|(k, v)| v.as_f64().map(|n| (k.as_str(), n)))
    }

    pub fn number(&self, name: &str) -> Option<f64> {
        self.numbers().find(|(k, _)| *k == name).map(|(_, n)| n)
    }
}

thread_local! {
    static SAMPLES: RefCell<HashMap<String, u64>> = RefCell::new(HashMap::new());
}

/// Records where Luau is running (the innermost game frames), for tuning only.
fn sample_stack(lua: &Lua) {
    let mut frames = Vec::new();
    for level in 0..6 {
        let Some(f) = lua.inspect_stack(level, |d| {
            let src = d
                .source()
                .short_src
                .map(|s| s.to_string())
                .unwrap_or_default();
            (src, d.current_line().unwrap_or(0))
        }) else {
            break;
        };
        if !f.0.is_empty() && !f.0.starts_with("[C]") {
            frames.push(format!("{}:{}", f.0, f.1));
        }
        if frames.len() == 3 {
            break;
        }
    }
    if frames.is_empty() {
        return;
    }
    SAMPLES.with(|s| *s.borrow_mut().entry(frames.join(" < ")).or_default() += 1);
}

/// Stack samples taken while ARBITER_RUNTIME_PROFILE is set, most frequent first.
pub fn profile_samples() -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> =
        SAMPLES.with(|s| s.borrow().iter().map(|(k, v)| (k.clone(), *v)).collect());
    v.sort_by_key(|e| std::cmp::Reverse(e.1));
    v
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub now: f64,
    pub players: Vec<PlayerState>,
}

impl Snapshot {
    fn from_val(v: &Val) -> Snapshot {
        Snapshot {
            now: v.get("now").and_then(Val::as_f64).unwrap_or(0.0),
            players: v
                .get("players")
                .map(|p| {
                    p.items()
                        .iter()
                        .map(|pl| PlayerState {
                            user_id: pl.get("userId").and_then(Val::as_f64).unwrap_or(0.0) as i64,
                            attrs: pl
                                .get("attrs")
                                .map(|a| a.entries().to_vec())
                                .unwrap_or_default(),
                            stats: pl
                                .get("stats")
                                .map(|a| a.entries().to_vec())
                                .unwrap_or_default(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    pub fn player(&self, user_id: i64) -> Option<&PlayerState> {
        self.players.iter().find(|p| p.user_id == user_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InboxMessage {
    pub remote: String,
    pub args: Vec<Val>,
    pub at: f64,
}

/// A server-side entry point a client can reach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Handler {
    pub path: Vec<String>,
    pub class: String,
    pub event: String,
    pub listeners: u32,
    /// Script path and line where the first listener's function was defined.
    pub origin: Option<(String, u32)>,
}

impl Handler {
    pub fn name(&self) -> String {
        format!("{} ({})", self.path.join("."), self.event)
    }
}

fn prop_to_lua(lua: &Lua, p: &Prop) -> mlua::Result<LuaValue> {
    let tagged = |t: &str, nums: &[f64]| -> mlua::Result<LuaValue> {
        let tbl = lua.create_table()?;
        tbl.raw_set("__t", t)?;
        for (i, n) in nums.iter().enumerate() {
            tbl.raw_set(i + 1, *n)?;
        }
        Ok(LuaValue::Table(tbl))
    };
    match p {
        Prop::Bool(b) => Ok(LuaValue::Boolean(*b)),
        Prop::Num(n) => Ok(LuaValue::Number(*n)),
        Prop::Str(s) => Ok(LuaValue::String(lua.create_string(s)?)),
        Prop::Vector3(v) => tagged("Vector3", v),
        Prop::Vector2(v) => tagged("Vector2", v),
        Prop::CFrame(v) => tagged("CFrame", v),
        Prop::Color3(v) => tagged("Color3", v),
        Prop::UDim2(v) => tagged("UDim2", v),
        Prop::UDim(v) => tagged("UDim", v),
        Prop::NumberRange(v) => tagged("NumberRange", v),
        Prop::Ref(id) => tagged("Ref", &[*id as f64]),
        Prop::Enum(e, item) => {
            let tbl = lua.create_table()?;
            tbl.raw_set("__t", "Enum")?;
            tbl.raw_set(1, e.as_str())?;
            tbl.raw_set(2, item.as_str())?;
            Ok(LuaValue::Table(tbl))
        }
    }
}

fn make_host(
    lua: &Lua,
    program: Rc<Program>,
    state: Rc<RefCell<HostState>>,
    config: &WorldConfig,
) -> mlua::Result<Table> {
    let host = lua.create_table()?;
    let seed = config.seed;
    host.set(
        "seed",
        lua.create_function(move |_, ()| Ok((seed % 2_147_483_000) as f64 + 1.0))?,
    )?;

    let st = state.clone();
    host.set(
        "script_error",
        lua.create_function(move |_, (msg, tb, ctx): (String, String, String)| {
            let mut s = st.borrow_mut();
            let at = s.now;
            if s.errors.len() < 500 {
                s.errors.push(ScriptError {
                    message: msg,
                    traceback: tb,
                    context: ctx,
                    at,
                });
            }
            Ok(())
        })?,
    )?;
    let st = state.clone();
    host.set(
        "note",
        lua.create_function(move |_, msg: String| {
            st.borrow_mut().notes.insert(msg);
            Ok(())
        })?,
    )?;
    let st = state.clone();
    host.set(
        "log",
        lua.create_function(move |_, (level, msg): (String, String)| {
            let mut s = st.borrow_mut();
            if s.logs.len() < 2000 {
                s.logs.push((level, msg));
            }
            Ok(())
        })?,
    )?;
    host.set("tick", lua.create_function(|_, ()| Ok(()))?)?;
    // Wall-clock seconds, for the scheduler's optional profile (never given to game code).
    let t0 = std::time::Instant::now();
    host.set(
        "profiling",
        lua.create_function(|_, ()| Ok(std::env::var_os("ARBITER_RUNTIME_PROFILE").is_some()))?,
    )?;
    host.set(
        "wallclock",
        lua.create_function(move |_, ()| Ok(t0.elapsed().as_secs_f64()))?,
    )?;
    let st = state.clone();
    host.set(
        "choose",
        lua.create_function(move |_, (kind, n): (String, u32)| {
            let mut s = st.borrow_mut();
            let idx = s.choices.len();
            let next = match s.pending.get_mut(&kind).and_then(VecDeque::pop_front) {
                Some(p) => Some(p),
                None => s.pending.get_mut("*").and_then(VecDeque::pop_front),
            };
            let picked = next
                .or_else(|| s.scripted.get(idx).copied())
                .unwrap_or(1)
                .clamp(1, n.max(1));
            s.choices.push(Choice {
                kind,
                options: n,
                picked,
            });
            Ok(picked)
        })?,
    )?;
    let st = state.clone();
    host.set(
        "unmodelled",
        lua.create_function(move |_, (class, member): (String, String)| {
            let mut s = st.borrow_mut();
            if s.unmodelled.len() < 500 {
                s.unmodelled.insert((class, member));
            }
            Ok(())
        })?,
    )?;
    let st = state.clone();
    host.set(
        "event",
        lua.create_function(move |_, (kind, data): (String, LuaValue)| {
            let mut s = st.borrow_mut();
            let at = s.now;
            if s.events.len() < 5000 {
                s.events.push(WorldEvent {
                    kind,
                    data: Val::from_lua(&data),
                    at,
                });
            }
            Ok(())
        })?,
    )?;
    let p = program.clone();
    host.set(
        "node",
        lua.create_function(move |lua, sid: u32| {
            let node = p
                .nodes
                .get(sid as usize)
                .ok_or_else(|| mlua::Error::runtime("no such node"))?;
            let t = lua.create_table()?;
            t.raw_set("class", node.class.as_str())?;
            t.raw_set("name", node.name.as_str())?;
            // Properties load lazily through `prop`: maps often hold tens of thousands of
            // parts, and most of their properties are never read.
            if !node.attrs.is_empty() {
                let attrs = lua.create_table()?;
                for (k, v) in &node.attrs {
                    attrs.raw_set(k.as_str(), prop_to_lua(lua, v)?)?;
                }
                t.raw_set("attrs", attrs)?;
            }
            if !node.tags.is_empty() {
                t.raw_set(
                    "tags",
                    lua.create_sequence_from(node.tags.iter().map(String::as_str))?,
                )?;
            }
            if let Some(s) = node.script {
                t.raw_set("script", s)?;
            }
            Ok(t)
        })?,
    )?;
    let p = program.clone();
    host.set(
        "prop",
        lua.create_function(move |lua, (sid, key): (u32, mlua::LuaString)| {
            let Some(node) = p.nodes.get(sid as usize) else {
                return Ok(LuaValue::Nil);
            };
            let key = key.to_str()?;
            match node.props.iter().find(|(k, _)| k.as_str() == &*key) {
                Some((_, v)) => prop_to_lua(lua, v),
                None => Ok(LuaValue::Nil),
            }
        })?,
    )?;
    let p = program.clone();
    host.set(
        "prop_names",
        lua.create_function(move |lua, sid: Option<u32>| match sid {
            // Every property name any node has, so misses skip the host call.
            None => {
                let names: BTreeSet<&str> = p
                    .nodes
                    .iter()
                    .flat_map(|n| n.props.iter().map(|(k, _)| k.as_str()))
                    .collect();
                let t = lua.create_table()?;
                for n in names {
                    t.raw_set(n, true)?;
                }
                Ok(t)
            }
            Some(sid) => {
                let t = lua.create_table()?;
                if let Some(node) = p.nodes.get(sid as usize) {
                    for (i, (k, _)) in node.props.iter().enumerate() {
                        t.raw_set(i + 1, k.as_str())?;
                    }
                }
                Ok(t)
            }
        })?,
    )?;
    let p = program.clone();
    host.set(
        "children",
        lua.create_function(move |lua, sid: u32| {
            let node = p
                .nodes
                .get(sid as usize)
                .ok_or_else(|| mlua::Error::runtime("no such node"))?;
            lua.create_sequence_from(node.children.iter().copied())
        })?,
    )?;
    let p = program.clone();
    host.set(
        "path",
        lua.create_function(move |lua, sid: u32| lua.create_sequence_from(p.path(sid)))?,
    )?;
    let p = program.clone();
    host.set(
        "tagged",
        lua.create_function(move |lua, tag: String| {
            let t = lua.create_table()?;
            for (i, id) in p
                .tags
                .get(&tag)
                .map(Vec::as_slice)
                .unwrap_or(&[])
                .iter()
                .enumerate()
            {
                t.raw_set(i + 1, lua.create_sequence_from(p.path(*id))?)?;
            }
            Ok(t)
        })?,
    )?;
    let p = program;
    host.set(
        "loadscript",
        lua.create_function(move |lua, (sid, env, name): (u32, Table, String)| {
            let script = p
                .scripts
                .get(sid as usize)
                .ok_or_else(|| mlua::Error::runtime("no such script"))?;
            match &script.bytecode {
                Ok(bc) => {
                    let f = lua
                        .load(&bc[..])
                        .set_mode(ChunkMode::Binary)
                        .set_name(format!("={name}"))
                        .set_environment(env)
                        .into_function()?;
                    Ok((LuaValue::Function(f), LuaValue::Nil))
                }
                Err(e) => Ok((
                    LuaValue::Nil,
                    LuaValue::String(lua.create_string(format!("{name}: {e}"))?),
                )),
            }
        })?,
    )?;
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbx_dom_weak::{InstanceBuilder, WeakDom};

    fn world(source: &str) -> World {
        let dom = WeakDom::new(
            InstanceBuilder::new("DataModel")
                .with_child(
                    InstanceBuilder::new("ServerScriptService")
                        .with_name("ServerScriptService")
                        .with_child(
                            InstanceBuilder::new("Script")
                                .with_name("Main")
                                .with_property("Source", source),
                        ),
                )
                .with_child(
                    InstanceBuilder::new("ReplicatedStorage").with_name("ReplicatedStorage"),
                )
                .with_child(InstanceBuilder::new("Workspace").with_name("Workspace"))
                .with_child(InstanceBuilder::new("Players").with_name("Players")),
        );
        World::boot(Rc::new(Program::from_dom(&dom)), WorldConfig::default()).expect("boot")
    }

    #[test]
    fn boots_and_runs_a_server_script() {
        let w = world("print('hello', 1 + 1)");
        assert!(w.errors().is_empty(), "{:?}", w.errors());
        assert_eq!(
            w.state.borrow().logs,
            vec![("print".to_string(), "hello 2".to_string())]
        );
    }

    #[test]
    fn remote_handler_receives_replicated_arguments() {
        let w = world(
            r#"
            local rs = game:GetService("ReplicatedStorage")
            local ev = Instance.new("RemoteEvent")
            ev.Name = "Buy"
            ev.Parent = rs
            game:GetService("Players").PlayerAdded:Connect(function(p) p:SetAttribute("Cash", 100) end)
            ev.OnServerEvent:Connect(function(player, item, qty, extra)
                local cost = 10 * qty
                if player:GetAttribute("Cash") >= cost then
                    player:SetAttribute("Cash", player:GetAttribute("Cash") - cost)
                end
                print(typeof(item), qty ~= qty, typeof(extra), extra and getmetatable(extra))
            end)
            "#,
        );
        w.add_player(1, "Alice").unwrap();
        w.advance(1.0).unwrap();
        let r = w
            .fire(
                1,
                &["ReplicatedStorage".into(), "Buy".into()],
                &[
                    Val::str("Sword"),
                    Val::Num(-5.0),
                    Val::map([("a", Val::Num(1.0))]),
                ],
            )
            .unwrap();
        assert_eq!(
            r.get("listeners"),
            Some(&Val::Num(1.0)),
            "{r:?} {:?}",
            w.errors()
        );
        let snap = w.snapshot().unwrap();
        assert_eq!(snap.player(1).unwrap().number("Cash"), Some(150.0));
        let logs = w.state.borrow().logs.clone();
        assert_eq!(logs.last().unwrap().1, "string false table nil");
        assert!(w.errors().is_empty(), "{:?}", w.errors());
    }

    #[test]
    fn infinite_loop_hits_the_time_limit() {
        let dom = WeakDom::new(
            InstanceBuilder::new("DataModel").with_child(
                InstanceBuilder::new("ServerScriptService")
                    .with_name("ServerScriptService")
                    .with_child(
                        InstanceBuilder::new("Script")
                            .with_name("Main")
                            .with_property("Source", "while true do end"),
                    ),
            ),
        );
        let cfg = WorldConfig {
            call_time_ms: 200,
            ..Default::default()
        };
        let r = World::boot(Rc::new(Program::from_dom(&dom)), cfg);
        assert!(
            r.is_err()
                || r.as_ref()
                    .is_ok_and(|w| w.timed_out() || !w.errors().is_empty())
        );
    }

    #[test]
    fn no_file_or_network_access() {
        let w = world("");
        let v = w
            .eval(
                r#"
                local out = {}
                out.require = pcall(require, "foo")
                out.loadstring = loadstring and loadstring("return 1") ~= nil
                out.io = io ~= nil
                out.http = pcall(function() return game:GetService("HttpService"):GetAsync("https://example.com") end)
                out.asset = pcall(require, 12345)
                return out
            "#,
            )
            .unwrap();
        let out = &v.items()[1];
        assert_eq!(out.get("require"), Some(&Val::Bool(false)));
        assert_eq!(out.get("loadstring"), Some(&Val::Bool(false)));
        assert_eq!(out.get("io"), Some(&Val::Bool(false)));
        assert_eq!(out.get("http"), Some(&Val::Bool(false)));
        assert_eq!(out.get("asset"), Some(&Val::Bool(false)));
    }
}
