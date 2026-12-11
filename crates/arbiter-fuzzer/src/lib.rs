pub mod game_model;
mod luau_lex;
pub mod redteam;

use arbiter_adapters::AdapterKind;
use arbiter_dom::ProjectGraph;
use arbiter_taint::ScanReport;
use game_model::{derive_game_model, GameModel, RemoteTarget, ValueKind, ValueShape};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FuzzMode {
    #[default]
    StudioClient,
    OpenCloudServer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzPlan {
    pub target_name: String,
    pub mode: FuzzMode,
    pub total_remotes: usize,
    pub batched_open_cloud_tasks: usize,
    pub harness_luau: String,
    /// Dispatcher actions the harness fires (actions the game accepts).
    #[serde(default)]
    pub total_actions: usize,
    /// What the fuzzer derived from the game's source: instance names, actions,
    /// payload shapes and economy attributes.
    #[serde(default)]
    pub game_model: GameModel,
}

/// Harness from a scan report alone. Prefer [`generate_fuzz_harness_for_project`],
/// which also reads the game's source for real remote names, actions and payloads.
pub fn generate_fuzz_harness(report: &ScanReport) -> FuzzPlan {
    generate_fuzz_harness_with_mode(report, FuzzMode::StudioClient)
}

pub fn generate_fuzz_harness_with_mode(report: &ScanReport, mode: FuzzMode) -> FuzzPlan {
    let model = derive_game_model(None, &report.remotes);
    build_plan(report, model, mode)
}

/// Game-aware harness: remotes are looked up by their real instance names,
/// dispatcher remotes are fired with each action the game accepts, payloads follow
/// what each handler reads, and economy player attributes are watched alongside
/// leaderstats.
pub fn generate_fuzz_harness_for_project(
    graph: &ProjectGraph,
    report: &ScanReport,
    mode: FuzzMode,
) -> FuzzPlan {
    let model = derive_game_model(Some(graph), &report.remotes);
    build_plan(report, model, mode)
}

/// Seconds between two sends. Most games rate-limit remotes (often ~4/s per player);
/// a send that is rate-limited away tests nothing.
const FIRE_INTERVAL_SEC: f64 = 0.3;
/// Seconds to wait after a send before reading the economy again.
const SETTLE_SEC: f64 = 0.35;

fn build_plan(report: &ScanReport, model: GameModel, mode: FuzzMode) -> FuzzPlan {
    let is_remote = |t: &RemoteTarget| {
        !matches!(
            t.adapter,
            AdapterKind::ProximityPrompt
                | AdapterKind::ClickDetector
                | AdapterKind::DragDetector
                | AdapterKind::Touched
        )
    };
    let remote_count = model.remotes.len();
    let mode_label = match mode {
        FuzzMode::StudioClient => "Studio Playtest (LocalScript / Client -> Server)",
        FuzzMode::OpenCloudServer => "Open Cloud Luau Execution (Server-Side Invariant Harness)",
    };
    let target = sanitize_comment(&report.target_name);

    let mut luau = String::new();
    luau.push_str(&format!(
        "-- Arbiter Active Exploit Fuzzer Harness ({mode_label})\n\
         -- Target: {target}\n\
         -- Remotes: {remote_count} | Dispatcher actions: {actions} | Static findings: {findings}\n\
         -- Remote names, actions and payload shapes were read from the game's source.\n\n",
        actions = model.accepted_action_count(),
        findings = report.findings.len(),
    ));
    luau.push_str(&targets_luau(&model, &is_remote));
    luau.push_str(&format!(
        "local ECONOMY_STATS = {{ {} }}\n",
        model
            .economy_stats
            .iter()
            .map(|s| lua_str(s))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    luau.push_str(&format!(
        "local FIRE_INTERVAL = {FIRE_INTERVAL_SEC} -- seconds between sends (stay under the game's rate limit)\n\
         local SETTLE_TIME = {SETTLE_SEC} -- seconds to wait before reading the economy after a send\n\
         local REMOTE_WAIT = 10 -- seconds to wait for a remote the server creates at boot\n\n"
    ));
    luau.push_str(RUNTIME_COMMON_LUAU);
    match mode {
        FuzzMode::StudioClient => luau.push_str(RUNTIME_STUDIO_LUAU),
        FuzzMode::OpenCloudServer => luau.push_str(RUNTIME_OPEN_CLOUD_LUAU),
    }

    FuzzPlan {
        target_name: report.target_name.clone(),
        mode,
        total_remotes: remote_count,
        batched_open_cloud_tasks: usize::from(remote_count > 0),
        total_actions: model.accepted_action_count(),
        harness_luau: luau,
        game_model: model,
    }
}

/// The `TARGETS` table: one entry per remote, or per accepted action of a dispatcher.
fn targets_luau(model: &GameModel, is_remote: &dyn Fn(&RemoteTarget) -> bool) -> String {
    let mut out = String::from("local TARGETS = {\n");
    let mut notes = String::new();
    for t in &model.remotes {
        let name = lua_str(&t.instance_name);
        if !is_remote(t) {
            notes.push_str(&format!(
                "-- World surface ({:?}): {}\n",
                t.adapter,
                sanitize_comment(&t.instance_name)
            ));
            continue;
        }
        let container = t.container.as_deref().map_or("nil".to_string(), lua_str);
        let class = t.class_name.as_deref().map_or("nil".to_string(), lua_str);
        let common = format!("remote = {name}, container = {container}, class = {class}");
        if t.surface_name != t.instance_name {
            notes.push_str(&format!(
                "-- Surface `{}` is the instance `{}` ({:?})\n",
                sanitize_comment(&t.surface_name),
                sanitize_comment(&t.instance_name),
                t.name_source
            ));
        }
        match &t.dispatch {
            Some(d) => {
                for a in &d.actions {
                    if !a.accepted {
                        notes.push_str(&format!(
                            "-- {}:{} has a handler but is not in {}, so the game drops it\n",
                            sanitize_comment(&t.instance_name),
                            sanitize_comment(&a.name),
                            sanitize_comment(d.allow_list.as_deref().unwrap_or("the allow-list"))
                        ));
                        continue;
                    }
                    let label = lua_str(&format!("{}:{}", t.instance_name, a.name));
                    let args = if a.payload.kind == ValueKind::Absent {
                        String::new()
                    } else {
                        shape_luau(&a.payload)
                    };
                    out.push_str(&format!(
                        "    {{ {common}, label = {label}, prefix = {{ {} }}, args = {{ {args} }} }},\n",
                        lua_str(&a.name)
                    ));
                }
            }
            None => {
                let args = t.args.iter().map(shape_luau).collect::<Vec<_>>().join(", ");
                out.push_str(&format!(
                    "    {{ {common}, label = {name}, prefix = {{}}, args = {{ {args} }} }},\n"
                ));
            }
        }
    }
    out.push_str("}\n");
    out.push_str(&notes);
    out
}

/// A value shape as a Luau table literal the runtime understands.
fn shape_luau(shape: &ValueShape) -> String {
    let kind = match shape.kind {
        ValueKind::Unknown => "unknown",
        ValueKind::Absent => "absent",
        ValueKind::Number => "number",
        ValueKind::String => "string",
        ValueKind::Boolean => "boolean",
        ValueKind::Table => "table",
    };
    let mut parts = vec![format!("kind = \"{kind}\"")];
    if let Some(base) = baseline_luau(shape) {
        parts.push(format!("base = {base}"));
    }
    let bounds = number_bounds(shape);
    if !bounds.is_empty() {
        parts.push(format!(
            "bounds = {{ {} }}",
            bounds
                .iter()
                .map(|n| lua_num(*n))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(echo) = &shape.echo {
        parts.push(format!("echo = {}", lua_str(echo)));
    }
    if shape.kind == ValueKind::Table && !shape.fields.is_empty() {
        let fields = shape
            .fields
            .iter()
            .map(|f| {
                format!(
                    "{{ name = {}, shape = {} }}",
                    lua_str(&f.name),
                    shape_luau(&f.shape)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("fields = {{ {fields} }}"));
    }
    format!("{{ {} }}", parts.join(", "))
}

/// The valid-looking value sent in the baseline case.
fn baseline_luau(shape: &ValueShape) -> Option<String> {
    let number = || {
        let pick = shape
            .numbers
            .iter()
            .copied()
            .filter(|n| *n >= 1.0 && n.fract() == 0.0)
            .fold(None, |acc: Option<f64>, n| {
                Some(acc.map_or(n, |a| a.min(n)))
            })
            .or_else(|| shape.numbers.first().copied())
            .unwrap_or(1.0);
        lua_num(pick)
    };
    match shape.kind {
        ValueKind::Number => Some(number()),
        ValueKind::String => Some(lua_str(shape.strings.first().map_or("", |s| s.as_str()))),
        ValueKind::Boolean => Some("true".into()),
        ValueKind::Unknown if !shape.strings.is_empty() => Some(lua_str(&shape.strings[0])),
        ValueKind::Unknown if !shape.numbers.is_empty() => Some(number()),
        _ => None,
    }
}

/// Just-out-of-range numbers for a value compared with number literals.
fn number_bounds(shape: &ValueShape) -> Vec<f64> {
    if !matches!(shape.kind, ValueKind::Number | ValueKind::Unknown) || shape.numbers.is_empty() {
        return Vec::new();
    }
    let max = shape.numbers.iter().copied().fold(f64::MIN, f64::max);
    let min = shape.numbers.iter().copied().fold(f64::MAX, f64::min);
    let mut out = vec![max + 1.0];
    if min - 1.0 != max + 1.0 {
        out.push(min - 1.0);
    }
    if shape.numbers.iter().all(|n| n.fract() == 0.0) && max > min {
        out.push(min + 0.5);
    }
    out
}

const RUNTIME_COMMON_LUAU: &str = r##"local ReplicatedStorage = game:GetService("ReplicatedStorage")
local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")

-- Generic economy words, used for attributes the source analysis did not name.
local ECONOMY_WORDS = { "cash", "coin", "gem", "money", "gold", "credit", "token", "diamond", "fuel", "currency" }

local results = { sent = 0, passed = 0, anomalies = 0, errors = 0, missing = 0, cases = {} }

local function isRemote(inst)
    return inst:IsA("RemoteEvent") or inst:IsA("RemoteFunction") or inst:IsA("UnreliableRemoteEvent")
end

-- Exact name inside the known folder first, then anywhere in ReplicatedStorage,
-- then a case-insensitive match (source variable names rarely match instance case).
local function locateRemote(name, container)
    if container then
        local folder = ReplicatedStorage:FindFirstChild(container, true)
        local hit = folder and folder:FindFirstChild(name)
        if hit and isRemote(hit) then
            return hit
        end
    end
    local lower = string.lower(name)
    local loose = nil
    for _, inst in ipairs(ReplicatedStorage:GetDescendants()) do
        if isRemote(inst) then
            if inst.Name == name then
                return inst
            end
            if not loose and string.lower(inst.Name) == lower then
                loose = inst
            end
        end
    end
    return loose
end

local function findRemote(name, container, waitSeconds)
    local deadline = os.clock() + (waitSeconds or 0)
    repeat
        local hit = locateRemote(name, container)
        if hit then
            return hit
        end
        if os.clock() < deadline then
            task.wait(0.5)
        end
    until os.clock() >= deadline
    return nil
end

local function isEconomyName(name)
    for _, stat in ipairs(ECONOMY_STATS) do
        if stat == name then
            return true
        end
    end
    local lower = string.lower(name)
    for _, word in ipairs(ECONOMY_WORDS) do
        if string.find(lower, word, 1, true) then
            return true
        end
    end
    return false
end

-- leaderstats values by name, economy player attributes as "@Name".
local function snapshotEconomy(player)
    local snap = {}
    if not player then
        return snap
    end
    local ls = player:FindFirstChild("leaderstats")
    if ls then
        for _, child in ipairs(ls:GetChildren()) do
            if child:IsA("NumberValue") or child:IsA("IntValue") then
                snap[child.Name] = child.Value
            end
        end
    end
    for name, value in pairs(player:GetAttributes()) do
        if type(value) == "number" and isEconomyName(name) then
            snap["@" .. name] = value
        end
    end
    return snap
end

local function addCase(label, mutation, issue)
    table.insert(results.cases, { remote = label, mutation = mutation, issue = issue })
end

"##;

const RUNTIME_STUDIO_LUAU: &str = r##"local player = Players.LocalPlayer or Players:GetPlayers()[1]

-- Values the server sends the client (sequence numbers, tokens), by field name, so
-- payload fields the server checks against them can be echoed back.
local observed = {}
local function record(...)
    for i = 1, select("#", ...) do
        local v = select(i, ...)
        if type(v) == "table" then
            for k, x in pairs(v) do
                if type(k) == "string" and (type(x) == "number" or type(x) == "string") then
                    observed[k] = x
                end
            end
        end
    end
end
local function watchRemote(inst)
    if inst:IsA("RemoteEvent") or inst:IsA("UnreliableRemoteEvent") then
        inst.OnClientEvent:Connect(record)
    end
end
for _, inst in ipairs(ReplicatedStorage:GetDescendants()) do
    watchRemote(inst)
end
ReplicatedStorage.DescendantAdded:Connect(watchRemote)

local function baselineOf(shape)
    if shape.kind == "absent" then
        return nil
    end
    if shape.echo and observed[shape.echo] ~= nil then
        return observed[shape.echo]
    end
    if shape.kind == "table" then
        local t = {}
        for _, f in ipairs(shape.fields or {}) do
            t[f.name] = baselineOf(f.shape)
        end
        return t
    end
    return shape.base
end

local function deepNest(depth)
    local root = {}
    local cur = root
    for _ = 1, depth do
        cur.n = {}
        cur = cur.n
    end
    return root
end

local NUMBER_MUTATIONS = {
    { label = "NaN (0/0)", make = function() return 0 / 0 end },
    { label = "+math.huge", make = function() return math.huge end },
    { label = "-math.huge", make = function() return -math.huge end },
    { label = "Negative quantity", make = function() return -1000000 end },
    { label = "Fractional quantity", make = function() return 0.0001 end },
    { label = "Huge finite (1e308)", make = function() return 1e308 end },
    { label = "Past 2^53", make = function() return 2 ^ 53 + 2 end },
    { label = "Zero", make = function() return 0 end },
    { label = "Numeric string", make = function() return "1" end },
    { label = "Table instead of number", make = function() return {} end },
}
local STRING_MUTATIONS = {
    { label = "Invalid UTF-8 rollback byte", make = function() return "\255\254ArbiterDup" end },
    { label = "Oversized 64KB string", make = function() return string.rep("A", 65536) end },
    { label = "Empty string", make = function() return "" end },
    { label = "Number instead of string", make = function() return 1 end },
    { label = "Table instead of string", make = function() return {} end },
}
local BOOLEAN_MUTATIONS = {
    { label = "String instead of boolean", make = function() return "true" end },
    { label = "Number instead of boolean", make = function() return 1 end },
}
local TABLE_MUTATIONS = {
    { label = "nil instead of table", make = function() return nil end },
    { label = "NaN instead of table", make = function() return 0 / 0 end },
    { label = "String instead of table", make = function() return "ArbiterProbe" end },
    { label = "Deep nested table", make = function() return deepNest(64) end },
}
local GENERIC_MUTATIONS = {
    { label = "NaN (0/0)", make = function() return 0 / 0 end },
    { label = "+math.huge", make = function() return math.huge end },
    { label = "-math.huge", make = function() return -math.huge end },
    { label = "Negative quantity", make = function() return -1000000 end },
    { label = "Fractional quantity", make = function() return 0.0001 end },
    { label = "Invalid UTF-8 rollback byte", make = function() return "\255\254ArbiterDup" end },
    { label = "Oversized 64KB string", make = function() return string.rep("A", 65536) end },
    { label = "Deep nested table", make = function() return deepNest(64) end },
    { label = "Truncated 1-byte buffer", make = function() return buffer.create(1) end },
    { label = "NaN Vector3", make = function() return Vector3.new(0 / 0, 0 / 0, 0 / 0) end },
}
local EXTRA_ARG_MUTATIONS = {
    { label = "Unexpected NaN argument", make = function() return 0 / 0 end },
    { label = "Unexpected 64KB string", make = function() return string.rep("A", 65536) end },
    { label = "Unexpected table", make = function() return deepNest(8) end },
}

local function mutationsFor(shape)
    local list
    if shape.kind == "number" then
        list = table.clone(NUMBER_MUTATIONS)
    elseif shape.kind == "string" then
        list = table.clone(STRING_MUTATIONS)
    elseif shape.kind == "boolean" then
        list = table.clone(BOOLEAN_MUTATIONS)
    elseif shape.kind == "table" then
        list = table.clone(TABLE_MUTATIONS)
    else
        list = table.clone(GENERIC_MUTATIONS)
    end
    for _, bound in ipairs(shape.bounds or {}) do
        table.insert(list, { label = "Out of range (" .. tostring(bound) .. ")", make = function() return bound end })
    end
    return list
end

local function buildArgs(target, argIndex, fieldName, value)
    local args = {}
    local n = #target.prefix
    for i, v in ipairs(target.prefix) do
        args[i] = v
    end
    local count = n + math.max(#target.args, argIndex or 0)
    for i = 1, count - n do
        local shape = target.args[i]
        local v = shape and baselineOf(shape) or nil
        if i == argIndex then
            if fieldName then
                if type(v) ~= "table" then
                    v = {}
                end
                v[fieldName] = value
            else
                v = value
            end
        end
        args[n + i] = v
    end
    return args, count
end

-- Passive income (parked cars, idle rewards) moves the economy without any send.
-- Measure it so a case is only flagged for gains beyond that drift.
local drift = {}
local function calibrateDrift()
    local before = snapshotEconomy(player)
    local t0 = os.clock()
    task.wait(1.5)
    local after = snapshotEconomy(player)
    local dt = math.max(os.clock() - t0, 0.001)
    for stat, v in pairs(after) do
        local b = before[stat]
        if type(b) == "number" and v == v and b == b and math.abs(v - b) ~= math.huge then
            drift[stat] = math.max(0, (v - b) / dt)
        end
    end
end

local function checkInvariants(label, mutation, before, after, elapsed, allowance)
    for stat, a in pairs(after) do
        local b = before[stat]
        local corrupt = type(b) == "number" and (b ~= b or math.abs(b) == math.huge)
        if (a ~= a or math.abs(a) == math.huge) and not corrupt then
            results.anomalies += 1
            addCase(label, mutation, "ECONOMY_NAN_OR_INF:" .. stat)
        elseif type(b) == "number" and not corrupt then
            if b >= 0 and a < 0 then
                results.anomalies += 1
                addCase(label, mutation, "NEGATIVE_BALANCE:" .. stat .. "=" .. tostring(a))
            elseif allowance then
                local gain = a - b
                local limit = (drift[stat] or 0) * elapsed * 2 + math.max(0, allowance[stat] or 0)
                if gain > 0 and gain > limit then
                    results.anomalies += 1
                    addCase(label, mutation, "GAIN_ABOVE_BASELINE:" .. stat .. "=" .. tostring(gain))
                end
            end
        end
    end
end

local function runCase(target, remote, mutation, argIndex, fieldName, value, allowance)
    local args, count = buildArgs(target, argIndex, fieldName, value)
    local before = snapshotEconomy(player)
    local t0 = os.clock()
    local ok, err = pcall(function()
        if remote:IsA("RemoteFunction") then
            remote:InvokeServer(table.unpack(args, 1, count))
        else
            remote:FireServer(table.unpack(args, 1, count))
        end
    end)
    results.sent += 1
    task.wait(math.max(SETTLE_TIME, FIRE_INTERVAL))
    local after = snapshotEconomy(player)
    local elapsed = os.clock() - t0
    if not ok then
        results.errors += 1
        addCase(target.label, mutation, tostring(err))
    else
        results.passed += 1
        checkInvariants(target.label, mutation, before, after, elapsed, allowance)
    end
    local gain = {}
    for stat, a in pairs(after) do
        local b = before[stat]
        if type(b) == "number" and a == a and b == b then
            gain[stat] = a - b
        end
    end
    return gain
end

calibrateDrift()
for _, target in ipairs(TARGETS) do
    local remote = findRemote(target.remote, target.container, REMOTE_WAIT)
    if not remote then
        results.missing += 1
        addCase(target.label, "presence", "REMOTE_NOT_FOUND")
        warn("[Arbiter Fuzzer] Remote not found in ReplicatedStorage:", target.remote)
        continue
    end
    -- A valid-looking send first: its economy change is what a mutation may not exceed.
    local allowance = runCase(target, remote, "baseline", nil, nil, nil, nil)
    for argIndex, shape in ipairs(target.args) do
        for _, m in ipairs(mutationsFor(shape)) do
            runCase(target, remote, m.label, argIndex, nil, m.make(), allowance)
        end
        if shape.kind == "table" then
            for _, f in ipairs(shape.fields or {}) do
                for _, m in ipairs(mutationsFor(f.shape)) do
                    runCase(target, remote, f.name .. ": " .. m.label, argIndex, f.name, m.make(), allowance)
                end
            end
        end
    end
    local extras = (#target.args == 0) and EXTRA_ARG_MUTATIONS or {}
    for _, m in ipairs(extras) do
        runCase(target, remote, m.label, 1, nil, m.make(), allowance)
    end
end

local okJson, summaryJson = pcall(function() return HttpService:JSONEncode(results) end)
print("[Arbiter Fuzzer] Completed.", okJson and ("SUMMARY_JSON=" .. summaryJson) or "")
if results.anomalies > 0 then
    error("[Arbiter Fuzzer] Detected " .. tostring(results.anomalies) .. " exploit anomalies!")
end
"##;

const RUNTIME_OPEN_CLOUD_LUAU: &str = r##"-- Open Cloud Luau Execution runs server-side (LocalPlayer & FireServer are unavailable).
local function auditServerRemoteSurface(target)
    local remote = findRemote(target.remote, target.container, 0)
    if not remote then
        results.missing += 1
        addCase(target.label, "presence", "MISSING_IN_REPLICATED_STORAGE")
        return
    end
    if target.class and not remote:IsA(target.class) then
        addCase(target.label, "presence", "CLASS_MISMATCH:" .. remote.ClassName)
    end
    results.passed += 1
end

local audited = {}
for _, target in ipairs(TARGETS) do
    local key = target.remote .. "|" .. tostring(target.container)
    if not audited[key] then
        audited[key] = true
        auditServerRemoteSurface(target)
    end
end
for _, plr in ipairs(Players:GetPlayers()) do
    for stat, value in pairs(snapshotEconomy(plr)) do
        if value ~= value or math.abs(value) == math.huge then
            results.anomalies += 1
            addCase(plr.Name, "economy", "ECONOMY_NAN_OR_INF:" .. stat)
        end
    end
end

local okJson, summaryJson = pcall(function() return HttpService:JSONEncode(results) end)
print("[Arbiter Fuzzer] Completed.", okJson and ("SUMMARY_JSON=" .. summaryJson) or "")
if results.anomalies > 0 then
    error("[Arbiter Fuzzer] Detected " .. tostring(results.anomalies) .. " exploit anomalies!")
end
"##;

/// A quoted Luau string literal. Control characters are written as `\ddd`.
fn lua_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\{:03}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn lua_num(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else if n.is_finite() {
        format!("{n:?}")
    } else {
        "0".into()
    }
}

/// Text safe inside a `--` comment (no line breaks).
fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{write_demo_vulnerable_rbxl, ProjectGraph};
    use arbiter_taint::scan_project;

    #[test]
    fn studio_and_open_cloud_harnesses_parse_cleanly_with_full_moon() {
        let tmp = std::env::temp_dir().join("arbiter_fuzzer_v2_demo.rbxl");
        write_demo_vulnerable_rbxl(&tmp).expect("write demo");
        let graph = ProjectGraph::load(&tmp).expect("load demo");
        let _ = std::fs::remove_file(&tmp);
        let report = scan_project(&graph);

        let studio = generate_fuzz_harness_with_mode(&report, FuzzMode::StudioClient);
        assert!(studio.harness_luau.contains("InvokeServer"));
        assert!(arbiter_taint::luau_parses(&studio.harness_luau));

        let oc = generate_fuzz_harness_with_mode(&report, FuzzMode::OpenCloudServer);
        assert!(!oc.harness_luau.contains(":FireServer("));
        assert!(arbiter_taint::luau_parses(&oc.harness_luau));

        let trace = redteam::sample_trace_session();
        let goals = redteam::RedTeamGoal::parse_csv("dupe,currency,bypass,dos");
        let mut rt = redteam::generate_redteam_report(&report, Some(&trace), &goals);
        assert!(rt.scenarios.len() >= 5);
        assert!(arbiter_taint::luau_parses(&rt.studio_attack_harness_luau));

        let first_id = rt
            .scenarios
            .iter()
            .find(|s| s.goal == redteam::RedTeamGoal::Currency)
            .unwrap()
            .id
            .clone();
        let second_id = rt
            .scenarios
            .iter()
            .find(|s| s.id != first_id)
            .unwrap()
            .id
            .clone();
        // Verify stable IDs across different goal subsets
        let currency_only = redteam::generate_redteam_report(
            &report,
            Some(&trace),
            &[redteam::RedTeamGoal::Currency],
        );
        assert!(currency_only.scenarios.iter().any(|s| s.id == first_id));

        // Verify empty Luau `{}` -> JSON `[]` deserialization and unexecuted -> Unproven
        let raw_batch = serde_json::json!({
            "session_id": trace.session_id,
            "results": [
                {
                    "scenario_id": first_id,
                    "exploited": true,
                    "executed": true,
                    "observed_before": { "Coins": 500 },
                    "observed_after": { "Coins": 999999 },
                    "evidence": "NEGATIVE_QTY_GAIN:Coins"
                },
                {
                    "scenario_id": second_id,
                    "exploited": false,
                    "executed": false,
                    "observed_before": [],
                    "observed_after": [],
                    "evidence": "Target surface not found"
                }
            ]
        });
        let batch: redteam::StudioVerificationBatch = serde_json::from_value(raw_batch).unwrap();
        redteam::apply_verification_results(&mut rt, &batch);
        assert_eq!(rt.summary.verified_exploits, 1);
        assert_eq!(
            rt.scenarios
                .iter()
                .find(|s| s.id == second_id)
                .unwrap()
                .status,
            redteam::ScenarioStatus::Unproven
        );
        let md = redteam::render_redteam_markdown(&rt);
        assert!(md.contains(&first_id) && md.contains("VerifiedExploit"));

        // Slice 3: Explorer, 2-Client Collusion (with dotted Studio path), and CI regression exports parse cleanly with full_moon
        let mut dotted_trace = trace.clone();
        dotted_trace.events[0].target_path = "ReplicatedStorage.Remotes.BuyPet".into();
        let rt_collusion = redteam::generate_redteam_report_with_options(
            &report,
            Some(&dotted_trace),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(arbiter_taint::luau_parses(
            &rt_collusion.explorer_harness_luau
        ));
        assert!(!rt_collusion
            .explorer_harness_luau
            .contains("VirtualInputManager"));
        let collusion_src = rt_collusion.collusion_harness_luau.as_deref().unwrap();
        assert!(arbiter_taint::luau_parses(collusion_src));
        assert!(collusion_src.contains("RunService:IsServer()"));
        assert!(collusion_src.contains("arbiterFindRemote(\"BuyPet\")"));
        assert!(collusion_src.contains("snapshotsDiffer(beforeA, afterA)"));

        // Slash-delimited path with dotted remote name keeps full remote name intact
        let mut slash_dotted = trace.clone();
        slash_dotted.events[0].target_path = "ReplicatedStorage/Remotes/Trade.Confirm".into();
        let rt_sd = redteam::generate_redteam_report_with_options(
            &report,
            Some(&slash_dotted),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(rt_sd
            .collusion_harness_luau
            .as_deref()
            .unwrap()
            .contains("arbiterFindRemote(\"Trade.Confirm\")"));

        let ci_dir = std::env::temp_dir().join("arbiter_ci_regression_test");
        let _ = std::fs::remove_dir_all(&ci_dir);
        let exported = redteam::export_ci_regressions(&rt_collusion, &ci_dir).unwrap();
        assert!(exported > 0);
        for entry in std::fs::read_dir(&ci_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("luau") {
                let src = std::fs::read_to_string(&p).unwrap();
                assert!(
                    arbiter_taint::luau_parses(&src),
                    "invalid CI Luau: {}",
                    p.display()
                );
                assert!(src.contains("assert(executed"));
                assert!(src.contains("error(\"[Arbiter CI]"));
            }
        }
        let _ = std::fs::remove_dir_all(&ci_dir);
    }

    #[test]
    fn redteam_stress_test_500_event_trace_dedup_cap_and_full_moon_ast() {
        let mut path = std::env::temp_dir();
        path.push("arbiter_redteam_stress_demo.rbxl");
        arbiter_dom::write_demo_vulnerable_rbxl(&path).unwrap();
        let graph = ProjectGraph::load(&path).unwrap();
        let report = scan_project(&graph);
        let _ = std::fs::remove_file(&path);

        let mut events = Vec::new();
        for i in 0..500usize {
            let kind = match i % 5 {
                0 => redteam::TraceEventKind::RemoteEvent,
                1 => redteam::TraceEventKind::RemoteFunction,
                2 => redteam::TraceEventKind::ProximityPrompt,
                3 => redteam::TraceEventKind::ClickDetector,
                _ => redteam::TraceEventKind::EconomyDelta,
            };
            let idx = i % 100;
            events.push(redteam::TraceEvent {
                seq: i + 1,
                timestamp_ms: (i as u64) * 50,
                kind,
                target_path: format!("ReplicatedStorage/Remotes/Surf{}", idx),
                remote_name: format!("Surf{}", idx),
                args: vec![serde_json::json!("Item"), serde_json::json!(1)],
                arg_types: vec!["string".into(), "number".into()],
                economy_before: [("Coins".into(), 100.0)].into_iter().collect(),
                economy_after: [("Coins".into(), 90.0)].into_iter().collect(),
            });
        }
        let big_trace = redteam::TraceSession {
            schema_version: "1.0".into(),
            session_id: "stress-500".into(),
            place_name: "StressPlace".into(),
            place_id: 0,
            recorded_at: "2026-11-28T00:00:00Z".into(),
            duration_sec: 25.0,
            initial_economy: [("Coins".into(), 100.0)].into_iter().collect(),
            final_economy: [("Coins".into(), 90.0)].into_iter().collect(),
            events,
        };

        let goals = redteam::RedTeamGoal::parse_csv("dupe,currency,bypass,dos");
        let rt = redteam::generate_redteam_report_with_options(
            &report,
            Some(&big_trace),
            &goals,
            redteam::RedTeamMode::Collusion,
            2,
        );
        assert!(rt.scenarios.len() <= 120, "must enforce MAX_SCENARIOS cap");
        assert!(
            rt.summary.truncated_scenarios > 0,
            "must disclose truncated scenario count"
        );
        assert!(
            rt.scenarios
                .iter()
                .any(|s| s.technique == "out_of_order_sequence"),
            "workflow checks must be retained even when trace exceeds MAX_SCENARIOS"
        );
        let unique_ids: std::collections::BTreeSet<&str> =
            rt.scenarios.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            unique_ids.len(),
            rt.scenarios.len(),
            "scenario IDs must be strictly unique"
        );
        assert!(!rt
            .studio_attack_harness_luau
            .contains("fireproximityprompt("));
        assert!(rt.studio_attack_harness_luau.contains("InputHoldBegin()"));
        assert!(rt
            .studio_attack_harness_luau
            .contains("IsA(\"ClickDetector\")"));
        assert!(rt
            .studio_attack_harness_luau
            .contains("UNHANDLED_SERVER_ERROR:"));
        assert!(rt.studio_attack_harness_luau.contains("deep, 1"));
        assert!(arbiter_taint::luau_parses(&rt.studio_attack_harness_luau));
        assert!(arbiter_taint::luau_parses(&rt.explorer_harness_luau));
        assert!(arbiter_taint::luau_parses(
            rt.collusion_harness_luau.as_deref().unwrap()
        ));
    }

    #[test]
    fn game_aware_harness_fires_real_actions_with_shaped_payloads() {
        let graph = crate::game_model::tests::dispatcher_game();
        let report = scan_project(&graph);
        for mode in [FuzzMode::StudioClient, FuzzMode::OpenCloudServer] {
            let plan = generate_fuzz_harness_for_project(&graph, &report, mode);
            assert!(
                arbiter_taint::luau_parses(&plan.harness_luau),
                "{mode:?} harness parses"
            );
        }
        let plan = generate_fuzz_harness_for_project(&graph, &report, FuzzMode::StudioClient);
        let src = &plan.harness_luau;
        assert_eq!(plan.total_actions, 3);
        assert!(
            src.contains("remote = \"Action\", container = \"GameNet\""),
            "{src}"
        );
        assert!(src.contains("prefix = { \"Buy\" }"));
        assert!(src.contains("prefix = { \"Submit\" }"));
        assert!(
            !src.contains("prefix = { \"Debug\" }"),
            "rejected action is not fired"
        );
        assert!(src.contains("echo = \"round\""));
        assert!(src.contains("\"Coins\""));
        assert!(src.contains("\"@\" .."), "attributes are snapshotted");
    }
}
