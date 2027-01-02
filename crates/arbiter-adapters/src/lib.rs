use arbiter_dom::{ExecContext, ProjectGraph, ScriptUnit};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterKind {
    RawRemoteEvent,
    RawRemoteFunction,
    UnreliableRemoteEvent,
    ProximityPrompt,
    ClickDetector,
    DragDetector,
    /// A server `BasePart.Touched` connection. Clients can report touches from any
    /// distance, so these count as client-triggerable.
    Touched,
    BlinkIdl,
    ByteNet,
    ByteNetMax,
    KnitService,
    Zap,
    Flamework,
    TeleportData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaField {
    pub name: String,
    pub wire_type: String,
}

/// Where a surface was discovered, which decides how the Coverage Ledger judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SurfaceOrigin {
    /// Server code that handles client input at `line` (a `Connect`, `OnServerInvoke`,
    /// Knit `.Client` method, ByteNet `listen` or Zap `SetCallback`).
    #[default]
    Handler,
    /// A declaration with no handling code at this location: Blink/Zap IDL events,
    /// ByteNet packet/query definitions and Flamework event definitions.
    Definition,
    /// A remote/prompt instance in the place file that no script handler matched.
    Instance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredRemote {
    pub name: String,
    pub adapter: AdapterKind,
    pub source_path: String,
    pub line: usize,
    pub params: Vec<String>,
    pub uses_binary_buffer: bool,
    #[serde(default)]
    pub schema_fields: Vec<SchemaField>,
    #[serde(default)]
    pub origin: SurfaceOrigin,
    /// [`arbiter_dom::ScriptUnit::id`] of the script the surface was found in
    /// (empty for IDL files and place instances).
    #[serde(default)]
    pub script_id: String,
}

pub fn discover_remotes(graph: &ProjectGraph) -> Vec<DiscoveredRemote> {
    let mut found = discover_schema_remotes(graph);
    discover_script_remotes(&graph.scripts, &mut found);
    append_dom_remotes(graph, &mut found);
    found
}

/// Blink and Zap declarations, which precede script handlers in the report.
pub fn discover_schema_remotes(graph: &ProjectGraph) -> Vec<DiscoveredRemote> {
    let mut found = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();

    // 1. Parse .blink IDL files for schema-aware binary buffer events
    for blink in &graph.blink_files {
        parse_idl_file(
            &blink.source,
            &blink.path.to_string_lossy(),
            AdapterKind::BlinkIdl,
            &mut found,
            &mut seen_names,
        );
    }

    // 2. Parse .zap IDL files for schema-aware binary buffer events
    for zap in &graph.zap_files {
        parse_idl_file(
            &zap.source,
            &zap.path.to_string_lossy(),
            AdapterKind::Zap,
            &mut found,
            &mut seen_names,
        );
    }

    found
}

/// Appends the handlers and network definitions found in `scripts`, in source order.
pub fn discover_script_remotes(scripts: &[ScriptUnit], found: &mut Vec<DiscoveredRemote>) {
    let mut seen_names: HashSet<String> = HashSet::new();
    // 3. Scan server-side Luau for handlers and network definitions. Client scripts
    // cannot host server surfaces, and disabled scripts never run.
    for script in scripts {
        if script.disabled || script.exec_context == ExecContext::Client {
            continue;
        }
        // Every handler marker uses a dot except these three forms.
        if !script.source.contains('.')
            && !script.source.contains("defineQuery(")
            && !script.source.contains("EventMiddleware")
            && !script.source.contains("GetJoinData")
        {
            continue;
        }
        let lines: Vec<&str> = script.source.lines().collect();
        let aliases = collect_instance_aliases(&lines);
        let resolve = |raw: String| aliases.get(&raw).cloned().unwrap_or(raw);
        let mut push = |name: String,
                        adapter: AdapterKind,
                        origin: SurfaceOrigin,
                        idx: usize,
                        params: Vec<String>,
                        uses_binary_buffer: bool,
                        schema_fields: Vec<SchemaField>| {
            seen_names.insert(name.clone());
            found.push(DiscoveredRemote {
                name,
                adapter,
                source_path: script.roblox_path.clone(),
                line: idx + 1,
                params,
                uses_binary_buffer,
                schema_fields,
                origin,
                script_id: script.id.clone(),
            });
        };
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("--") {
                continue;
            }
            let handler = SurfaceOrigin::Handler;

            if trimmed.contains(".OnServerEvent:Connect") || trimmed.contains(".OnServerEvent:Once")
            {
                let name = resolve(surface_name_before(trimmed, ".OnServerEvent"));
                push(
                    name,
                    AdapterKind::RawRemoteEvent,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains(".OnServerInvoke") && trimmed.contains('=') {
                let name = resolve(surface_name_before(trimmed, ".OnServerInvoke"));
                push(
                    name,
                    AdapterKind::RawRemoteFunction,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if let Some(marker) = [
                ".Triggered:Connect",
                ".PromptButtonHoldBegan:Connect",
                ".PromptButtonHoldEnded:Connect",
                ".TriggerEnded:Connect",
            ]
            .into_iter()
            .find(|m| trimmed.contains(m))
            {
                let event = marker.trim_end_matches(":Connect");
                let name = resolve(surface_name_before(trimmed, event));
                push(
                    name,
                    AdapterKind::ProximityPrompt,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains(".MouseClick:Connect")
                || trimmed.contains(".RightMouseClick:Connect")
            {
                let event = if trimmed.contains(".RightMouseClick") {
                    ".RightMouseClick"
                } else {
                    ".MouseClick"
                };
                let name = resolve(surface_name_before(trimmed, event));
                push(
                    name,
                    AdapterKind::ClickDetector,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains(".DragStart:Connect")
                || trimmed.contains(".DragContinue:Connect")
                || trimmed.contains(".DragEnd:Connect")
            {
                let marker = if trimmed.contains(".DragStart") {
                    ".DragStart"
                } else if trimmed.contains(".DragContinue") {
                    ".DragContinue"
                } else {
                    ".DragEnd"
                };
                let name = resolve(surface_name_before(trimmed, marker));
                push(
                    name,
                    AdapterKind::DragDetector,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains(".Touched:Connect") {
                let name = resolve(surface_name_before(trimmed, ".Touched"));
                push(
                    name,
                    AdapterKind::Touched,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains("ByteNetMax.defineQuery") || trimmed.contains("defineQuery(")
            {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "ByteNetMaxQuery".into());
                let schema_fields = extract_bytenet_fields(&lines, idx);
                push(
                    name,
                    AdapterKind::ByteNetMax,
                    SurfaceOrigin::Definition,
                    idx,
                    Vec::new(),
                    true,
                    schema_fields,
                );
            } else if trimmed.contains("ByteNet.definePacket") {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "ByteNetPacket".into());
                let schema_fields = extract_bytenet_fields(&lines, idx);
                push(
                    name,
                    AdapterKind::ByteNet,
                    SurfaceOrigin::Definition,
                    idx,
                    Vec::new(),
                    true,
                    schema_fields,
                );
            } else if trimmed.contains(".listen(function") || trimmed.contains(".listen(") {
                let name = resolve(surface_name_before(trimmed, ".listen("));
                push(
                    name,
                    AdapterKind::ByteNet,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    true,
                    Vec::new(),
                );
            } else if trimmed.contains(".Client:") && trimmed.contains("function") {
                let name = trimmed
                    .split(".Client:")
                    .nth(1)
                    .and_then(|s| s.split('(').next())
                    .unwrap_or("KnitMethod")
                    .trim()
                    .to_string();
                push(
                    name,
                    AdapterKind::KnitService,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if let Some(signal) = trimmed
                .split(".Client.")
                .nth(1)
                .and_then(|rest| rest.split_once(":Connect("))
                .map(|(name, _)| name.trim())
                .filter(|name| !name.is_empty() && !name.contains(['.', ':', '(', ' ']))
            {
                // Knit RemoteSignal listened to on the server.
                push(
                    signal.to_string(),
                    AdapterKind::KnitService,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains(".SetCallback(") {
                let name = resolve(surface_name_before(trimmed, ".SetCallback("));
                push(
                    name,
                    AdapterKind::Zap,
                    handler,
                    idx,
                    extract_function_params(trimmed),
                    true,
                    Vec::new(),
                );
            } else if trimmed.contains("Networking.createEvent")
                || trimmed.contains("EventMiddleware")
            {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "FlameworkEvent".into());
                push(
                    name,
                    AdapterKind::Flamework,
                    SurfaceOrigin::Definition,
                    idx,
                    extract_function_params(trimmed),
                    false,
                    Vec::new(),
                );
            } else if trimmed.contains("GetJoinData") && trimmed.contains("TeleportData") {
                push(
                    "TeleportData".into(),
                    AdapterKind::TeleportData,
                    handler,
                    idx,
                    vec!["teleportData".into()],
                    false,
                    Vec::new(),
                );
            } else if let Some((name, adapter)) = contract_remote(&lines, idx) {
                push(
                    name,
                    adapter,
                    SurfaceOrigin::Definition,
                    idx,
                    Vec::new(),
                    false,
                    Vec::new(),
                );
            }
        }
    }
}

/// Appends place instances no script handler or definition already names.
pub fn append_dom_remotes(graph: &ProjectGraph, found: &mut Vec<DiscoveredRemote>) {
    let seen_names: HashSet<String> = found.iter().map(|r| r.name.clone()).collect();
    // 4. Merge any DOM-only client-triggerable surfaces not yet matched by script handlers
    for node in &graph.remotes {
        if seen_names.contains(&node.name) {
            continue;
        }
        let adapter = match node.class_name.as_str() {
            "RemoteEvent" => AdapterKind::RawRemoteEvent,
            "RemoteFunction" => AdapterKind::RawRemoteFunction,
            "UnreliableRemoteEvent" => AdapterKind::UnreliableRemoteEvent,
            "ProximityPrompt" => AdapterKind::ProximityPrompt,
            "ClickDetector" => AdapterKind::ClickDetector,
            "DragDetector" => AdapterKind::DragDetector,
            _ => AdapterKind::RawRemoteEvent,
        };
        found.push(DiscoveredRemote {
            name: node.name.clone(),
            adapter,
            source_path: node.roblox_path.clone(),
            line: 1,
            params: Vec::new(),
            uses_binary_buffer: false,
            schema_fields: Vec::new(),
            origin: SurfaceOrigin::Instance,
            script_id: String::new(),
        });
    }
}

/// A remote declared in a contracts table that a helper turns into instances, like
/// `ClientToServer = { Intent = "RemoteEvent" }` walked by
/// `for name, className in group do Instance.new(className)`. Only tables whose
/// name says the client sends on them count, so server-to-client remotes (which
/// the client cannot use to reach the server) are left out.
fn contract_remote(lines: &[&str], idx: usize) -> Option<(String, AdapterKind)> {
    let code = lines[idx].split("--").next().unwrap_or("");
    let entry = code.trim().trim_end_matches([',', ';']).trim_end();
    let (key, value) = entry.split_once('=')?;
    let key = key.trim().trim_start_matches("[\"").trim_end_matches("\"]");
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let adapter = match value.trim().trim_matches(['"', '\'']) {
        "RemoteEvent" => AdapterKind::RawRemoteEvent,
        "RemoteFunction" => AdapterKind::RawRemoteFunction,
        "UnreliableRemoteEvent" => AdapterKind::UnreliableRemoteEvent,
        _ => return None,
    };
    let value = value.trim();
    if !(value.starts_with('"') || value.starts_with('\'')) {
        return None;
    }
    let table = enclosing_table_name(lines, idx)?;
    let lower = table.to_ascii_lowercase();
    let client_to_server = ["clienttoserver", "toserver", "c2s", "inbound", "fromclient"]
        .iter()
        .any(|k| lower.contains(k));
    client_to_server.then(|| (key.to_string(), adapter))
}

/// The name a table constructor is assigned to (`Name = {`, `local Name = table.freeze({`)
/// for the table that holds `lines[idx]`, found by walking back over balanced braces.
fn enclosing_table_name(lines: &[&str], idx: usize) -> Option<String> {
    let mut depth = 0i32;
    for line in lines[..idx].iter().rev() {
        let code = line.split("--").next().unwrap_or("");
        for (open, c) in code.char_indices().rev() {
            match c {
                '}' => depth += 1,
                '{' if depth == 0 => {
                    let before = code[..open].trim_end().trim_end_matches('(');
                    let before = before
                        .trim_end()
                        .strip_suffix("table.freeze")
                        .unwrap_or(before);
                    let lhs = before.trim_end().strip_suffix('=')?;
                    let name = lhs.trim().rsplit(['.', ' ']).next()?;
                    return (!name.is_empty()).then(|| name.to_string());
                }
                '{' => depth -= 1,
                _ => {}
            }
        }
    }
    None
}

fn parse_idl_file(
    source: &str,
    path: &str,
    adapter: AdapterKind,
    found: &mut Vec<DiscoveredRemote>,
    seen_names: &mut HashSet<String>,
) {
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let rest = trimmed
            .strip_prefix("event ")
            .or_else(|| trimmed.strip_prefix("funct "));
        if let Some(rest) = rest {
            let name = rest
                .split(|c: char| c.is_whitespace() || c == '{' || c == '=')
                .next()
                .unwrap_or("UnnamedEvent")
                .to_string();
            let mut fields = Vec::new();
            let mut j = i + 1;
            let mut depth =
                trimmed.matches('{').count() as i32 - trimmed.matches('}').count() as i32;
            while j < lines.len() && (depth > 0 || j == i + 1) {
                let l = lines[j].trim();
                depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
                if let Some((fname, ftype)) = l.split_once(':') {
                    let fname = fname.trim();
                    let ftype = ftype.trim().trim_end_matches(',');
                    if !matches!(fname, "from" | "type" | "call" | "data" | "yield" | "args")
                        && is_wire_type(ftype)
                    {
                        fields.push(SchemaField {
                            name: fname.to_string(),
                            wire_type: ftype.to_string(),
                        });
                    }
                }
                j += 1;
                if depth <= 0 {
                    break;
                }
            }
            seen_names.insert(name.clone());
            found.push(DiscoveredRemote {
                name,
                adapter,
                source_path: path.to_string(),
                line: i + 1,
                params: if fields.is_empty() {
                    vec!["buffer".to_string()]
                } else {
                    fields.iter().map(|f| f.name.clone()).collect()
                },
                uses_binary_buffer: true,
                schema_fields: fields,
                origin: SurfaceOrigin::Definition,
                script_id: String::new(),
            });
        }
        i += 1;
    }
}

fn is_wire_type(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    [
        "u8", "u16", "u32", "i8", "i16", "i32", "f16", "f32", "f64", "string", "buffer", "bool",
        "boolean", "instance", "vector3", "cframe",
    ]
    .iter()
    .any(|kw| lower.starts_with(kw))
}

fn extract_bytenet_fields(lines: &[&str], start_idx: usize) -> Vec<SchemaField> {
    let mut fields = Vec::new();
    let end = (start_idx + 12).min(lines.len());
    for line in &lines[start_idx..end] {
        let trimmed = line.trim();
        if let Some((left, right)) = trimmed.split_once('=') {
            let right = right.trim().trim_end_matches(',');
            if right.contains("ByteNet.") || right.contains("ByteNetMax.") {
                let wire_type = right
                    .split('.')
                    .nth(1)
                    .unwrap_or("unknown")
                    .trim_end_matches("()")
                    .to_string();
                let fname = left.trim().to_string();
                if !fname.is_empty() && fname != "value" && !fname.contains(' ') {
                    fields.push(SchemaField {
                        name: fname,
                        wire_type,
                    });
                }
            }
        }
    }
    fields
}

/// Name of the instance expression directly before `marker`:
/// `Remotes.BuyItem.OnServerEvent` -> `BuyItem`,
/// `Remotes:WaitForChild("BuyItem").OnServerEvent` -> `BuyItem`,
/// `Remotes["Buy Item"].OnServerEvent` -> `Buy Item`.
fn surface_name_before(line: &str, marker: &str) -> String {
    let before = line.split(marker).next().unwrap_or("").trim_end();
    instance_name_of(before).unwrap_or_else(|| "Remote".to_string())
}

/// Last instance name referenced by an expression such as `a.b.c`,
/// `a:WaitForChild("c")`, `a:FindFirstChild("c", true)` or `a["c"]`.
fn instance_name_of(expr: &str) -> Option<String> {
    let expr = expr.trim();
    if let Some(inner) = expr.strip_suffix(')') {
        for call in [
            ":WaitForChild(",
            ":FindFirstChild(",
            ":FindFirstChildOfClass(",
        ] {
            if let Some(pos) = inner.rfind(call) {
                return first_string_literal(&inner[pos + call.len()..]);
            }
        }
        return named_lookup_call(inner);
    }
    if let Some(inner) = expr.strip_suffix(']') {
        let open = inner.rfind('[')?;
        return first_string_literal(&inner[open + 1..]);
    }
    let last = expr
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .filter(|s| !s.is_empty())?;
    Some(last.to_string())
}

/// A remote fetched through a project helper that takes the remote's name as its
/// only argument, like `Net.remote("Intent")` or `getRemote('Buy')`, is named by
/// that string. `require(...)` is a module, not an instance, so it is never one.
/// `inner` is the call with its closing `)` already removed.
fn named_lookup_call(inner: &str) -> Option<String> {
    let open = inner.find('(')?;
    let callee = inner[..open].trim();
    let is_path = !callee.is_empty()
        && callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b':');
    if !is_path || callee == "require" || callee.ends_with(".require") {
        return None;
    }
    let arg = inner[open + 1..].trim();
    let name = first_string_literal(arg)?;
    // Exactly one argument: the literal and its two quotes, nothing after them.
    (arg.len() == name.len() + 2).then_some(name)
}

fn first_string_literal(s: &str) -> Option<String> {
    let s = s.trim_start();
    let quote = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let body = &s[1..];
    let end = body.find(quote)?;
    Some(body[..end].to_string())
}

/// Maps `local x = <instance path>` aliases to the instance name they point at, so
/// `local buy = Remotes:WaitForChild("BuyItem")` + `buy.OnServerEvent` is recognised
/// as the `BuyItem` remote instead of an unrelated surface called `buy`.
fn collect_instance_aliases(lines: &[&str]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    for line in lines {
        let Some(rest) = line.trim().strip_prefix("local ") else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once('=') else {
            continue;
        };
        let lhs = lhs.split(':').next().unwrap_or("").trim();
        if lhs.is_empty() || !lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let rhs = rhs.trim().trim_end_matches(';').trim_end();
        // Only plain instance paths (`a.b`, `a:WaitForChild("b")`, `a["b"]`), never
        // expressions or function values.
        let is_path = (rhs.contains('.') || rhs.contains(':') || rhs.contains('['))
            && !rhs.starts_with("function")
            && !rhs.split('"').step_by(2).any(|code| code.contains(' '));
        if !is_path {
            continue;
        }
        if let Some(name) = instance_name_of(rhs) {
            if name != lhs {
                aliases.insert(lhs.to_string(), name);
            }
        }
    }
    aliases
}

fn extract_assignment_name(line: &str) -> Option<String> {
    let left = line.split('=').next()?.trim();
    let ident = left.split_whitespace().last()?;
    if ident.is_empty() {
        None
    } else {
        Some(ident.to_string())
    }
}

fn extract_function_params(line: &str) -> Vec<String> {
    let Some(fn_idx) = line.find("function") else {
        return Vec::new();
    };
    let rest = &line[fn_idx..];
    let Some(open) = rest.find('(') else {
        return Vec::new();
    };
    let Some(close) = rest[open + 1..].find(')') else {
        return Vec::new();
    };
    rest[open + 1..open + 1 + close]
        .split(',')
        .map(|p| p.split(':').next().unwrap_or("").trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbiter_dom::{ArbiterConfig, BlinkFile, ExecContext, ScriptUnit};
    use std::path::PathBuf;

    #[test]
    fn discovers_raw_knit_bytenet_blink_zap_and_prompts() {
        let graph = ProjectGraph {
            target_name: "test".into(),
            source_format: "test".into(),
            scripts: vec![ScriptUnit {
                id: "1".into(),
                name: "Test.server.luau".into(),
                roblox_path: "ServerScriptService/Test.server.luau".into(),
                disk_path: None,
                exec_context: ExecContext::Server,
                source: r#"
BuyItem.OnServerEvent:Connect(function(player, itemId, qty) end)
function TradeService.Client:ConfirmTrade(player, tradeId) end
local MovePacket = ByteNet.definePacket({
    value = ByteNet.struct({
        qty = ByteNet.float64,
        itemName = ByteNet.string,
    })
})
ChestPrompt.Triggered:Connect(function(player) end)
HoldPrompt.PromptButtonHoldEnded:Connect(function(player) end)
CashButton.RightMouseClick:Connect(function(player) end)
Coin.Touched:Connect(function(hit) end)
self.Client.Gift:Connect(function(player, targetId) end)
self.Client.Gift:Fire(player, 1)
"#
                .into(),
                top_service: "ServerScriptService".into(),
                disabled: false,
                is_in_workspace: false,
            }],
            remotes: Vec::new(),
            blink_files: vec![BlinkFile {
                path: PathBuf::from("net/shop.blink"),
                source: "event PurchaseEgg {\n  from: Client,\n  data: {\n    eggId: string,\n    qty: f64,\n  }\n}\n".into(),
            }],
            zap_files: vec![BlinkFile {
                path: PathBuf::from("net/trade.zap"),
                source: "event ConfirmSwap = {\n  from: Client,\n  data: {\n    tradeId: u32,\n  }\n}\n".into(),
            }],
            server_authority: false,
            config: ArbiterConfig::default(),
        };

        let remotes = discover_remotes(&graph);
        assert_eq!(remotes.len(), 10);
        let kind = |n: &str| remotes.iter().find(|r| r.name == n).map(|r| r.adapter);
        assert_eq!(kind("HoldPrompt"), Some(AdapterKind::ProximityPrompt));
        assert_eq!(kind("CashButton"), Some(AdapterKind::ClickDetector));
        assert_eq!(kind("Coin"), Some(AdapterKind::Touched));
        assert_eq!(kind("Gift"), Some(AdapterKind::KnitService));
        let egg = remotes
            .iter()
            .find(|r| r.name == "PurchaseEgg")
            .expect("blink");
        assert!(egg.uses_binary_buffer);
        assert_eq!(egg.schema_fields.len(), 2);
        assert!(remotes
            .iter()
            .any(|r| r.name == "ConfirmSwap" && r.adapter == AdapterKind::Zap));
        assert!(remotes
            .iter()
            .any(|r| r.name == "ChestPrompt" && r.adapter == AdapterKind::ProximityPrompt));
        let packet = remotes.iter().find(|r| r.name == "MovePacket").unwrap();
        assert_eq!(packet.origin, SurfaceOrigin::Definition);
        let buy = remotes.iter().find(|r| r.name == "BuyItem").unwrap();
        assert_eq!(
            (buy.origin, buy.script_id.as_str()),
            (SurfaceOrigin::Handler, "1")
        );
    }

    fn graph_with(scripts: Vec<ScriptUnit>, remotes: Vec<arbiter_dom::RemoteNode>) -> ProjectGraph {
        ProjectGraph {
            target_name: "test".into(),
            source_format: "test".into(),
            scripts,
            remotes,
            blink_files: Vec::new(),
            zap_files: Vec::new(),
            server_authority: false,
            config: ArbiterConfig::default(),
        }
    }

    fn server_script(id: &str, source: &str, ctx: ExecContext) -> ScriptUnit {
        ScriptUnit {
            id: id.into(),
            name: "S".into(),
            roblox_path: format!("ServerScriptService/S{id}"),
            disk_path: None,
            exec_context: ctx,
            source: source.into(),
            top_service: "ServerScriptService".into(),
            disabled: false,
            is_in_workspace: false,
        }
    }

    #[test]
    fn aliased_remotes_resolve_to_their_instance_names() {
        let src = r#"
local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")
local buy = Remotes:WaitForChild("BuyItem")
local sell = Remotes.SellItem
local trade = Remotes["Trade Offer"]
buy.OnServerEvent:Connect(function(player, id) end)
sell.OnServerEvent:Connect(function(player, id) end)
trade.OnServerEvent:Once(function(player, id) end)
Remotes:WaitForChild("Gift").OnServerEvent:Connect(function(player, id) end)
packets.move.listen(function(data, player) end)
"#;
        let graph = graph_with(
            vec![server_script("1", src, ExecContext::Server)],
            Vec::new(),
        );
        let names: Vec<String> = discover_remotes(&graph)
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(
            names,
            ["BuyItem", "SellItem", "Trade Offer", "Gift", "move"]
        );
    }

    #[test]
    fn instances_without_handlers_and_client_scripts_are_classified() {
        let client = server_script(
            "2",
            "Prompt.Triggered:Connect(function() end)",
            ExecContext::Client,
        );
        let remote = arbiter_dom::RemoteNode {
            name: "Orphan".into(),
            class_name: "RemoteEvent".into(),
            roblox_path: "ReplicatedStorage/Orphan".into(),
        };
        let graph = graph_with(vec![client], vec![remote]);
        let remotes = discover_remotes(&graph);
        assert_eq!(
            remotes.len(),
            1,
            "client-side prompt handlers are not server surfaces"
        );
        assert_eq!(remotes[0].origin, SurfaceOrigin::Instance);
    }

    #[test]
    fn helper_lookups_and_contract_tables_name_remotes_by_instance() {
        let src = r#"
local intent = Net.remote("Intent")
local mod = require("Remotes")
intent.OnServerEvent:Connect(function(player, action, payload) end)
local NetContracts = {
	ServerToClient = table.freeze({
		Toast = "RemoteEvent",
	}),
	ClientToServer = table.freeze({
		Intent = "RemoteEvent",
		Ask = "RemoteFunction", -- request/response
		Nested = { Deep = "RemoteEvent" },
	}),
}
"#;
        let graph = graph_with(
            vec![server_script("1", src, ExecContext::Module)],
            Vec::new(),
        );
        let found: Vec<(String, SurfaceOrigin, AdapterKind)> = discover_remotes(&graph)
            .into_iter()
            .map(|r| (r.name, r.origin, r.adapter))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "Intent".into(),
                    SurfaceOrigin::Handler,
                    AdapterKind::RawRemoteEvent
                ),
                (
                    "Intent".into(),
                    SurfaceOrigin::Definition,
                    AdapterKind::RawRemoteEvent
                ),
                (
                    "Ask".into(),
                    SurfaceOrigin::Definition,
                    AdapterKind::RawRemoteFunction
                ),
            ]
        );
        assert_eq!(named_lookup_call("require(\"Remotes\""), None);
        assert_eq!(named_lookup_call("Net.remote(\"A\", 2"), None);
    }
}
