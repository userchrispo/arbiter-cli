use arbiter_dom::ProjectGraph;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterKind {
    RawRemoteEvent,
    RawRemoteFunction,
    UnreliableRemoteEvent,
    ProximityPrompt,
    ClickDetector,
    DragDetector,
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
}

pub fn discover_remotes(graph: &ProjectGraph) -> Vec<DiscoveredRemote> {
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

    // 3. Scan Luau scripts for Raw RemoteEvent, ByteNet/ByteNet-Max, Knit, Zap, Flamework, ProximityPrompt, ClickDetector, TeleportData
    for script in &graph.scripts {
        let lines: Vec<&str> = script.source.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("--") {
                continue;
            }

            if trimmed.contains(".OnServerEvent:Connect") {
                let name = extract_prefix_ident(trimmed, ".OnServerEvent");
                let params = extract_function_params(trimmed);
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::RawRemoteEvent,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params,
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains(".OnServerInvoke") && trimmed.contains('=') {
                let name = extract_prefix_ident(trimmed, ".OnServerInvoke");
                let params = extract_function_params(trimmed);
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::RawRemoteFunction,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params,
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains(".Triggered:Connect") {
                let name = extract_prefix_ident(trimmed, ".Triggered");
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::ProximityPrompt,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains(".MouseClick:Connect") {
                let name = extract_prefix_ident(trimmed, ".MouseClick");
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::ClickDetector,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains(".DragStart:Connect")
                || trimmed.contains(".DragContinue:Connect")
            {
                let marker = if trimmed.contains(".DragStart") {
                    ".DragStart"
                } else {
                    ".DragContinue"
                };
                let name = extract_prefix_ident(trimmed, marker);
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::DragDetector,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains("ByteNetMax.defineQuery") || trimmed.contains("defineQuery(")
            {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "ByteNetMaxQuery".into());
                let schema_fields = extract_bytenet_fields(&lines, idx);
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::ByteNetMax,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: true,
                    schema_fields,
                });
            } else if trimmed.contains("ByteNet.definePacket")
                || trimmed.contains(".listen(function")
            {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "ByteNetPacket".into());
                let schema_fields = extract_bytenet_fields(&lines, idx);
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::ByteNet,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: true,
                    schema_fields,
                });
            } else if trimmed.contains(".Client:") && trimmed.contains("function") {
                let name = trimmed
                    .split(".Client:")
                    .nth(1)
                    .and_then(|s| s.split('(').next())
                    .unwrap_or("KnitMethod")
                    .trim()
                    .to_string();
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::KnitService,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains("Zap.") && trimmed.contains(".SetCallback") {
                let name = trimmed
                    .split("Zap.")
                    .nth(1)
                    .and_then(|s| s.split('.').next())
                    .unwrap_or("ZapEvent")
                    .to_string();
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::Zap,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: true,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains("Networking.createEvent")
                || trimmed.contains("EventMiddleware")
            {
                let name =
                    extract_assignment_name(trimmed).unwrap_or_else(|| "FlameworkEvent".into());
                seen_names.insert(name.clone());
                found.push(DiscoveredRemote {
                    name,
                    adapter: AdapterKind::Flamework,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: extract_function_params(trimmed),
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            } else if trimmed.contains("GetJoinData") && trimmed.contains("TeleportData") {
                seen_names.insert("TeleportData".into());
                found.push(DiscoveredRemote {
                    name: "TeleportData".into(),
                    adapter: AdapterKind::TeleportData,
                    source_path: script.roblox_path.clone(),
                    line: idx + 1,
                    params: vec!["teleportData".into()],
                    uses_binary_buffer: false,
                    schema_fields: Vec::new(),
                });
            }
        }
    }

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
        });
    }

    found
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

fn extract_prefix_ident(line: &str, marker: &str) -> String {
    let before = line.split(marker).next().unwrap_or("").trim();
    before
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("Remote")
        .to_string()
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
        assert_eq!(remotes.len(), 6);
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
    }
}
