use arbiter_dom::ProjectGraph;
use arbiter_fuzzer::generate_fuzz_harness;
use arbiter_patcher::generate_patches;
use arbiter_taint::{all_rules, scan_project};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a standards-compliant JSON-RPC 2.0 MCP server over stdio so AI coding agents
/// (Cursor, Claude Code, Devin) can call Arbiter for deterministic .rbxl scanning,
/// lossless patch generation, and Roblox Studio fuzzer harness synthesis.
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = handle_request(&req) {
            writeln!(stdout, "{}", resp)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

pub fn handle_request(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "arbiter-mcp",
                "version": "0.1.0"
            }
        }),
        "tools/list" => json!({
            "tools": [
                {
                    "name": "scan_place",
                    "description": "Deterministically scan a Roblox .rbxl/.rbxlx place file, Rojo repository, or Luau script for exploits and backdoors.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Path to .rbxl, .rbxlx, Rojo directory, or .luau file" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "list_rules",
                    "description": "List all Arbiter exploit detection rules with severities and categories.",
                    "inputSchema": { "type": "object", "properties": {} }
                },
                {
                    "name": "generate_patch",
                    "description": "Generate full_moon-verified lossless Luau unified diffs for vulnerabilities in a target path.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "generate_fuzz_harness",
                    "description": "Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness for all discovered RemoteEvents.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "check_ledger",
                    "description": "Return the deterministic parser-enforced Coverage Ledger verifying every RemoteEvent, ProximityPrompt, ClickDetector, Blink/Zap/ByteNet schema, and TeleportData surface.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                }
            ]
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            call_tool(tool_name, &args)
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Unknown method: {}", method) }
            }));
        }
    };

    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
}

fn call_tool(name: &str, args: &Value) -> Value {
    match name {
        "list_rules" => {
            let text = serde_json::to_string_pretty(&all_rules()).unwrap_or_default();
            json!({ "content": [{ "type": "text", "text": text }] })
        }
        "scan_place" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match ProjectGraph::load(Path::new(path)) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let text = serde_json::to_string_pretty(&report).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e.to_string() }] }),
            }
        }
        "generate_patch" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match ProjectGraph::load(Path::new(path)) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let patches = generate_patches(&graph, &report);
                    let text = serde_json::to_string_pretty(&patches).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e.to_string() }] }),
            }
        }
        "generate_fuzz_harness" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match ProjectGraph::load(Path::new(path)) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let plan = generate_fuzz_harness(&report);
                    let text = serde_json::to_string_pretty(&plan).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e.to_string() }] }),
            }
        }
        "check_ledger" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match ProjectGraph::load(Path::new(path)) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let text = serde_json::to_string_pretty(&report.coverage_ledger).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e.to_string() }] }),
            }
        }
        _ => json!({ "isError": true, "content": [{ "type": "text", "text": format!("Unknown tool: {}", name) }] }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_list_tools_succeed() {
        let init = handle_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "arbiter-mcp");

        let tools = handle_request(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 5);
    }
}
