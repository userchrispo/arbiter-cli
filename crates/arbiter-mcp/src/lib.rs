use arbiter_dom::ProjectGraph;
use arbiter_fuzzer::redteam::{
    apply_verification_results, build_autonomous_explorer_harness, generate_redteam_report,
    generate_redteam_report_with_options, RedTeamGoal, RedTeamMode, StudioVerificationBatch,
    TraceSession,
};
use arbiter_fuzzer::{generate_fuzz_harness_for_project, FuzzMode};
use arbiter_patcher::{apply_all_patches, generate_patches};
use arbiter_taint::{all_rules, scan_project, to_sarif_json};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

mod summary;

/// Newest protocol revision this server speaks; returned when the client asks for one
/// we do not know.
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Revisions this server can serve unchanged (it only uses tools and ping).
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// Echo the client's requested revision when supported, else offer our newest.
fn negotiate_protocol_version(params: &Value) -> &'static str {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .find(|v| Some(**v) == requested)
        .copied()
        .unwrap_or(MCP_PROTOCOL_VERSION)
}

/// MCP tool annotations: every tool only reads, except `apply_patch`, which rewrites
/// Luau files on disk.
fn tool_annotations(name: &str) -> Value {
    let writes = name == "apply_patch";
    json!({
        "readOnlyHint": !writes,
        "destructiveHint": writes,
        "idempotentHint": true,
        "openWorldHint": false,
    })
}

/// Handles one JSON-RPC message, or a batch (array) of them.
pub fn handle_message(msg: &Value) -> Option<Value> {
    let mut cache = ScanCache {
        disabled: true,
        ..ScanCache::default()
    };
    dispatch_message(msg, &mut cache)
}

fn dispatch_message(msg: &Value, cache: &mut ScanCache) -> Option<Value> {
    match msg {
        Value::Array(batch) if batch.is_empty() => Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "Invalid Request: empty batch" }
        })),
        Value::Array(batch) => {
            let responses: Vec<Value> = batch.iter().filter_map(|r| dispatch(r, cache)).collect();
            (!responses.is_empty()).then_some(Value::Array(responses))
        }
        single => dispatch(single, cache),
    }
}

pub fn run_stdio_server() -> io::Result<()> {
    let mut cache = ScanCache {
        disabled: std::env::var_os("ARBITER_MCP_NO_CACHE").is_some(),
        ..ScanCache::default()
    };
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    serve(&mut stdin.lock(), &mut stdout, &mut cache)
}

// Current tools accept local paths and options. File contents stay out of the envelope.
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

fn frame_error(code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": null, "error": {"code": code, "message": message}})
}

fn serve(
    input: &mut impl BufRead,
    output: &mut impl Write,
    cache: &mut ScanCache,
) -> io::Result<()> {
    loop {
        // Read at most the cap plus a possible LF. Drop the buffer after each
        // message so a large request does not set the session's working size.
        let mut frame = Vec::new();
        let size = input
            .by_ref()
            .take((MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut frame)?;
        if size == 0 {
            return Ok(());
        }
        let response = if size > MAX_REQUEST_BYTES && !frame.ends_with(b"\n") {
            // Never interpret a suffix of the rejected frame as another request.
            input.skip_until(b'\n')?;
            Some(frame_error(-32000, "MCP request exceeds 1 MiB"))
        } else if let Ok(line) = std::str::from_utf8(&frame) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => dispatch_message(&req, cache),
                Err(err) => Some(frame_error(-32700, &format!("Parse error: {err}"))),
            }
        } else {
            Some(frame_error(-32700, "Parse error: invalid UTF-8"))
        };
        if let Some(resp) = response {
            writeln!(output, "{resp}")?;
            output.flush()?;
        }
    }
}

pub fn handle_request(req: &Value) -> Option<Value> {
    let mut cache = ScanCache {
        disabled: true,
        ..ScanCache::default()
    };
    dispatch(req, &mut cache)
}

// Only the stdio session owns this entry. Compare the freshly loaded graph,
// including configuration and paths, so even same-size edits invalidate it.
#[derive(Default)]
struct ScanCache {
    disabled: bool,
    last: Option<(ProjectGraph, bool, String)>,
    directory: arbiter_taint::DirectoryCache,
}

impl ScanCache {
    fn scan(&mut self, graph: &ProjectGraph) -> arbiter_taint::ScanReport {
        self.last = None;
        if self.disabled {
            scan_project(graph)
        } else {
            self.directory.scan(graph)
        }
    }

    fn render(&mut self, graph: ProjectGraph, sarif: bool) -> String {
        if let Some((previous, format, text)) = &self.last {
            if sarif == *format && graph == *previous {
                return text.clone();
            }
        }
        let report = self.scan(&graph);
        let text = if sarif {
            serde_json::to_string_pretty(&to_sarif_json(&report)).unwrap()
        } else {
            serde_json::to_string_pretty(&report).unwrap()
        };
        // Bound retained data to one small editor document and its response.
        if !self.disabled
            && graph.source_format == "Luau source"
            && graph.scripts.len() == 1
            // A waiver may expire during a long-running session.
            && !graph.scripts[0].source.contains("arbiter-ignore")
            && graph.scripts[0].source.len() <= 1024 * 1024
            && graph.config == Default::default()
            && text.len() <= 256 * 1024
        {
            self.last = Some((graph, sarif, text.clone()));
        }
        text
    }
}

fn dispatch(req: &Value, cache: &mut ScanCache) -> Option<Value> {
    if !req.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "Invalid Request: expected a JSON-RPC object" }
        }));
    }
    let id = match req.get("id") {
        Some(id) if !id.is_null() => id.clone(),
        _ => return None,
    };
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => json!({
            "protocolVersion": negotiate_protocol_version(&params),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "arbiter-mcp", "version": env!("CARGO_PKG_VERSION") }
        }),
        "ping" => json!({}),
        "tools/list" => {
            let mut tools = json!({
                "tools": [
                    {
                        "name": "scan_place",
                        "description": "Deterministically scan a Roblox .rbxl/.rbxlx place file, Rojo repository, or Luau script for exploits and backdoors.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string", "description": "Path to .rbxl, .rbxlx, Rojo directory, or .luau file" },
                                "format": { "type": "string", "enum": ["json", "sarif"] },
                                "summary": { "type": "boolean", "default": false, "description": "JSON only. Return counts by severity and rule, waivers and ledger totals. Omits individual findings, paths and source on success." }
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
                            "properties": { "path": { "type": "string" } },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "apply_patch",
                        "description": "Apply cumulative full_moon-verified lossless security patches to .luau / Rojo files on disk.",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "path": { "type": "string" } },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "generate_fuzz_harness",
                        "description": "Generate a Roblox Studio Playtest or Open Cloud Luau fuzzer harness for all discovered remotes.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "mode": { "type": "string", "enum": ["studio", "open-cloud"] }
                            },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "check_ledger",
                        "description": "Return the deterministic parser-enforced Coverage Ledger verifying every RemoteEvent, ProximityPrompt, ClickDetector, Blink/Zap/ByteNet schema, and TeleportData surface.",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "path": { "type": "string" } },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "get_security_guide",
                        "description": "Return Arbiter's concise Roblox Luau security guardrails for writing exploit-free RemoteEvent, DataStore, and Parallel Luau code.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "redteam_plan",
                        "description": "Synthesize deterministic Phase-2 Red-Team attack scenarios, autonomous explorer harness, and optional 2-client collusion harness from a place/Rojo path and optional Phase-1 trace.json.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "trace_path": { "type": "string" },
                                "goals": { "type": "string", "description": "Comma-separated goals: dupe,currency,bypass,dos" },
                                "mode": { "type": "string", "enum": ["explore", "attack", "collusion"] },
                                "clients": { "type": "integer", "minimum": 1, "maximum": 4 }
                            },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "redteam_explorer_harness",
                        "description": "Generate an autonomous Phase-1 Roblox Studio Play Solo explorer LocalScript that walks to ProximityPrompts, ClickDetectors, and shop/trade UI buttons and emits a signed TRACE_JSON payload.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "max_duration_sec": { "type": "integer", "minimum": 5, "maximum": 180 }
                            },
                            "required": ["path"]
                        }
                    },
                    {
                        "name": "redteam_verify_poc",
                        "description": "Merge Studio Play Solo red-team verification results JSON into a RedTeamReport to separate Verified Exploits from Blocked scenarios.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "results_path": { "type": "string" },
                                "trace_path": { "type": "string" },
                                "goals": { "type": "string" }
                            },
                            "required": ["path", "results_path"]
                        }
                    }
                ]
            });
            if let Some(list) = tools["tools"].as_array_mut() {
                for tool in list {
                    let name = tool["name"].as_str().unwrap_or_default().to_string();
                    tool["annotations"] = tool_annotations(&name);
                }
            }
            tools
        }
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            call_tool(tool_name, &args, cache)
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

fn validate_target_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Missing required `path` argument".into());
    }
    let canonical = Path::new(trimmed)
        .canonicalize()
        .map_err(|e| format!("Invalid target path `{}`: {}", trimmed, e))?;

    // macOS keeps /etc and root's home under /private, and canonicalize resolves the
    // /etc -> /private/etc link, so both spellings are listed.
    for prefix in [
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/boot",
        "/private/etc",
        "/private/var/root",
        "/var/root",
    ] {
        let p = Path::new(prefix);
        if canonical.starts_with(p) || p.starts_with(&canonical) {
            return Err(format!(
                "Access denied: `{}` is inside or contains a restricted system directory",
                canonical.display()
            ));
        }
    }

    if let Ok(root_env) = std::env::var("ARBITER_MCP_ROOT") {
        if !root_env.trim().is_empty() {
            let root = Path::new(&root_env)
                .canonicalize()
                .map_err(|e| format!("Invalid ARBITER_MCP_ROOT: {}", e))?;
            if !canonical.starts_with(&root) {
                return Err(format!(
                    "Access denied: `{}` is outside ARBITER_MCP_ROOT (`{}`)",
                    canonical.display(),
                    root.display()
                ));
            }
        }
    }
    Ok(canonical)
}

fn tool_error(msg: impl Into<String>) -> Value {
    json!({ "isError": true, "content": [{ "type": "text", "text": msg.into() }] })
}

fn call_tool(name: &str, args: &Value, cache: &mut ScanCache) -> Value {
    match name {
        "list_rules" => {
            let text = serde_json::to_string_pretty(&all_rules()).unwrap_or_default();
            json!({ "content": [{ "type": "text", "text": text }] })
        }
        "get_security_guide" => {
            let guide = "# Arbiter Roblox Luau Security Guardrails\n\
1. Fixed RemoteEvent guard order: rate limit / re-entrancy lock -> typeof() -> finite/bounds (x ~= x, <= 0, > MAX, math.floor) -> utf8.len + length cap -> server-side ownership & Magnitude distance -> state mutation.\n\
2. DataStore / ProfileStore: Validate utf8.len(str) before persisting client strings; wrap :SetAsync() in pcall() or use UpdateAsync().\n\
3. Developer Products: Deduplicate receiptInfo.PurchaseId atomically via UpdateAsync before returning PurchaseGranted.\n\
4. Binary buffers: Check typeof(buf) == \"buffer\" and buffer.len(buf) >= expectedBytes before buffer.read*.\n\
5. Concurrency: Use MemoryStore:UpdateAsync() cross-server and SharedTable.update()/increment() under task.desynchronize().";
            json!({ "content": [{ "type": "text", "text": guide }] })
        }
        "scan_place" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let counts_only = match args.get("summary") {
                None | Some(Value::Bool(false)) => false,
                Some(Value::Bool(true)) => true,
                _ => return tool_error("Expected a boolean for `summary`"),
            };
            let format = args.get("format").map_or(Some("json"), Value::as_str);
            if counts_only && !format.is_some_and(|f| f.eq_ignore_ascii_case("json")) {
                return tool_error("Summary requires JSON. Omit `format` or use `json`.");
            }
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let text = if counts_only {
                        summary::render(&scan_project(&graph), &graph)
                    } else {
                        cache.render(
                            graph,
                            format.is_some_and(|f| f.eq_ignore_ascii_case("sarif")),
                        )
                    };
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "generate_patch" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let patches = generate_patches(&graph, &report);
                    let text = serde_json::to_string_pretty(&patches).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "apply_patch" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    match apply_all_patches(&graph, &report) {
                        Ok(applied) => {
                            let text = serde_json::to_string_pretty(&applied).unwrap_or_default();
                            json!({ "content": [{ "type": "text", "text": text }] })
                        }
                        Err(e) => tool_error(e.to_string()),
                    }
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "generate_fuzz_harness" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let mode = match args.get("mode").and_then(|v| v.as_str()) {
                Some("open-cloud") => FuzzMode::OpenCloudServer,
                _ => FuzzMode::StudioClient,
            };
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let plan = generate_fuzz_harness_for_project(&graph, &report, mode);
                    let text = serde_json::to_string_pretty(&plan).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "check_ledger" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = cache.scan(&graph);
                    let text =
                        serde_json::to_string_pretty(&report.coverage_ledger).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "redteam_plan" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let trace_session = match args.get("trace_path").and_then(|v| v.as_str()) {
                Some(tp) if !tp.trim().is_empty() => match validate_target_path(tp) {
                    Ok(valid_tp) => match std::fs::read_to_string(&valid_tp)
                        .map_err(|e| e.to_string())
                        .and_then(|s| {
                            serde_json::from_str::<TraceSession>(&s).map_err(|e| e.to_string())
                        }) {
                        Ok(t) => Some(t),
                        Err(e) => return tool_error(format!("Invalid trace_path: {}", e)),
                    },
                    Err(e) => return tool_error(e),
                },
                _ => None,
            };
            let goals = RedTeamGoal::parse_csv(
                args.get("goals")
                    .and_then(|v| v.as_str())
                    .unwrap_or("dupe,currency,bypass,dos"),
            );
            let mode = match args.get("mode").and_then(|v| v.as_str()) {
                Some("explore") => RedTeamMode::Explore,
                Some("collusion") => RedTeamMode::Collusion,
                _ => RedTeamMode::Attack,
            };
            let clients = args
                .get("clients")
                .and_then(|v| v.as_u64())
                .map(|c| c.clamp(1, 4) as u8)
                .unwrap_or(1);
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let rt = generate_redteam_report_with_options(
                        &report,
                        trace_session.as_ref(),
                        &goals,
                        mode,
                        clients,
                    );
                    let text = serde_json::to_string_pretty(&rt).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        "redteam_explorer_harness" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let max_dur = args
                .get("max_duration_sec")
                .and_then(|v| v.as_u64())
                .map(|d| d.clamp(5, 180) as u32)
                .unwrap_or(30);
            let target_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("Place");
            let harness = build_autonomous_explorer_harness(target_name, max_dur);
            json!({ "content": [{ "type": "text", "text": harness }] })
        }
        "redteam_verify_poc" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let path = match validate_target_path(raw) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let raw_res = args
                .get("results_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let res_path = match validate_target_path(raw_res) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let batch = match std::fs::read_to_string(&res_path)
                .map_err(|e| e.to_string())
                .and_then(|s| {
                    serde_json::from_str::<StudioVerificationBatch>(&s).map_err(|e| e.to_string())
                }) {
                Ok(b) => b,
                Err(e) => return tool_error(format!("Invalid results_path: {}", e)),
            };
            let trace_session = match args.get("trace_path").and_then(|v| v.as_str()) {
                Some(tp) if !tp.trim().is_empty() => match validate_target_path(tp) {
                    Ok(valid_tp) => std::fs::read_to_string(&valid_tp)
                        .ok()
                        .and_then(|s| serde_json::from_str::<TraceSession>(&s).ok()),
                    Err(e) => return tool_error(e),
                },
                _ => None,
            };
            let goals = RedTeamGoal::parse_csv(
                args.get("goals")
                    .and_then(|v| v.as_str())
                    .unwrap_or("dupe,currency,bypass,dos"),
            );
            match ProjectGraph::load(&path) {
                Ok(graph) => {
                    let report = scan_project(&graph);
                    let mut rt = generate_redteam_report(&report, trace_session.as_ref(), &goals);
                    apply_verification_results(&mut rt, &batch);
                    let text = serde_json::to_string_pretty(&rt).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }] })
                }
                Err(e) => tool_error(e.to_string()),
            }
        }
        _ => tool_error(format!("Unknown tool: {}", name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_reloads_same_length_edits_and_separates_formats() {
        let dir = std::env::temp_dir().join(format!("arbiter-cache-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("example.server.luau");
        let mut cache = ScanCache::default();
        let mut scan = |format: &str| {
            let reply = call_tool(
                "scan_place",
                &json!({"path": path, "format": format}),
                &mut cache,
            );
            serde_json::from_str::<Value>(reply["content"][0]["text"].as_str().unwrap()).unwrap()
        };
        std::fs::write(&path, "print(12345)  ").unwrap();
        let initial = scan("json");
        assert_eq!(initial["findings"], json!([]));
        assert_eq!(scan("json"), initial);
        std::fs::write(&path, "require(12345)").unwrap();
        let changed = scan("json");
        assert_eq!(changed["findings"][0]["rule_id"], "ARB-005");
        assert_eq!(scan("sarif")["version"], "2.1.0");
        assert_eq!(scan("json"), changed);
        // A same-length edit must not be served from the cache.
        std::fs::write(&path, "require(23456)").unwrap();
        assert_eq!(
            scan("json")["findings"][0]["code_excerpt"],
            "require(23456)"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn directory_scans_match_stateless_requests_as_slots_shift() {
        let dir = std::env::temp_dir().join(format!("arbiter-directory-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let a = dir.join("a.server.luau");
        let b = dir.join("b.server.luau");
        let c = dir.join("c.server.luau");
        let mut cache = ScanCache::default();
        let mut verify = || {
            for (name, format) in [
                ("scan_place", "json"),
                ("check_ledger", "json"),
                ("scan_place", "sarif"),
            ] {
                let args = json!({"path": dir, "format": format});
                let mut uncached = ScanCache {
                    disabled: true,
                    ..ScanCache::default()
                };
                let expected = call_tool(name, &args, &mut uncached);
                assert!(expected.get("isError").is_none());
                assert_eq!(call_tool(name, &args, &mut cache), expected);
            }
        };
        std::fs::write(&b, "print(12345)  ").unwrap();
        std::fs::write(&c, "Buy.OnServerEvent:Connect(function() end)").unwrap();
        verify();
        std::fs::write(&b, "require(12345)").unwrap();
        verify();
        std::fs::write(&a, "return 123").unwrap();
        verify();
        std::fs::remove_file(&a).unwrap();
        std::fs::rename(&c, &a).unwrap();
        verify();
        std::fs::write(&b, "require(12345)\nlocal =").unwrap();
        verify();
        std::fs::remove_dir_all(&dir).unwrap();
        let missing = call_tool("scan_place", &json!({"path": dir}), &mut cache);
        assert_eq!(missing["isError"], true);
    }

    #[test]
    fn mcp_initialize_ping_list_tools_and_sandboxing() {
        let init =
            handle_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "arbiter-mcp");
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let ping = handle_request(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})).unwrap();
        assert_eq!(ping["result"], json!({}));

        assert!(
            handle_request(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .is_none()
        );

        let tools =
            handle_request(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})).unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 10);

        let denied = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "scan_place", "arguments": { "path": "/etc" } }
        }))
        .unwrap();
        assert_eq!(denied["result"]["isError"], json!(true));
    }

    #[test]
    fn mcp_negotiates_versions_annotates_tools_and_handles_batches() {
        let old = handle_request(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .unwrap();
        assert_eq!(old["result"]["protocolVersion"], "2024-11-05");
        let future = handle_request(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "initialize",
            "params": { "protocolVersion": "2099-01-01" }
        }))
        .unwrap();
        assert_eq!(future["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let tools =
            handle_request(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})).unwrap();
        for tool in tools["result"]["tools"].as_array().unwrap() {
            let writes = tool["name"] == "apply_patch";
            assert_eq!(tool["annotations"]["readOnlyHint"], json!(!writes));
            assert_eq!(tool["annotations"]["destructiveHint"], json!(writes));
        }

        let batch = handle_message(&json!([
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"}
        ]))
        .unwrap();
        let ids: Vec<_> = batch
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(10), json!(11)]);
        assert!(
            handle_message(&json!([{"jsonrpc": "2.0", "method": "notifications/x"}])).is_none()
        );
        assert_eq!(handle_message(&json!([])).unwrap()["error"]["code"], -32600);
        assert_eq!(handle_message(&json!(42)).unwrap()["error"]["code"], -32600);
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::io::BufReader;

    const PING: &[u8] = r#"{"jsonrpc":"2.0","id":"🌱","method":"ping"}"#.as_bytes();

    fn replies(input: &[u8], chunk: usize) -> Vec<Value> {
        let mut output = Vec::new();
        serve(
            &mut BufReader::with_capacity(chunk, input),
            &mut output,
            &mut ScanCache::default(),
        )
        .unwrap();
        output
            .as_slice()
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn rejects_the_whole_oversize_frame_and_resumes_at_the_next_line() {
        let mut bytes = vec![b' '; MAX_REQUEST_BYTES - PING.len()];
        bytes.extend_from_slice(PING);
        bytes.push(b'\n');
        bytes.extend(vec![b' '; MAX_REQUEST_BYTES + 1]);
        bytes.extend_from_slice(PING);
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(PING);
        bytes.push(b'\n');
        bytes.extend(vec![b' '; MAX_REQUEST_BYTES + 1]);
        let out = replies(&bytes, 4093);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0]["id"], "🌱");
        assert_eq!(out[0], out[2]);
        assert_eq!(out[1]["error"]["code"], -32000);
        assert!(out[1]["id"].is_null());
        assert_eq!(out[1], out[3]);
    }

    #[test]
    fn fragmented_utf8_invalid_bytes_and_final_line_are_independent() {
        let mut bytes = b"\r\n{\"method\":\"notifications/initialized\"}\n\xff\n".to_vec();
        bytes.extend_from_slice(PING);
        bytes.extend_from_slice(b"\r\n{");
        let out = replies(&bytes, 1);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["error"]["code"], -32700);
        assert!(out[0]["id"].is_null());
        assert_eq!(out[1]["id"], "🌱");
        assert_eq!(out[2]["error"]["code"], -32700);
        assert_eq!(replies(PING, 1), [out[1].clone()]);
    }
}
