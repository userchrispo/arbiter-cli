# Arbiter Engine (`arbiter-engine`)

Pre-release Roblox security scanner, active Studio / Open Cloud fuzzer harness generator, lossless Luau AST patcher, JSON-RPC 2.0 MCP server (`arbiter mcp`), open-source Studio Plugin, and local Desktop Workbench.

## Architecture (7 Rust Crates + Studio Plugin + Desktop App)

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| `arbiter-dom` | `crates/arbiter-dom` | Parses binary `.rbxl`/`.rbxm` (`rbx_binary 3.0.1`), XML `.rbxlx`/`.rbxmx` (`rbx_xml 3.0.1`), Rojo directories, and `.luau` scripts into `ProjectGraph` |
| `arbiter-adapters` | `crates/arbiter-adapters` | Discovers Raw `RemoteEvent`/`RemoteFunction`, Blink `.blink` IDL, ByteNet, Knit Services, and Zap callbacks |
| `arbiter-taint` | `crates/arbiter-taint` | `full_moon 3.0.0` Luau AST + `TaintMask` bitflag engine covering 17 Roblox security rules (`ARB-001`–`ARB-017`) + SARIF 2.1.0 output |
| `arbiter-patcher` | `crates/arbiter-patcher` | Lossless Luau patch generator with `full_moon` AST verification and unified diffs |
| `arbiter-fuzzer` | `crates/arbiter-fuzzer` | Generates single-task batched Roblox Studio / Open Cloud Luau fuzzer harnesses (including schema-aware binary `buffer` mutations and 20x concurrency bursts) |
| `arbiter-mcp` | `crates/arbiter-mcp` | JSON-RPC 2.0 stdio MCP server (`scan_place`, `list_rules`, `generate_patch`, `generate_fuzz_harness`) for Cursor, Claude Code, and Devin |
| `arbiter-cli` | `crates/arbiter-cli` | Unified `arbiter` CLI binary (`scan`, `patch`, `fuzz`, `mcp`, `rules`, `init-demo`) |
| Studio Plugin | `studio-plugin/ArbiterPlugin.server.luau` | Open-source `<120 LOC` auditable Roblox Studio plugin using loopback `127.0.0.1:49122` and `ChangeHistoryService` undoable patching |
| Desktop Workbench | `app/` | Local web/desktop workbench wired directly to the compiled `arbiter` Rust binary |

## Quick Start

```bash
# Run all workspace tests
cargo test --workspace

# Build the CLI
cargo build --bin arbiter

# Generate a demo vulnerable binary .rbxl place file and scan it
./target/debug/arbiter init-demo /tmp/PetPlaza_Demo.rbxl
./target/debug/arbiter scan /tmp/PetPlaza_Demo.rbxl

# Preview AST-verified lossless Luau patches
./target/debug/arbiter patch /tmp/PetPlaza_Demo.rbxl

# Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness
./target/debug/arbiter fuzz /tmp/PetPlaza_Demo.rbxl

# Start the MCP server for Cursor / Claude Code / Devin
./target/debug/arbiter mcp
```
