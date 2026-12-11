# Arbiter Engine (`arbiter-engine`)

Pre-release Roblox security scanner, active Studio / Open Cloud fuzzer harness generator, lossless Luau AST patcher, red-team scenario synthesizer, JSON-RPC 2.0 MCP server (`arbiter mcp`), and open-source Studio Plugin.

## Architecture (7 Rust Crates + Studio Plugin)

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| `arbiter-dom` | `crates/arbiter-dom` | Parses binary `.rbxl`/`.rbxm` (`rbx_binary 3.0.1`), XML `.rbxlx`/`.rbxmx` (`rbx_xml 3.0.1`), Rojo directories, and `.luau` scripts into `ProjectGraph`; reads `arbiter.toml` |
| `arbiter-adapters` | `crates/arbiter-adapters` | Discovers Raw `RemoteEvent`/`RemoteFunction`, ProximityPrompt/ClickDetector/DragDetector, Blink `.blink` and Zap `.zap` IDL, ByteNet, Knit, Flamework, and TeleportData surfaces |
| `arbiter-taint` | `crates/arbiter-taint` | `TaintMask` bitflag engine covering 18 Roblox security rules (`ARB-001`–`ARB-018`), Coverage Ledger, inline waivers, SARIF 2.1.0 output, and a stack-safe `full_moon` parse guard |
| `arbiter-patcher` | `crates/arbiter-patcher` | Lossless Luau patch generator (line endings preserved byte-for-byte) with `full_moon` AST verification, unified diffs, and atomic, stale-checked writes |
| `arbiter-fuzzer` | `crates/arbiter-fuzzer` | Studio / Open Cloud Luau fuzzer harnesses and the red-team engine (Phase-1 explorer, Phase-2 attack harness, 2-client collusion harness, CI regression export) |
| `arbiter-mcp` | `crates/arbiter-mcp` | JSON-RPC 2.0 stdio MCP server for Cursor, Claude Code, and Devin |
| `arbiter-cli` | `crates/arbiter-cli` | Unified `arbiter` CLI binary |
| Studio Plugin | `studio-plugin/ArbiterPlugin.server.luau` | Auditable Roblox Studio plugin: loopback-only (`127.0.0.1:49122`) patch bridge with `ChangeHistoryService` undo, trace recorder, and red-team harness installer |

The plugin talks to a local desktop workbench over loopback; that app is not part of this repository.

## Quick Start

```bash
# Run all workspace tests
cargo test --workspace

# Build the CLI
cargo build --release --bin arbiter

# Generate a demo vulnerable binary .rbxl place file and scan it
./target/release/arbiter init-demo /tmp/PetPlaza_Demo.rbxl
./target/release/arbiter scan /tmp/PetPlaza_Demo.rbxl

# Preview AST-verified lossless Luau patches (add --apply to write Rojo/.luau files)
./target/release/arbiter patch /tmp/PetPlaza_Demo.rbxl

# Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness
./target/release/arbiter fuzz /tmp/PetPlaza_Demo.rbxl

# Start the MCP server for Cursor / Claude Code / Devin
./target/release/arbiter mcp
```

## Commands

| Command | Purpose |
| :--- | :--- |
| `scan <path>` | Scan for exploits and backdoors. `--format human\|json\|sarif`, `--diff <base-ref>`, `--fail-on-critical` |
| `ledger <path>` | Coverage Ledger of every client-triggerable surface. `--json`, `--strict` |
| `patch <path>` | Preview merged patches; `--apply` writes them to disk; `--json` |
| `fuzz <path>` | Emit a fuzzer harness. `--mode studio\|open-cloud`, `--out <file>` |
| `analyze <path>` | Single-pass scan + patches + fuzzer as one JSON document |
| `redteam <path>` | Red-team scenarios from the ledger and an optional Studio `--trace`; see `arbiter redteam --help` |
| `rules` | List all rules (`--json`) |
| `mcp` | Run the MCP server over stdio |
| `init-demo [out]` | Write a demo vulnerable `.rbxl` |

Exit codes: `0` success, `1` policy failure (`--fail-on-critical`, `ledger --strict`, `redteam --fail-on-verified`), `2` usage, I/O, or git error.

## CI usage

```bash
# Only report findings in files changed since main (committed, staged, unstaged, and untracked)
arbiter scan . --diff origin/main --fail-on-critical

# SARIF for GitHub code scanning (relative URIs, security-severity, rule metadata)
arbiter scan . --format sarif > arbiter.sarif
```

`--diff` exits with code `2` when git cannot resolve the base ref, so a typo can never turn into a silently clean scan. For a place file, all of its findings are in scope when the file itself changed.

## Inline waivers

```lua
-- arbiter-ignore ARB-007: legacy lobby prompt, tracked in #123 expires=2027-06-01
local ack = PromptRemote:InvokeClient(player)

local x = r:InvokeClient(p) -- arbiter-ignore ARB-005, ARB-007: reviewed
```

A waiver applies to the finding on its own line or the line directly below it. `expires=` must be `YYYY-MM-DD`; once the date has passed (UTC), or if the date is malformed, the finding is reported again with a note. Set `ARBITER_TODAY=YYYY-MM-DD` to pin the date in reproducible CI runs.

## `arbiter.toml`

Placed next to the scanned file or at the root of the scanned directory:

```toml
# Calls that fully validate client input; ARB-001/ARB-002 are suppressed in files that use them
sanitizers = [
    "Validate.number",
    "Guard.string",
]
conservation = ["Coins", "Gems"]
```

## MCP tools

`scan_place`, `list_rules`, `generate_patch`, `apply_patch`, `generate_fuzz_harness`, `check_ledger`, `get_security_guide`, `redteam_plan`, `redteam_explorer_harness`, `redteam_verify_poc`.

Every tool carries MCP annotations. All of them are read-only except `apply_patch`, which writes to disk. Paths under system directories are refused. Set `ARBITER_MCP_ROOT=/path/to/projects` to confine every tool to one directory tree.

## Robustness

Arbiter scans untrusted free models, so a hostile script must not be able to crash it. The `full_moon` parser is recursive and overflows the stack on deeply nested input. A release build dies at a few hundred nested blocks on an 8 MB stack. Every parse therefore goes through `arbiter_taint::luau_parses`, which estimates nesting lexically and rejects input deeper than Roblox's own Luau parser accepts (~1000 levels). Anything non-trivial is parsed on a dedicated large-stack thread.
