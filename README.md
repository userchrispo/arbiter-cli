# Arbiter CLI

Arbiter checks Roblox projects against 23 security rules, explains each finding,
and previews Luau fixes. Scan a script, a Rojo directory, or a Roblox place or
model file. Use human-readable output for local review, JSON for automation,
or SARIF 2.1.0 for CI.

## Quick start

From the repository root, use Rust and Cargo (tested with Rust 1.92.0).
Git is required for differential scans and the workspace integration tests.

```sh
cargo build --locked --bin arbiter
cargo test --workspace --locked
./target/debug/arbiter rules
./target/debug/arbiter scan studio-plugin
```

To see findings and suggested fixes, try the bundled demo in a temporary
directory. The preview leaves the place file unchanged.

```sh
demo_dir=$(mktemp -d)
./target/debug/arbiter init-demo "$demo_dir/demo.rbxl"
./target/debug/arbiter scan "$demo_dir/demo.rbxl"
./target/debug/arbiter patch "$demo_dir/demo.rbxl"
```

For editor integration, configure your MCP client to launch
`./target/debug/arbiter mcp` from the repository root. It communicates over
standard input and output. No web server is required.

## How findings are scoped

Rules that follow client input run once per client-reachable handler:
`OnServerEvent`, `OnServerInvoke`, Knit `Service.Client` methods, ByteNet
`listen`, Zap `SetCallback`, ClickDetector and ProximityPrompt events.
Arbiter finds these handlers in the `full_moon` syntax tree, including named
functions passed to `:Connect(onBuy)`. A guard counts only when it sits in
the handler that owns the sink. Taint follows `local` aliases, such as
`local total = qty * price`. Indexing a server table with a client key
(`Catalog[itemId]`) yields server data. Scripts that fail to parse fall back
to a line-based handler split. `arbiter rules` lists every rule.

Rules ARB-019 to ARB-023 follow the Creator Hub guidance on
[securing the client-server boundary](https://create.roblox.com/docs/scripting/security/client-server-boundary)
and [third-party assets](https://create.roblox.com/docs/scripting/security/third-party-vulnerabilities).
They cover client-chosen damage, client-supplied Instances acted on without
an `IsDescendantOf` or permission check, competing `ProcessReceipt`
callbacks (only one script may set it), remote-controlled `require` or
`LoadAsset`, and unvalidated `FireAllClients` relays (advisory).
ARB-010 also reports a `.ROBLOSECURITY` cookie in any script and redacts it
from the report. ARB-021 sees only the scripts in the scanned scope, so a
`--diff` scan misses a competing callback in an unchanged file.

## Reviewing a change

Use `HEAD` to review local edits. For a branch review, substitute a locally
available base revision such as `origin/main`. The SARIF example writes the
report even when a high or critical finding triggers exit code 1.

```sh
./target/debug/arbiter scan . --diff HEAD --show-waived
./target/debug/arbiter scan . --diff origin/main --fail-on high --format sarif > arbiter.sarif
./target/debug/arbiter ledger . --strict
```

`--diff` compares the base commit to the current working tree. It includes
staged and unstaged changes plus untracked files that Git does not ignore.
It selects whole files, so an existing finding in a changed file can fail CI.
Pass a changed place file directly to include all its scripts. A change to the target's
`arbiter.toml` triggers a full scan, which uses Arbiter's directory exclusions
and does not consult `.gitignore`. Deleted files have no current source to scan.
The report counts, waivers and coverage ledger refer to the selected scope.

| Scan exit | Meaning |
| --- | --- |
| 0 | Scan completed and no requested threshold was met. This includes an empty diff. |
| 1 | At least one unwaived, non-advisory finding meets the threshold. |
| 2 | Invalid options, unavailable revision, Git error, input error or traversal limit. |

Choose `--fail-on medium`, `high` or `critical`. Higher severities count too.
`--fail-on-critical` remains an alias for the critical threshold. By default
findings do not change the scan exit code. A directory walk stops with an
error beyond 32 levels, 250,000 files or 25,000 sources. Use a smaller target
if a limit is reached. The ledger matches findings by exact source path and
does not distinguish handlers in the same script. The existing JSON label
`VerifiedSafe` means no matching findings. It is not a runtime guarantee.

### Auditing exceptions

Put a line comment directly above the relevant line or at its end.

```luau
-- arbiter-ignore ARB-007: legacy prompt tracked in UI-42 expires=2027-06-01
local answer = Prompt:InvokeClient(player)
```

Only Luau line comments count. Strings and block comments cannot waive findings.
Use the exact rule ID. A trailing comment applies only to its own line.
The optional final `expires=YYYY-MM-DD` is inclusive through that UTC date.
An invalid or expired date keeps the finding visible. Omitting the field
makes the waiver permanent. Use `--show-waived` for human output or inspect
`waived_findings` in JSON. The MCP cache skips documents containing directives.

### Applying fixes

Review `arbiter patch path/to/src` before running `arbiter patch path/to/src --apply`.
The apply command regenerates proposals from current files. It preserves
line endings outside each edit and refuses stale, read-only or symlinked
targets. On Unix it also rejects files with multiple hard links. The patcher checks
source bytes against the in-memory proposal, stages the batch beside the
destinations and checks again before each replacement. An individual rename
is atomic. A later filesystem failure can still leave earlier files updated.
Review the diff and rerun the scan. Syntax verification cannot validate game
behavior. Binary places require Studio for edits.

## Performance and output size

Use `cargo build --release --locked --bin arbiter` for measurements. Release
binaries strip symbols. Use a development build for debugging.
For smaller files or pipes, run
`target/release/arbiter scan path/to/project --format json --compact`.
The same flag works with SARIF. Default scan output remains pretty printed.
JSON object key order in `analyze` can differ because it serializes directly.

A running MCP server can reuse the last `scan_place` result for one Luau file
with default configuration. It revalidates the path and loads the input on
every request. It compares the complete graph and format before reuse.
The session retains at most one document (up to 1 MiB of source) and response
(up to 256 KiB of text) in memory. Closing the process clears it.

### Measured results

The [nine-run release comparison](benches/README.md#follow-up-after-ci-and-patch-safeguards)
used commit `8b89ed8` as the baseline. Default scan JSON matched byte for byte
on all four inputs.

| Workload | Baseline median | Updated median |
| --- | ---: | ---: |
| Studio plugin, one CLI scan | 5.442 ms | 5.240 ms |
| Demo place, one CLI scan | 9.894 ms | 9.946 ms |
| Synthetic 30,000-field catalog, one CLI scan | 112.653 ms | 5.033 ms |
| Synthetic 4,000-finding file, one CLI scan | 370.094 ms | 28.278 ms |
| Unchanged catalog, repeated MCP request | 74.074 ms | 0.209 ms |

The largest gain (about 354×) came from reusing a result in a running MCP
session. A fresh CLI scan of the same catalog was about 22× faster.
The demo place took about the same time in both builds.
See the [benchmark guide](benches/README.md) for reproduction steps and
regression thresholds.

## Architecture (7 Rust Crates + Studio Plugin)

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| `arbiter-dom` | `crates/arbiter-dom` | Parses binary `.rbxl`/`.rbxm` (`rbx_binary 3.0.1`), XML `.rbxlx`/`.rbxmx` (`rbx_xml 3.0.1`), Rojo directories, and `.luau` scripts into `ProjectGraph` |
| `arbiter-adapters` | `crates/arbiter-adapters` | Discovers Raw `RemoteEvent`/`RemoteFunction`, Blink `.blink` IDL, ByteNet, Knit Services, and Zap callbacks |
| `arbiter-taint` | `crates/arbiter-taint` | `full_moon 3.0.0` Luau AST + `TaintMask` bitflag engine covering 23 Roblox security rules (`ARB-001`–`ARB-023`), per-handler scoping + SARIF 2.1.0 output |
| `arbiter-patcher` | `crates/arbiter-patcher` | Lossless Luau patch generator with `full_moon` AST verification and unified diffs |
| `arbiter-fuzzer` | `crates/arbiter-fuzzer` | Generates single-task batched Roblox Studio / Open Cloud Luau fuzzer harnesses (including schema-aware binary `buffer` mutations and 20x concurrency bursts) |
| `arbiter-mcp` | `crates/arbiter-mcp` | JSON-RPC 2.0 stdio server for MCP clients, with tools including `scan_place`, `list_rules`, and `generate_patch` |
| `arbiter-cli` | `crates/arbiter-cli` | Unified `arbiter` CLI binary (`scan`, `ledger`, `patch`, `analyze`, `fuzz`, `redteam`, `mcp`, `rules`, `init-demo`) |
| Studio Plugin | `studio-plugin/ArbiterPlugin.server.luau` | Roblox Studio plugin using loopback `127.0.0.1:49122` and `ChangeHistoryService` undoable patching |
