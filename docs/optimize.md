# Find repeated work in frame callbacks

Use `arbiter optimize` to choose a location to profile after a code change. It reads saved Luau and never executes scripts, edits the game or changes graphics settings.

```sh
arbiter optimize src --diff HEAD
arbiter optimize MyGame.rbxl --limit 10
arbiter optimize src --format json > performance.json
```

Try this snippet in an empty scratch directory as `Markers.client.luau`. It is an analysis fixture only.

```luau
local RunService = game:GetService("RunService")
RunService.PreRender:Connect(function()
    local markers = workspace:GetDescendants()
    updateMarkers(markers)
end)
```

Run `arbiter optimize Markers.client.luau`. **PERF-004** points to `GetDescendants` at line 3, column 31. Each successful call creates an array containing one reference per descendant. The report tells you which callback contains the call. It cannot determine how many objects exist or how much frame time this takes.

Before editing, record the same camera path and action several times in a private Studio test. Inspect the [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler) and check whether this callback costs enough to address. If the list is large and membership rarely changes, consider maintaining an index with initial population and additions and removals. Preserve existing animation and rendering cadence. Test reparenting, streaming, object replacement, ordering assumptions and cleanup. Compare the same captures after the change. Discard the edit if behavior or visual quality changes.

## Read the ranking

The command shows at most five script and rule pairs by default. `--limit` accepts 1–100 for both formats. Each group includes a representative location and a count of matching call sites. Inspect a narrower folder or individual script if `omitted` is nonzero. JSON includes script or instance names but omits source text and call arguments.

| ID | Operation in an inline frame callback | Base priority |
| --- | --- | ---: |
| PERF-001 | SetAsync, UpdateAsync, IncrementAsync or RemoveAsync on a recognized store | 5 |
| PERF-002 | Standalone Connect or ConnectParallel with no captured handle | 5 |
| PERF-003 | FireServer, FireClient or FireAllClients | 4 |
| PERF-004 | GetDescendants | 3 |
| PERF-005 | Workspace Raycast, GetPartsInPart or GetPartBoundsInBox/Radius inside a loop body | 2 |
| PERF-006 | Instance.new | 3 |
| PERF-007 | task.spawn or task.defer inside a loop body | 2 |
| PERF-008 | GetAsync on a recognized store | 4 |

Priority is a review heuristic. Add one each for a loop body, a render phase and a recognized receiver. Subtract two inside an `if` branch or the guarded side of a short-circuit expression. Literal true, false and nil conditions exclude some unreachable branches, including false while bodies. The highest priority site represents its group. Equal priority groups sort by path, line and column. Counts indicate source occurrences, never executions.

High confidence applies to the static call shape. Medium confidence indicates that a method name may belong to a custom object. JSON marks guarded or medium-confidence calls as `potential`, and other matches as `high_confidence_static`. Confirm even high-confidence matches in Studio. An existing rate limit, early return, conditional expression or short object lifetime can make the operation harmless. A cached read may involve no network request.

## Scope and failure modes

- The same [targets, directory exclusions and Git selection](cli.md#choose-a-target) apply as for `scan`. Pass the place or model itself, or the source directory for Rojo. Disabled scripts are skipped. A changed-file review checks whole scripts.
- `checked` counts enabled scripts screened. `parsed` counts candidates containing `RunService` and either `Connect` or `BindToRenderStep`, even in comments. Only parsed calls can create findings. This is not a syntax checker for unrelated scripts.
- Recognized forms include `game:GetService("RunService")` and `game.RunService`, directly or through an unambiguous top-level local. A second binding or reassignment anywhere disqualifies that alias. The same conservative approach applies to DataStoreService, GetDataStore, GetOrderedDataStore and Workspace.
- The engine follows inline functions registered with Connect or ConnectParallel on Heartbeat, PreRender, PreAnimation, PreSimulation, PostSimulation, Stepped or RenderStepped, plus the third argument of BindToRenderStep. It also follows immediate anonymous functions passed to unshadowed pcall or xpcall. Named callbacks, arbitrary closures, wrappers, escaped service names and other scripts can hide work. The engine does not infer control flow or measure GPU load.
- Exit 0 means the requested analysis completed, including an empty diff. Exit 2 means invalid input, no enabled scripts on a full review, a failed candidate parse or analysis, or an output error. A malformed candidate stops the review without emitting a partial report. A script name and location are included when available.
- Candidate analysis limits are 1 MiB per script, 65,536 lexer tokens, a complexity budget of 1,024 and a nesting estimate of 128. Every operator in a delimiter group counts, including operators on either side of a nested expression or a line break. Add the most expensive nested group recursively, then add the script’s peak estimated depth. This checks chains that cross groups without adding together independent argument lists. All groups still contribute to the token and byte limits. A second check charges dense syntax such as conditionals and returns between ungrouped local declarations. Locals in if or elseif bindings do not reset it. A matched delimiter contributes to peak depth while open. The conservative estimate counts Luau if expressions as openings, so many separate expressions can exhaust the budget. These conservative guards may reject valid generated code. They run after the normal project loader, which still holds sources in memory. The parser uses one worker with a 64 MiB stack reservation. There is no cache or background process.

## Reproduce the validation

From the repository root, build with `cargo build --release --locked --bin arbiter`. On Linux with Python 3.9+ and a C compiler, run the synthetic workload below. Omit `--before` to measure the new command alone.

```sh
cargo test --locked -p arbiter-cli --test optimize
python3 benches/optimize.py target/release/arbiter --before /path/to/arbiter-main --runs 31
```

The workload contains 2,000 scripts. Twenty contain all eight flagged operations in a Heartbeat callback, twenty use unrelated signals, twenty place the same calls outside frame callbacks and the remaining 1,940 are small data modules. The harness checks counts, stable output, ranking and optionally equality of security scan JSON. Tests separately cover each rule, false positives, malformed input, parser guard boundaries, Git selection and saved XML scripts.

On a shared Linux x86-64 cloud machine with Rust 1.101.0, each sample started a new release process against the same warm filesystem. The harness discarded one warmup per command. For 31 runs on one logical CPU, `optimize` checked 2,000 scripts, parsed 60 candidates and found the expected 160 groups, showing five in 4,327 JSON bytes. Median wall time was 19.38 ms (population SD 11.95 ms, p95 40.80 ms), median CPU 19.22 ms and median peak RSS 4,740 KiB. Both the reference at `5b60499` and this build returned equal security scan JSON and zero security findings. The reference lacked performance analysis. These timings measure CLI analysis on synthetic sources. They establish neither a speedup over the security scan nor a Roblox runtime benefit.

Integration fixtures from [the proposed playtest plugin](https://github.com/userchrispo/arbiter-cli/pull/5) exposed two limitations. Revision `f1dc55d` accumulated block keywords across independent helper functions. Revision `e857c4a` handled the Studio source but still counted sibling functions in a bundled table as one chain. It rejected the larger package on line 648. The revised guard reviewed both fixtures in debug and release, with one candidate parsed and zero groups. Zero matches cannot rule out other costs. These figures measure successful CLI analysis only.

The following are 31 release launches of `arbiter optimize <plugin> --format json` after one warmup on one logical CPU. The hashes identify the measured snapshots during plugin development.

| Fixture | Bytes | SHA-256 prefix | Wall median (population SD) | CPU median | Peak RSS median |
| --- | ---: | --- | ---: | ---: | ---: |
| Studio script | 58,675 | `75a589bffc04` | 19.317 ms (23.519 ms) | 18.969 ms | 13,548 KiB |
| Packaged script | 110,518 | `e22b9148cd70` | 31.575 ms (4.503 ms) | 31.188 ms | 21,996 KiB |

## Roblox references

- [Performance guidance on frame callbacks, connections and replication](https://create.roblox.com/docs/performance-optimization/improve)
- [RunService](https://create.roblox.com/docs/reference/engine/classes/RunService), [Instance.GetDescendants](https://create.roblox.com/docs/reference/engine/classes/Instance#GetDescendants), [WorldRoot](https://create.roblox.com/docs/reference/engine/classes/WorldRoot) and [RemoteEvent](https://create.roblox.com/docs/reference/engine/classes/RemoteEvent)
- [Data store limits](https://create.roblox.com/docs/cloud-services/data-stores/error-codes-and-limits) and [GetAsync cache behavior](https://create.roblox.com/docs/reference/engine/classes/GlobalDataStore#GetAsync)
