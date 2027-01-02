# Arbiter: Static Taint Analysis and Coverage Accounting for Roblox Game Security

11 December 2026

_The Arbiter paper: what Arbiter is, how it works, how it was built, and how it compares with asking an AI agent to review a game. Measurements are from `claude/integration` at 63a9d79, except where a section says it was updated: on 1 January 2027 the rules grew to 37, allow-list gates in front of dispatchers were modelled, and the Tow That Car comparison in Sections 13.3 and 14.1 was rerun on `claude/arbiter-checks-jan`._

## Abstract

Arbiter is an open-source analyzer for Roblox games that finds the server-side bugs exploiters use to duplicate items, mint currency and crash servers, proves surface by surface which parts of a game it actually checked, and then confirms what it found by running the game. It is written in Rust as eight crates plus a Roblox Studio plugin. It reads binary and XML place files, Rojo projects and plain Luau folders; discovers every client-triggerable surface (RemoteEvents, RemoteFunctions, ProximityPrompts, ClickDetectors, Knit services and signals, Blink, Zap and ByteNet packets, and the per-action handlers behind single-remote "intent" dispatchers); and runs 23 rules, thirteen of them computed by handler-scoped AST passes built on the `full_moon` Luau parser. Every surface ends in a Coverage Ledger with an explicit status, so a scan can say "vulnerable", "verified safe", "not checked" or "handler not found" instead of silently reporting nothing. A Luau runtime then runs the game's own server scripts against a mock Roblox server with fake players, and turns findings into confirmed exploits with replay files. A lossless patcher, a game-aware fuzzer and a red-team harness generator turn findings into fixes and live tests.

On the author's own game, Tow That Car (82 source files, about 10,700 lines of Luau, one dispatcher remote carrying 22 registered actions), the version of Arbiter tested on the morning of 11 December 2026 saw one surface, marked it safe, and reported one false positive. By the evening, the same game produces 24 ledger rows, flags both economy bugs that a manual review found (client-reported timing and hit counts that set rewards) and a game-pass grant that the manual review missed, downgrades the false positive to an informational note, and no longer offers a patch that would have broken car loading. `arbiter confirm` then reproduced all three bugs in the running game, each as a replay of one to four steps. The paper describes the design, the rules, how it was built, the measured results, and where a deterministic analyzer beats, and falls short of, simply asking an AI agent to review a game.

It also sets out a threat model and a ranked survey of how Roblox games are exploited in practice. That research found ten gaps in Arbiter, including cases it wrongly marked safe; all ten are now fixed and kept as regression tests, and the runtime the research proposed now exists. Section 15 lists what is still missing.

## 1. Introduction

In a Roblox game the server is the only party that can be trusted, and most serious exploits come from server code that forgets this. Every Roblox client runs on hardware the player controls. Exploit tools let a player read every replicated script, fire any RemoteEvent with any arguments, and change anything their own client simulates. What they cannot do is run code on the server. So the security of a game's economy, inventory and progression rests almost entirely on how the server handles the values a client sends it.

The bugs that follow from this are well known in the Roblox developer community and they repeat across games:

- A shop remote accepts a quantity of `0/0` (NaN). Every comparison with NaN is false, so `if qty <= 0 then return end` lets it through, and the arithmetic that follows corrupts or mints currency.
- A trade or reward handler yields on a DataStore call before it locks the player, so two requests sent together both pass the balance check.
- A pickup remote trusts the client's claim that it touched a chest on the other side of the map.
- A `ProcessReceipt` callback grants a Developer Product twice because it never records `PurchaseId`.
- A free model hides `require(123456789)` or `getfenv` behind string escapes and loads a backdoor into the server.

These are easy to explain and hard to find by eye in a real codebase, because the client value passes through locals, helpers, ModuleScripts, table lookups and other scripts before it reaches the line that matters. A reviewer, human or AI, reads a sample of the code and forms an impression. Nothing tells them which handlers they never opened.

Arbiter was built to close that gap. Its goals are:

1. **Find the known exploit classes deterministically**, at the exact line, with the exact client value named, and with a fix.
2. **Account for every surface.** Each place a client can trigger server code gets a ledger row and a status. "We found nothing" must never be confused with "we did not look".
3. **Work on real project layouts**, including Rojo projects and large place files, fast enough to run on every commit.
4. **Turn findings into action** through patches, CI output (SARIF), fuzzing and red-team harnesses, and an MCP server that lets AI coding agents call it as a tool.

The rest of the paper explains how each goal is met, what was learned by running Arbiter against a real game, and how this approach compares with asking an AI agent to do the same review.

## 2. Background: the Roblox trust boundary

A Roblox experience is a tree of instances (the data model, or DOM). Services such as `ServerScriptService`, `ServerStorage`, `ReplicatedStorage`, `Workspace` and `StarterPlayer` sit at the top. Three kinds of script run Luau, Roblox's typed dialect of Lua 5.1:

| Script kind | Runs on | Typical home |
| --- | --- | --- |
| `Script` | Server (or client, if `RunContext` is `Client`) | `ServerScriptService`, sometimes hidden in `Workspace` models |
| `LocalScript` | The player's client | `StarterPlayerScripts`, `StarterGui` |
| `ModuleScript` | Whoever `require`s it | `ReplicatedStorage` (shared), `ServerStorage` (server only) |

Anything in `ReplicatedStorage` or `Workspace` is copied to every client, so it is public. Code in `ServerScriptService` and `ServerStorage` is not.

Clients talk to the server through a small set of channels. Each one is an **attack surface**, because an exploiter can trigger it with arbitrary arguments:

- `RemoteEvent:FireServer(...)` arrives at `OnServerEvent:Connect(function(player, ...) end)`.
- `RemoteFunction:InvokeServer(...)` arrives at `OnServerInvoke`. The reverse, `InvokeClient`, lets a client hang a server thread forever.
- `UnreliableRemoteEvent`, `BindableEvent` (server to server, but often reached from a remote), `ProximityPrompt.Triggered`, `ClickDetector.MouseClick` and `DragDetector` events.
- Networking libraries that wrap remotes: Knit service `.Client` methods, Flamework networking, ByteNet packets, and the Blink and Zap interface-definition languages, which generate typed remotes from `.blink` and `.zap` files.
- `TeleportData`, which travels through the client between places and can be forged.

The first argument the server receives is always the real `Player`. Everything after it is chosen by the attacker: any type, any value, including NaN, ±infinity, huge strings, invalid UTF-8, nested tables, buffers and Vector3s with NaN components.

Larger games often send all client actions through one remote and a table of handlers. Tow That Car, for example, fires a single `Intent` remote with an action name and a payload, and the server looks the action up in a table filled by calls such as `PlayerService.onIntent("BuyHook", fn)`. Libraries such as BridgeNet and Red use the same idea. This **dispatcher pattern** is good engineering (one rate limiter, one allow-list) but it hides every real handler behind one generic one, which matters a great deal for any tool that reasons about surfaces (Section 5).

### 2.1 Threat model

Arbiter defends against two attackers.

**The exploiting player.** A player runs an exploit tool (an executor) on their own client. Roblox's own security guidance and its engine documentation say what that player can and cannot do:

| The exploiting player can | The exploiting player cannot |
| --- | --- |
| Fire any remote, at any rate, with any arguments, including NaN, ±infinity, invalid UTF-8, deep tables and tables shaped like Instances | Change the first argument the server receives, which is always the real `Player` |
| Read and decompile every LocalScript and every replicated ModuleScript | Read the source of server `Script`s in `ServerScriptService` or `ServerStorage` |
| Move, fling and set the velocity of their character and any part they own, including a vehicle they sit in | Make most property, attribute or ValueObject changes replicate to the server |
| Destroy objects in their own character, and that change replicates | Call server-only APIs such as DataStores directly |
| Fire `ClickDetector` events at any distance, fire a `ProximityPrompt` without the hold and while disabled, and make the server register a `Touched` from anywhere | Skip the server's distance check on `ProximityPrompt.Triggered`, the one check the engine does enforce |
| Fire client purchase signals such as `PromptProductPurchaseFinished`, which the server can receive | Fake a `ProcessReceipt` call, which comes from Roblox's servers |

**The supply chain.** Free models and plugins can carry backdoors: a `require` of a remote module by id, code built from strings and run with `loadstring`, or a fake prompt to enable HTTP requests. These arrive inside place files, which is why Arbiter reads binary and XML places and not only source folders.

Out of scope: Roblox platform bugs, account theft, social engineering, and movement cheats (speed, fly, noclip), which come from client-owned character physics and are the job of Roblox's Server Authority feature.

### 2.2 How games are actually exploited

A research survey done for this paper on 11 December 2026 ranked sixteen exploit classes by real-world damage, how often they appear, and how badly ordinary code review misses them. Its sources were Roblox's Creator Documentation, Developer Forum posts (some by Roblox staff) and press coverage. The top of that ranking, and Arbiter's coverage on `claude/integration` at the end of that day:

| Rank | Class | Real-world evidence | Arbiter today |
| --- | --- | --- | --- |
| 1 | **Save poisoning and rollback dupes:** a value that makes the next save fail, so an item can be traded away and the old save restored | Reported in Adopt Me!, Jailbreak and RoCitizens; confirmed by the Creator Docs | ARB-002 (invalid UTF-8) and ARB-023 (untyped values, NaN and infinity, client-chosen keys); the runtime confirms saves the DataStore rejects |
| 2 | **Trade and transfer atomicity:** a yield, a disconnect or a changed offer between "take from A" and "give to B" | Adopt Me! (2020) and Grow a Garden (2025) disabled trading or gifting over dupes | ARB-003, ARB-014, ARB-018; the runtime races two requests under each order their yields can resume in |
| 3 | **Purchases granted from client-fakeable signals** instead of `ProcessReceipt` | DevForum reports since 2024 with demos; a Roblox staff reply says `ProcessReceipt` is the only safe path | ARB-022; ARB-006 also reads `BindReceiptHandler` and flags `PurchaseGranted` after a failed save; the runtime fires the signals and replays receipts |
| 4 | **Client-triggered instances:** ClickDetector, ProximityPrompt and `Touched` checks the engine does not enforce | Creator Docs; staff replies in 2018 and 2025 | ARB-004 now requires a distance check on clicks, prompt holds, drags and touches that grant value |
| 5 | **Forged numbers and types:** NaN, infinity, negatives, fake Instances | Creator Docs; DevForum 2025 | Strong: ARB-001 now requires a type, NaN, lower and upper or finite bound; ARB-011, ARB-012 |
| 6 | **Client-authoritative outcomes:** payload values, positions of client-owned parts, combat hits | Creator Docs on network ownership and weapon checks | ARB-019 for payload values; the runtime confirms by varying the value and comparing rewards |
| 7 | **Instance and path arguments** destroyed, cloned or granted without an ownership check | Creator Docs, "remote scope" | No dedicated rule; a table posing as an Instance is caught only through ARB-001 |
| 8 | **Privileged actions** (kick, ban, give) without a server identity check | A backdoored copy of a popular admin system, 2022 | None |

The rest of the ranking covers data-load failures that overwrite real data, client-to-client relays and unfiltered text, server resource exhaustion, enforcement that exists only in client scripts, security scripts placed inside the character, backdoors (where ARB-005 and ARB-016 are already good), movement cheats and replicated secrets. Section 15 turns the gaps into work.

The same research measured the Luau facts that the rules depend on, by building the open-source Luau VM (commit 5d0e79e) and running probe scripts. Several are exactly the kind of detail a reader gets wrong:

- Every comparison with NaN is false, so `qty <= 0` lets NaN through.
- `math.floor(math.huge) == math.huge`, so an integer check does not reject infinity.
- `math.min(nan, 10)` is NaN but `math.min(10, nan)` is 10, so whether a clamp removes NaN depends on argument order.
- `tonumber("inf")` and `"inf" * 1` are infinity, and `tonumber("nan")` is NaN.
- Luau string patterns backtrack. A 17-character client pattern passed to `string.find` took 36.9 seconds on a 45-character string, so one remote call can freeze a server, whatever the length cap on the pattern.

### 2.3 Related work

**General static analysis.** Arbiter's design borrows from mature tools for other languages. CodeQL keeps library sources, sinks and sanitizers as data rather than engine code. Infer's Pulse reports only bugs that are reachable from an entry point and keeps the others latent. Slither, for smart contracts, builds an SSA form in which state is re-versioned after every external call, which is the shape of a check-then-act race across a Luau yield. Semgrep, Joern and Pysa contribute ideas about small intermediate languages, default behaviour for unknown calls and confidence labels. None of them parses Luau or knows the Roblox engine.

**Luau tooling.** `luau-analyze` (Roblox's type checker), `luau-lsp` and the Selene linter answer "is this code well-typed and tidy". Run over fifteen exploit probes during the research, `luau-analyze` reported nothing about security. Type annotations exist only at edit time and prove nothing about what a client sends; that gap is where Arbiter works.

**Roblox security scanners.** Three open-source tools appeared in 2026: `luau-shield` (Rust, with about 500 labelled fixture files), `remotelint` (Rust, test vectors per networking library) and `shipshape` (a Studio plugin). All are small and young, and their labels have not been checked. They are the natural tools to benchmark Arbiter against.

**Dynamic analysis.** Invariant fuzzers such as Echidna and Foundry run sequences of calls from several actors and shrink failures to a minimal trace. Controlled schedulers such as CHESS and PCT search the orderings of concurrent requests. SGFuzz finds state machines in code and searches their transitions. These are the models for Arbiter's planned runtime (Section 15.2).

**AI review plus execution.** The PromFuzz study on smart contracts found that an LLM reviewing code alone produced 34 false positives against 21 true findings, while using the LLM to propose invariants and a fuzzer to confirm them produced none, at 93% F1. That matches what Section 14 saw on a game, and it shapes the combined workflow this paper recommends.

**Roblox's own measures.** Roblox's Creator Documentation has security guides on the client-server boundary, security tactics and network ownership, and Server Authority (released in 2026) moves movement and physics checks to the server. Server Authority does not protect remotes, prompts, clicks, tools or `Touched`, so it complements Arbiter rather than replacing it.

## 3. System overview

Arbiter is one pipeline with several front ends. Every command (`scan`, `ledger`, `patch`, `fuzz`, `redteam`, `confirm`) and every MCP tool runs the same static stages, so they always agree. `confirm` adds a dynamic stage that runs the game.

```
Inputs ──────────► ProjectGraph ───────────► Surface discovery
places, models,    instance tree, scripts,   13 adapters, remotes,
Rojo, folders      client/server, cached     dispatch (Intent:Action)
                                                     │
        ┌────────────────────────────────────────────┘
        ▼
AST taint engine ─► Rules ARB-001..023 ────► Coverage Ledger
full_moon parse,    AST rules + heuristics,  one row per surface,
14 value facts      findings with labels     status + reason
                           │                         │
     ┌───────────┬─────────┴───┬─────────────┬───────┴─────┐
     ▼           ▼             ▼             ▼             ▼
  Patcher   Fuzz, red team  Luau runtime  CI output   MCP and plugin
  guard     Studio test     arbiter       SARIF,      for agents
  diffs     harnesses       confirm:      exit codes  and Studio
                            replays,
                            Confirmed
```

**Figure 1.** The Arbiter pipeline. Inputs are loaded into one ProjectGraph; adapters find every place the client can reach the server; the AST engine and rules analyse each handler; the ledger records a status for every surface; the Luau runtime confirms findings by running the game and marks those surfaces Confirmed; five outputs consume the findings and the ledger.

1. **Load** (Section 4). Places, models, Rojo projects, folders and single scripts become one ProjectGraph: the instance tree, every script's source, and whether each script runs on the client or the server. The result is cached, keyed by a hash of the input.
2. **Discover surfaces** (Section 5). Thirteen adapters find remotes, bindables, `_G` handlers and other entry points, and follow dispatch tables so that each action of a shared remote gets its own row.
3. **Analyse** (Sections 6 and 7). The AST taint engine follows each client value through guards, assignments, calls and ModuleScripts, and the rules report where an unchecked value reaches something that matters.
4. **Account** (Section 8). The Coverage Ledger gives every surface a status, so a surface that was not checked can never look safe.
5. **Confirm** (Section 9.4). `arbiter confirm` boots the game's own server scripts in a sandboxed Luau VM, plays it with fake players, and writes each exploit it reproduces as a replay file.
6. **Act** (Sections 9 and 10). The patcher writes guards, the fuzzer and red team build Studio harnesses, SARIF and exit codes gate CI, and the MCP server and Studio plugin put all of it in front of agents and developers.

## 4. Loading the game

Arbiter turns whatever it is given into one `ProjectGraph`: a list of scripts, each with its source, its Roblox instance path, its file on disk (if any) and an execution context (server, client or module). Everything later in the pipeline works on that graph, so a place file and the Rojo project it was built from must produce the same graph. Getting that right took most of a day's work.

| Input | How it is read |
| --- | --- |
| Binary `.rbxl` / `.rbxm` | `rbx_binary` 3.0.1 into an `rbx_dom_weak` tree |
| XML `.rbxlx` / `.rbxmx` | `rbx_xml` 3.0.1. The format is chosen from the file header, not the extension |
| Rojo project (`default.project.json` or any `*.project.json`) | `crates/arbiter-dom/src/rojo.rs` builds the instance tree the way `rojo build` would, then extracts it like a place |
| Plain folder of `.luau` / `.lua` | Context guessed from `.server` / `.client` suffixes and folder names |
| Single script | Loaded as one script |

The Rojo loader follows Rojo's own rules: `.server.luau` is a `Script`, `.client.luau` a `LocalScript`, anything else a `ModuleScript`; `init*.luau` turns its folder into that script; `*.meta.json`, `$properties`, optional `$path` entries, nested project files and `globIgnorePaths` are honoured; `.model.json`, `.rbxm` and `.rbxmx` map models are decoded (in parallel) so scripts and remotes hidden inside them are scanned too. Only mapped paths are loaded, so research folders, test fixtures and tools that sit beside `src/` are no longer mistaken for game code.

Execution context is decided from the tree, not from file names. A ModuleScript under a `LocalScript`, under a `Script` whose `RunContext` is `Client`, or anywhere in `StarterPlayer.StarterPlayerScripts` is client code and is never searched for server surfaces. Before this rule, a scan of the Tow That Car place listed five client-side `ProximityPrompt.Triggered` listeners as server attack surfaces.

Two engineering details matter for real games:

- **Caching.** Every command used to reload and re-parse the whole project, so `scan`, `ledger` and `patch` on a 48 MB place cost about 4 seconds each. `crates/arbiter-dom/src/cache.rs` now keys the pruned DOM of each place or model file by a BLAKE3 hash of its bytes, and the scan report by a hash of the loaded graph, the date (waivers expire) and the `arbiter` executable itself. The first command on that place takes about 3 seconds; the next ones about 0.05 seconds.
- **Configuration.** An optional `arbiter.toml` beside the input lists project sanitizers (`Validate.number`), currencies to conserve, and the bounds used in generated guards (`max_quantity`, `max_string_length`).

## 5. Surface discovery and action dispatch

A surface is any place where a client can make server code run. `crates/arbiter-adapters` finds them in 13 forms: raw `RemoteEvent`, `RemoteFunction` and `UnreliableRemoteEvent`; `ProximityPrompt`, `ClickDetector` and `DragDetector`; Blink `.blink` and Zap `.zap` interface files; ByteNet and ByteNet Max packets; Knit service `.Client` methods; Flamework networking; and `TeleportData`. Each surface records where it came from (a handler connection in server code, a definition such as an IDL entry or a remote instance, or a place instance), because that decides how the ledger judges it.

Surfaces are named by the remote instance, not by the local variable that holds it. `local intent = Net.remote("Intent")`, `WaitForChild("Intent")`, `Remotes.Intent` and `Remotes["Intent"]` all give `Intent`. Remotes that a game declares in a contracts table and creates in a loop (`ClientToServer = { Intent = "RemoteEvent" }`) are listed as definitions when the table's name says the client sends on it. This matters because the first Tow That Car run named its only surface `intent` (the local), which also made the generated fuzzer look for a remote that did not exist.

### 5.1 Following dispatchers

The most important change of the day was teaching Arbiter to see through action dispatchers. A handler is a **dispatcher** when it looks up a function in a table using a client value and calls it:

```lua
-- server: PlayerService.luau (simplified)
local intentHandlers = {}
function PlayerService.onIntent(name, fn) intentHandlers[name] = fn end

Intent.OnServerEvent:Connect(function(player, action, payload)
    local fn = intentHandlers[action]
    if fn then fn(player, payload) end
end)

-- server: PullService.luau
PlayerService.onIntent("CommitTiming", function(player, payload) ... end)
```

Arbiter runs a pre-pass over all server and module scripts to find **registrars**, functions that store one of their parameters into a table (`onIntent` above). Every call to a registrar, in any script, becomes a handler of its own, analyzed with the payload as its client parameter. Fields set directly in the same script (`handlers.Buy = function ...`, `{ Buy = fn }`) count too, and so do `handlers[action](...)`, `task.spawn` and `pcall` forms. Each action gets its own ledger row, named `<Remote>:<Action>` (for example `Intent:SellCar`) and placed at its registration.

If a dispatcher's table cannot be resolved, the dispatcher is no longer marked safe. It gets the status `DispatcherUnresolved`, which fails `ledger --strict`, because the code that really handles the input was never checked (Section 8).

On Tow That Car this turned one surface into 24 rows: the `Intent` definition, the dispatcher itself and 22 registered actions.

## 6. The AST taint engine

The engine answers one question per handler: can a value the client chose reach a dangerous operation without being checked on the way? It is implemented in `crates/arbiter-taint/src/ast_taint.rs` (about 4,600 lines) on top of the `full_moon` 3.0 parser with its Roblox (Luau) feature enabled.

### 6.1 Facts about a value

For every client parameter of a handler, the engine walks the handler body in source order and keeps a set of facts that hold on the current path. The facts are a 14-bit set:

| Fact | Proven by, for example |
| --- | --- |
| `TYPE_NUM`, `TYPE_STR`, `TYPE_VEC`, `TYPE_BOOL` | `typeof(x) ~= "number" then return`; `x == true` |
| `NAN` (NaN ruled out) | `x ~= x then return`, or a comparison whose false branch excludes NaN |
| `INF` | `x == math.huge`, `x % 1 == 0`, `math.isfinite(x)`, or finite lower and upper bounds |
| `LOWER`, `UPPER` | `x <= 0 then return`, `x > MAX then return` |
| `INT` | `math.floor(x) ~= x then return` |
| `UTF8`, `LEN` | `utf8.len(s)`, `#s > N` |
| `BUFLEN` | `buffer.len(b)` |
| `ESCAPED` | `s:gsub("%p", "%%%0")`, so the text cannot act as a pattern |
| `KNOWN` | `Catalog[x]` or `table.find(LIST, x)` is truthy, so the value is one of a fixed set of keys |

When the value reaches a sink, the missing facts become the finding's `remaining_taint` labels, such as `MAY_BE_NAN`, `MAY_BE_INF`, `MAY_BE_NEGATIVE`, `MAY_BE_FRACTIONAL`, `INVALID_UTF8`, `UNBOUNDED_LEN`, `UNESCAPED_PATTERN`, `UNBOUNDED_SIZE`, `UNBOUNDED_DEPTH`, `UNTRUSTED_TYPE`, `UNTRUSTED_KEY` or `UNBOUNDED_KEYS`. Sinks include currency and inventory arithmetic, `leaderstats.<Currency>.Value` writes, `SetAttribute("Cash", ...)`, DataStore and ProfileStore writes and anything stored under a `.Data` field, `buffer.read*` calls, `PivotTo` / `MoveTo` / `CFrame` assignments, the pattern argument of `string.find`, `match`, `gmatch` and `gsub`, and the size of `string.rep`, `table.create`, `buffer.create` and numeric `for` loops.

### 6.2 What makes it precise

The hard part of this kind of analysis is not finding a path from input to sink. It is not reporting paths that are actually guarded. The engine handles the cases that real Roblox code relies on:

- **IEEE comparison semantics.** `if qty <= 0 then return end` proves a lower bound but does not exclude NaN, because `NaN <= 0` is false and execution continues. `if qty > 0 then ... end` does exclude NaN inside the branch. Many tools and many reviewers get this wrong.
- **Handler-scoped guards.** A check in one handler never covers another, even in the same file.
- **Derived values.** With `local cost = item.Price * qty`, a check that rejects a NaN `cost` also rejects a NaN `qty`, because `*`, `+`, `-`, `math.floor` and friends preserve NaN and infinity. A comparison between two values (`coins < cost`) constrains both.
- **Validators.** Local validators (`if not isValidQty(qty) then return end`), validators exported by a required module, and configured `sanitizers` count for the values they are called with.
- **Server lookups.** `Catalog[itemId]` is server data even though the key came from the client.
- **Calls and modules.** Calls into same-script functions are followed up to 3 levels deep. `require` targets are resolved from instance paths (`game:GetService("ServerStorage").Modules.Shop`, `WaitForChild`, `script.Parent`), up to 16 modules and 3 require hops per script. Same-named Rojo modules are told apart by their folders.
- **Across scripts.** `Event:Fire(...)` is followed into the BindableEvent's `.Event:Connect` listener, `Fn:Invoke(...)` into `.OnInvoke`, and `_G.Name(...)` / `shared.Name(...)` into the one server script that defines it.
- **Dispatchers.** Each registered action becomes a handler (Section 5.1).

Each handler has a budget of 50,000 statements. A handler that exceeds it, a script that does not parse, or a callback that cannot be resolved falls back to the older line heuristics, and the finding is then marked `ast_verified: false` so nobody mistakes a pattern match for a proof.

### 6.3 Structural and outcome rules

Two smaller passes reuse the same handler model. `ast_rules.rs` walks each handler, and the same-script functions it calls, for structure: whether a reward handler yields before it takes a lock (ARB-003), whether a pickup handler or a reward on a click, prompt hold, drag or touch checks distance (ARB-004), whether a receipt handler reads `PurchaseId` and saves before it returns `PurchaseGranted` (ARB-006), whether each DataStore write sits inside `pcall` (ARB-015), and whether a purchase-finished signal grants anything without proof of purchase (ARB-022). `ast_outcome.rs` tracks values with outcome-like names (timing, cursor, hits, score, accuracy, combo, luck, multiplier) into reward calls, currency fields and luck rolls for ARB-019. `asset_provenance.rs` traces every value an `InsertService:LoadAsset` id can take, for ARB-005 (Section 7.2).

### 6.4 The parse guard

Arbiter scans untrusted free models, so a hostile script must not be able to crash it. `full_moon` is a recursive-descent parser: measured on an 8 MB stack, a release build overflows at about 436 nested `if` blocks, which kills the process. `parse_guard.rs` estimates nesting with a cheap lexical pass and refuses anything deeper than 1,000 levels (Roblox's own parser rejects such code, so nothing that can run in a game is lost). Anything deeper than 8 levels is parsed on a dedicated thread with a 256 MB virtual stack, and the AST is dropped on that same thread.

## 7. Rule catalogue

Arbiter ships 37 rules. Twenty-six are decided by the AST passes in Section 6, one by a provenance tracer, one by a project-wide pass, and nine by line-level heuristics that look for specific API patterns. The table lists every rule, its default severity and how it is decided. ARB-020 to ARB-023 were added on the evening of 11 December from the research in Section 2.2, and ARB-001, ARB-004 and ARB-006 were widened at the same time (Section 7.3). ARB-024 to ARB-028 were added on 23 December from a second line of work, ported onto the AST engine, together with wider ARB-005 and ARB-010 checks. ARB-029, ARB-030 and the `OnServerInvoke` half of ARB-026 build checks the 11 December research proposed (appendix A F24 and F57, appendix B H2). ARB-031 to ARB-037 were added on 1 January 2027: two catch the Tow That Car issues only the AI reviews had found (Section 13.3), and five build the remaining research candidates.

| Rule | What it catches | Severity | Decided by |
| --- | --- | --- | --- |
| ARB-001 | A numeric client argument reaches currency or inventory arithmetic without a type check, a NaN check, a lower bound, and an upper bound or a finiteness check | Critical | AST taint |
| ARB-002 | A client string reaches a DataStore or ProfileStore write without `utf8.len` validation (invalid UTF-8 makes the save fail and enables rollback duplication) | Critical | AST taint |
| ARB-003 | A trade, claim or reward handler yields (`task.wait`, DataStore call) before taking a per-player lock | Critical | AST structure |
| ARB-004 | A pickup, chest or collect handler with no server distance check, or a ClickDetector click, prompt hold, DragDetector event or `Touched` that grants value without one. Medium advisory variant for sell, buy and claim handlers tied to a stall, NPC or pad | High / Medium | AST structure |
| ARB-005 | Obfuscated loaders (`getfenv`, `loadstring`, byte-escaped or reversed names, bare `getfenv` references), `require(<asset id>)` also through a local, `InsertService:LoadAsset` with ids that are not the game's own constants, and a client value reaching `require`, `loadstring` or `GetObjects` | Critical (Info for constant ids) | Heuristic + provenance tracer + AST taint |
| ARB-006 | A `ProcessReceipt` or `BindReceiptHandler` callback that never reads `PurchaseId`, or that returns `PurchaseGranted` after a failed or unchecked save | Critical | AST structure |
| ARB-007 | The server calls `RemoteFunction:InvokeClient`, which a modified client can make hang forever | High | Heuristic |
| ARB-008 | The server trusts `GetJoinData().TeleportData` for items, currency or permissions | High | Heuristic |
| ARB-009 | `SetNetworkOwner` inside a remote handler with no distance or ownership check | High | Heuristic |
| ARB-010 | A webhook URL, Open Cloud key or token stored in `ReplicatedStorage`, or a `.ROBLOSECURITY` cookie in any script; the secret is redacted from the report | Critical | Heuristic |
| ARB-011 | A client-supplied `buffer` is read without `typeof` and `buffer.len` checks | High | AST taint |
| ARB-012 | A client Vector3 or CFrame reaches `PivotTo`, `MoveTo` or `CFrame` without finite-component checks | High | AST taint |
| ARB-013 | Non-atomic `SharedTable` read-modify-write inside a desynchronized Parallel Luau Actor | High | Heuristic |
| ARB-014 | A cross-server transfer that uses MemoryStore `GetAsync` + `SetAsync` instead of `UpdateAsync` | Critical | Heuristic |
| ARB-015 | A DataStore key built from client strings, or a DataStore write outside `pcall` (one finding per write) | High | AST structure |
| ARB-016 | An active server script hidden inside a `Workspace` model, the usual free-model backdoor spot | High | Heuristic |
| ARB-017 | Rewards based on client-replicated `Humanoid` properties (`WalkSpeed`, `JumpPower`) | Medium | Heuristic |
| ARB-018 | State mutated across a yield without a lock and a post-yield liveness check (`Profile:IsActive()`, `player.Parent`) | Critical | Heuristic |
| ARB-019 | A client-reported outcome (timing cursor, hits, score, accuracy) picks a reward tier, multiplier or roll, even when clamped | Medium | AST outcome |
| ARB-020 | Client text used as the pattern of `string.find`, `match`, `gmatch` or `gsub`, which can backtrack for tens of seconds | High | AST taint |
| ARB-021 | A client number sizes `string.rep`, `table.create`, `buffer.create` or a `for` loop with no upper bound, or a client table is walked by a recursive function with no depth limit | Medium | AST taint |
| ARB-022 | A grant inside `PromptProductPurchaseFinished` or `PromptPurchaseFinished`, which do not prove a purchase; a game-pass grant in `PromptGamePassPurchaseFinished` with no `UserOwnsGamePassAsync` check is reported as High | Critical / High | AST structure |
| ARB-023 | A client value saved without a type check, a client number saved without NaN and infinity checks, or a client-chosen key under saved data that is not looked up in a server table | High | AST taint |
| ARB-024 | A client value sets the amount of `TakeDamage` or a `Health` write (even clamped), or a client-chosen Humanoid takes damage with no server hit check | High | AST taint |
| ARB-025 | The server destroys, kicks, reparents or edits a client-chosen Instance with no location or permission check | High | AST taint |
| ARB-026 | `ProcessReceipt` assigned in more than one server script, or one RemoteFunction's `OnServerInvoke` assigned more than once, so only the last callback runs | High | Project-wide |
| ARB-027 | A client value rebroadcast with `FireAllClients` with no type check | Medium (Advisory) | AST taint |
| ARB-028 | A client value picks a DataStore or MemoryStore key that is not tied to the sender's `UserId` or a server list | High | AST taint |
| ARB-029 | Client text shown to other players (`FireAllClients`, `MessagingService`, `.Text`) without `TextService:FilterStringAsync`; Roblox removes experiences with unfiltered text | High | AST taint |
| ARB-030 | A client value sets the URL of a server `HttpService` request | High | AST taint |
| ARB-031 | A check (`blockReason`, `canBuy`) gates `PromptProductPurchase` but the `ProcessReceipt` path never runs it, so a second prompt buys past a limit | Medium | AST structure |
| ARB-032 | A completion message (`CinematicDone`, `RaceFinished`) ends a timed step with no clock read on the server | Medium | AST structure |
| ARB-033 | A pcall'd DataStore load falls back to default data on failure, in a script that saves, so an outage overwrites real data | High | AST structure |
| ARB-034 | `TextService:FilterStringAsync` or a filter-result getter outside `pcall` | Medium | AST structure |
| ARB-035 | `HttpService:JSONDecode` of client text outside `pcall` after the handler has changed state | Medium | AST structure |
| ARB-036 | An HTTP request on every remote call with no cooldown or budget | Medium | AST structure |
| ARB-037 | `ShouldDeliverCallback` decides on `TextChatMessage.Metadata`, which the sender's client sets | Medium | AST structure |

Every finding carries a confidence (`HighStatic` or `Advisory`), an `ast_verified` flag, the client value it is about (`target_param`, such as `qty` or `payload.hits`), its `remaining_taint` labels and a fix hint. Inline waivers (`-- arbiter-ignore ARB-007: reason expires=2027-06-01`) silence a finding on their own line or the next one until the date passes.

### 7.1 ARB-019: the rule a real game needed

ARB-019 exists because of Tow That Car. Both real economy bugs a manual review found there follow the same shape: the client reports how well it did, and the server turns that report into a reward. The server even clamps it, which is why it looks safe:

```lua
-- PullService.grabResult (Tow That Car)
local raw = payload.hits
local hits = if type(raw) == "number" and raw == raw
    then math.clamp(math.floor(raw), 0, entry.maxHits)
    else 0
if os.clock() - entry.startedAt < entry.minGrabSec * 0.8 then hits = 0 end
rollFor(player, entry, hits)   -- more hits, more luck
```

Type, NaN and range are all checked, so ARB-001 is right to stay quiet. The bug is that an exploiter can always send `maxHits`, so every pull gets the full luck bonus. ARB-019 flags any client value with an outcome-like name that flows, through locals, clamps, helpers, `task.spawn` or an `if` that tests it, into a reward call, a currency or luck field or `SetAttribute`. Clamping does not help, so the fix hint is to recompute the result on the server from server timestamps, server hit detection or a server-seeded roll. The rule is AST-only and has no automatic patch, because the right fix depends on game design.

### 7.2 ARB-005 precision

The first Tow That Car run reported `return InsertService:LoadAsset(assetId)` in `CarPack` as a Critical backdoor. The ids come from the game's own frozen `AssetIds.Cars` table, so this was a false positive, and the suggested quarantine patch would have commented out the return and broken every car spawn. The provenance tracer now follows the id through locals, loops, parameters at every call site (including calls from other scripts into a ModuleScript), `require`d return values and table fields. If every value is a literal in the game's own scripts, or a field of a table that is frozen or never written, the finding is `Info`: it never marks a surface vulnerable, never fails CI and never gets a patch. A client-chosen key into such a table still only picks one of the game's ids, so it counts as safe too. Ids that come from a remote's arguments stay Critical with the label `CLIENT_ASSET_ID`, and so does anything under `Workspace` or next to an obfuscated loader.

### 7.3 What the research changed

The research in Section 2.2 ran Arbiter against fifteen small probe scripts, each a real exploit, and found ten places where Arbiter was wrong. In most of them the ledger said `VerifiedSafe`. Each probe is now a fixture in `crates/arbiter-taint/tests/fixtures/research`, checked by `tests/research_probes.rs`, and each one is now reported:

- **ARB-001 asks for more.** A type check and a NaN check used to clear an economy sink, so `qty = -1e6` turned `Coins -= 10 * qty` into a gift of ten million coins. The rule now needs a lower bound and either an upper bound or proof that the value is finite, because `math.floor(qty) == qty` lets `math.huge` through. It knows that `math.min(nan, 10)` is NaN while `math.max(math.min(qty, 99), 1)` is not, and that a client-chosen bound to `math.random` is a client-chosen payout.
- **ARB-004 stopped trusting the engine where the engine does not check.** Clicks, prompt holds, drags and touches can be fired from anywhere by an exploiting client; only `ProximityPrompt.Triggered` gets a server distance check (Creator Docs, "Client-triggered instances").
- **ARB-006 reads Roblox's newer receipt API** (`BindReceiptHandler`) and flags a receipt that is closed after its save failed, so the player pays and loses the item on rejoin.
- **Validators are credited for what they check.** `t.number` and Red Blox's `Guard.Number` reject NaN but pass infinity; `t.integer` does not. A project sanitizer now counts only for the value it is called with, not for anything in the same script.
- **Inputs.** Rojo's `.local`, `.legacy` and `.plugin` suffixes and `emitLegacyScripts` are honoured, and Knit `RemoteSignal` listeners are surfaces.
- **Four new rules** cover the rest: ARB-020 (a 17-character client pattern froze `string.find` for 36.9 seconds), ARB-021, ARB-022 and ARB-023.

The same probes kept the old successes: on the demo place and on Tow That Car, nothing that was found before was lost, and the false positive on `math.max(math.min(qty, 99), 1)` is gone.

## 8. The Coverage Ledger

The ledger is what separates Arbiter from a list of warnings. A scanner that prints no findings could mean the game is safe, or it could mean the scanner never reached the code that matters. The ledger makes that difference visible: every client-triggerable surface gets exactly one row and one status.

| Status | Meaning |
| --- | --- |
| `Confirmed` | `arbiter confirm` reproduced an exploit through this surface in the running game; the row names the replay file that shows it again |
| `Vulnerable` | An unwaived finding lies inside this surface's handler code |
| `DispatcherUnresolved` | The handler forwards client input to a function looked up in a table, and the table's entries were not found, so the real handlers were not checked |
| `Waived` | Every finding inside the handler is waived |
| `VerifiedSafe` | A handler was found and analyzed, and nothing was reported inside it |
| `NoHandlerFound` | The remote, prompt, IDL event or packet exists, but no server handler was found, so nothing about it was verified |

Findings are attributed to the handler whose lines contain them, not to every surface in the same file. Definitions (an IDL entry, a remote instance in a place) take the status of the handler with the same name. Findings in a handler script that sit outside every handler are counted as `unattributed_findings`. `Info` findings count toward nothing.

`all_resolved` is true only when there are zero vulnerable surfaces, zero unresolved dispatchers, zero confirmed exploits and zero unattributed findings. Two flags turn this into a CI gate: `ledger --strict` fails when `all_resolved` is false, and `ledger --require-handlers` fails on any `NoHandlerFound` row. `Confirmed` comes only from a run of `arbiter confirm`, which writes the updated ledger beside its replays (Section 9.4). A purchase signal such as `PromptGamePassPurchaseFinished` is not a ledger surface in the static scan, so on Tow That Car the ARB-022 finding is counted as unattributed; when the runtime confirms it, the ledger gains a row for the signal.

The ledger is also where the day's most important bug showed up. On the morning run, Tow That Car's single dispatcher was marked `VerifiedSafe`, so `--strict` passed while none of the 22 real handlers had been read. That is worse than no tool at all, because it gives false confidence. The fix had two parts: follow dispatchers (Section 5.1), and when one cannot be followed, say so with `DispatcherUnresolved` instead of calling it safe. The research found the same failure in a quieter form: `VerifiedSafe` rows on handlers that a probe could exploit (Section 7.3). `VerifiedSafe` still means "every rule ran and none fired", not "proven safe", which is why the runtime and its `Confirmed` status exist.

One open design point: Advisory findings (such as the economy variant of ARB-004) still mark a surface `Vulnerable`. A separate branch, `claude/outcome-proximity-rules`, adds a `NeedsReview` status for surfaces whose only findings are advisory; it has not been merged yet.

## 9. From finding to fix: patcher, fuzzer and red team

### 9.1 The patcher

`crates/arbiter-patcher` (about 1,000 lines) turns findings into unified diffs. Its design rules come from the fact that it edits a developer's own source:

- **Lossless.** Line endings (LF or CRLF) and every untouched byte are preserved, so a patch never shows up as a whole-file rewrite.
- **Verified.** Every patched script is re-parsed with `full_moon`. A patch whose output does not parse is never offered. Each patch is labelled with where its findings came from and whether its output parses, for example `[findings: AST-confirmed, patched Luau parses: yes]`.
- **Merged per script.** Several findings in one script become one patch (for example ARB-002 plus ARB-015 on the demo's `RenamePet`).
- **Safe writes.** `patch --apply` writes atomically and checks that the file has not changed since the scan.
- **Review-only when risky.** A quarantine patch that comments out a line is never auto-applied when that line returns a value or assigns a name used later. This rule exists because of the `CarPack` false positive (Section 7.2).

On the demo place, the ARB-001 patch inserts one guard before the existing check:

```diff
 BuyItem.OnServerEvent:Connect(function(player, itemId, qty)
     local item = Catalog[itemId]
+    if typeof(qty) ~= "number" or qty ~= qty or qty <= 0 or qty == math.huge or math.floor(qty) ~= qty then return end
     if not item or qty <= 0 then return end
```

Bounds come from `arbiter.toml` (`max_quantity`, `max_string_length`). ARB-019, ARB-020 to ARB-037 and the economy variant of ARB-004 get no automatic patch, because their fix is a design decision or depends on the game's own data.

### 9.2 The fuzzer

Static analysis can say a path exists; a live test shows what it does. `arbiter fuzz` writes a Luau harness that runs in a Studio playtest (as a LocalScript, firing remotes the way an exploiter would) or server-side through Open Cloud. It fires each surface with hostile values (NaN, ±`math.huge`, negative and fractional numbers, 64 KB strings, invalid UTF-8, NaN Vector3s, wrong types) and snapshots the economy before and after each send, flagging any stat that turns NaN or infinite, or grows when it should not.

The first version tested nothing on Tow That Car: it looked for a remote called `intent`, fired a made-up action that the game's allow-list dropped, and watched `leaderstats` while the game keeps money in player attributes. `game_model.rs` now derives, from the game's own source, the real instance name and folder of each remote, the action strings a dispatcher accepts, the shape of each payload (scalar kind, table fields, values the server sent that must be echoed back) and which player attributes hold economy values. For Tow That Car the harness now targets `TowNet.Intent` with 22 real actions, shapes `GrabResult` as `{ seq = <echoed>, hits = <number> }`, and watches `Cash`, `Gems`, `FuelPower` and four multiplier attributes.

### 9.3 The red-team engine

`arbiter redteam` (`redteam.rs`, about 1,700 lines) builds attack scenarios from the ledger and, optionally, from a trace of a real playtest recorded by the Studio plugin. It works in three modes: an autonomous Phase-1 explorer harness that plays the game and records a trace; a Phase-2 attack harness that replays and mutates traced calls toward goals (`dupe`, `currency`, `bypass`, `dos`), including multi-step sequences and type-confusion payloads; and a two-client collusion harness for trade-style exploits on a Local Server. Results come back as `Verified`, `HighRiskCandidate`, `Blocked` or `Unproven`, and verified exploits can be exported as CI regression tests. Without a trace, on Tow That Car it produces 23 scenarios, 8 of them high-risk candidates linked to ARB-019 and ARB-004.

The harnesses guard their own output: each install gets a fresh nonce, and only log lines carrying it are forwarded, so other scripts cannot inject fake results.

### 9.4 The Luau runtime and `arbiter confirm`

A static finding says that a handler may be exploitable. `arbiter confirm` checks by running the game. It is the `arbiter-runtime` crate, merged into `claude/integration` on 11 December, and it works in five steps:

1. **Load once.** `Program::load` reads the place or Rojo project with the full DOM (every instance and property, not only scripts) and compiles every script.
2. **Boot a world.** Each world is a fresh sandboxed Luau VM, embedded through `mlua` with the Luau backend, running Arbiter's own mock of the Roblox server. The mock is written in Luau (`crates/arbiter-runtime/src/luau/`, about 4,900 lines) and covers instances and the data model, remotes with Roblox's argument rules, ProximityPrompts and ClickDetectors, a virtual-time scheduler (`task`, `wait`, `Heartbeat`), in-memory DataStores with Roblox's limits on keys, sizes and stored values, MemoryStore, MarketplaceService with receipts and game passes, and the smaller services most games call while they start. Property metadata comes from `rbx_reflection_database`. A Tow That Car world starts in about 0.6 seconds.
3. **Play it.** Two or three fake players join and do what an exploiter would: fire every remote and dispatcher action the game model knows, with hostile values (NaN, infinities, negatives, huge numbers, wrong types, invalid UTF-8) and with values the server sent that must be echoed back; walk to parts the scripts name and trigger prompts; wait; rejoin. After every step the economy is checked: no NaN or infinite currency, no negative balance, nothing past 2^53, no save the DataStore would reject.
4. **Probe.** Differential checks on actions that worked: does a number the client picks decide the reward (ARB-019)? does a negative amount pay out (ARB-001)? does a purchase signal grant without a receipt or an ownership check, or grant twice (ARB-022)? does one receipt grant twice (ARB-006)? do two requests sent together get more than the same two in a row, under each order their yields can resume in (ARB-018)? Surfaces that the static scan flagged get three times the time.
5. **Shrink and replay.** Each failure is cut down by delta debugging to the shortest sequence that still reproduces it in a fresh world, and written as `RT-NNN.json`: the steps, what changed against a fair run, and the rule it confirms. The ledger row for that surface becomes `Confirmed`. `arbiter confirm <game> --replay RT-001.json` runs it again and exits 1 while the exploit still works, so a fix can be checked, and `--fail-on-confirmed` gates CI.

Everything is deterministic for a seed: random numbers, latencies and scripted engine choices all come from it, so the same seed on the same game gives the same result. Six small Rojo games in `crates/arbiter-runtime/tests/fixtures` (a shop that pays on a negative quantity, a sell that double-pays under a race, a client-reported score that the static rules call safe, a receipt replay, a grant on a purchase-finished signal, and a safe shop that must confirm nothing) keep it honest.

The mock is not Roblox. Physics, rendering and client scripts are not run, a few engine members (on Tow That Car, `Workspace.Raycast` and `Player.ReplicationFocus`) return defaults, `InsertService:LoadAsset` is refused, and the DataStore can fail calls on demand but the fuzzer does not use that yet. A replay that reproduces is strong evidence; a surface the runtime did not confirm is not proven safe, and its static status still applies.

## 10. Interfaces

### 10.1 The CLI

One binary, `arbiter`, built with `clap`, exposes everything:

| Command | Purpose |
| --- | --- |
| `scan <path>` | Findings in human, JSON or SARIF 2.1.0 form. `--diff <ref>` limits them to files changed since a git ref; `--fail-on-critical` makes CI fail |
| `ledger <path>` | The Coverage Ledger. `--json`, `--strict`, `--require-handlers` |
| `patch <path>` | Preview patches; `--apply` writes the safe ones |
| `confirm <path>` | Run the game's server scripts with fake players and confirm exploits as replay files. `--budget`, `--seed`, `--players`, `--replay <file>`, `--json`, `--fail-on-confirmed` |
| `fuzz <path>` | Write a fuzzer harness (`--mode studio` or `open-cloud`) |
| `analyze <path>` | Scan, patches and fuzzer in one JSON document |
| `redteam <path>` | Red-team scenarios, harnesses and field report |
| `rules` | List the rules |
| `mcp` | Run the MCP server on stdio |
| `init-demo` | Write an intentionally vulnerable demo place |

Exit codes are part of the contract: 0 for success, 1 for a policy failure, 2 for a usage, I/O or git error. A mistyped `--diff` ref exits 2 with a plain message instead of silently scanning nothing. SARIF output uses relative URIs and `security-severity` scores so it loads directly into GitHub code scanning.

### 10.2 The MCP server

`arbiter mcp` speaks JSON-RPC 2.0 over stdio using the Model Context Protocol, so an AI coding agent (Claude Code, Cursor, Devin) can call Arbiter as a tool. It negotiates the protocol version, supports batches and offers 10 tools: `scan_place`, `list_rules`, `generate_patch`, `apply_patch`, `generate_fuzz_harness`, `check_ledger`, `get_security_guide`, `redteam_plan`, `redteam_explorer_harness` and `redteam_verify_poc`. Every tool carries MCP annotations; all are read-only except `apply_patch`. Paths under system directories are refused, and `ARBITER_MCP_ROOT` confines every tool to one directory tree. Section 14 explains why this pairing, an agent that calls a deterministic analyzer, is the intended way to use Arbiter with AI.

### 10.3 The Studio plugin and its protocol

`studio-plugin/ArbiterPlugin.server.luau` (about 740 lines) runs inside Roblox Studio. It is deliberately small and auditable, and it talks only to `http://127.0.0.1:49122`, a local host app, using a bearer token the user pastes in to pair. The wire protocol is written down in `studio-plugin/PROTOCOL.md`:

| Endpoint | Direction | Purpose |
| --- | --- | --- |
| `GET /api/studio/next-command` | host to plugin | Next queued command |
| `POST /api/studio/ack` | plugin to host | Result of a command |
| `POST /api/studio/trace` | plugin to host | A recorded playtest trace (up to 250 events) |
| `POST /api/studio/redteam-result` | plugin to host | Results printed by a red-team harness |

The main command, `apply_patch`, carries the patched source and the `original_source` the patch was computed from. The plugin patches only the script whose current editor source matches `original_source`, checks again inside `ScriptEditorService:UpdateSourceAsync` so an edit made during the apply cancels it, and records the change with `ChangeHistoryService` so Ctrl+Z undoes it. Same-named sibling scripts are never patched by mistake. The plugin only polls in edit mode while its widget is open.

The plugin is checked three ways in CI, all merged into `claude/integration` on 11 December. `luau-analyze` 0.749 type-checks it in strict mode with both type solvers against a small shim of the Roblox APIs it uses. `luau-lsp` 1.70.1 checks it against Roblox's own API definitions at plugin security level, with the binary and the definitions file pinned by SHA-256, and fails on any warning such as a deprecated API; that check found and fixed real type errors in the plugin. And 24 tests load it into a mock of Studio and check the patch bridge, acks and harness nonces against `PROTOCOL.md`, including refusing a patch without an undo recording. For real Studio, `studio-plugin/STUDIO-CHECKLIST.md` is a manual check that drives the plugin through `studio-plugin/tools/dev-host.py`, a small stand-in for the desktop app; it has not been run in Studio for this paper.

## 11. Implementation and how it was built

### 11.1 Technology

Arbiter is a Rust 2021 workspace of eight crates, about 29,000 lines of Rust on the integration branch counting tests (fixture projects excluded), plus the Luau mock of the Roblox server inside the runtime (about 4,900 lines) and the 740-line Luau plugin.

| Crate | Lines of Rust (approx.) | Role | Key dependencies |
| --- | --- | --- | --- |
| `arbiter-dom` | 2,300 | Load places, Rojo projects, folders, and the full DOM for the runtime; cache | `rbx_binary`, `rbx_xml`, `rbx_dom_weak`, `walkdir`, `blake3` |
| `arbiter-adapters` | 860 | Surface discovery |  |
| `arbiter-taint` | 12,800 | Rules, AST engine, ledger, waivers, SARIF, parse guard | `full_moon` 3.0 (`roblox` feature), `bitflags` |
| `arbiter-patcher` | 1,170 | Lossless, verified patches | `similar` (diffs) |
| `arbiter-fuzzer` | 5,300 | Game model, fuzz and red-team harnesses |  |
| `arbiter-runtime` | 5,000 (and 4,900 of Luau) | Mock Roblox server, sequence fuzzer, shrinking, replays | `mlua` 0.12 (Luau, vendored), `rbx_reflection_database` |
| `arbiter-mcp` | 600 | MCP server over stdio | `serde_json` |
| `arbiter-cli` | 1,200 | The `arbiter` binary, including `confirm` | `clap` 4 |

The choices follow from the problem:

- **Rust** gives a single fast binary with no runtime to install, and memory safety while parsing hostile input from free models.
- **The rbx-dom crates** (`rbx_binary`, `rbx_xml`, `rbx_dom_weak`, and `rbx_reflection_database` for property types) are the same libraries Rojo uses, so Arbiter reads places exactly as the community's own tooling does.
- **`full_moon`** is a lossless Luau parser: it keeps every token and every byte of whitespace and comments. That makes it suitable both for analysis and for patches that change nothing except the inserted guard.
- **`mlua` with the Luau backend** embeds the real Luau VM, so the runtime runs a game's scripts with Roblox's own language semantics. The research had proposed Lune's Roblox crates for the engine types; the runtime instead carries its own mock of the server in Luau, which can model replication, receipts and DataStore limits the way an exploit needs, and keeps every world sandboxed and deterministic.
- **`luau-analyze` and `luau-lsp`** check the Studio plugin in CI: Roblox's own type checker in strict mode, and `luau-lsp` with the official Roblox API definitions, both pinned by checksum (Section 10.3).
- **SARIF 2.1.0** and **MCP** are the standard formats for code-scanning results and for tools that AI agents call, so Arbiter plugs into GitHub and into agents without glue code.

Every change is checked the same way, locally and in CI on Linux, Windows and macOS: `cargo fmt --check`, `cargo clippy -D warnings`, the full test suite, the plugin checks, and a smoke test that builds the demo place, scans it to SARIF and requires `--fail-on-critical` to exit 1. CI also runs on every push to a `claude/` branch, so a helper's branch is checked before it is merged.

### 11.2 How it was built

Arbiter's first public release (27 November 2026) had 18 rules, the ledger, the patcher, the fuzzer, the MCP server and the plugin, with ARB-001 and its siblings decided by line patterns. A day of hardening and two red-team slices followed on 28 November.

The work described in this paper happened on 11 December 2026, in 77 commits on the path to `claude/integration` (109 files changed, about 32,000 lines added, counting tests and fixtures). It was done by several Claude sessions working in parallel, each owning one slice on its own branch, stacked so that each built on the last, with one integration branch merging them. In the evening four research sessions surveyed exploits, engine facts, analysis architecture and tooling; their reports drove the rule fixes and the runtime. No pull requests were opened, at the owner's request, since they are the only contributor. Two principles shaped it:

1. **Test on a real game, not only on fixtures.** Midway through the day the current build was run on Tow That Car and compared with a manual review. That single test produced the ranked list of gaps that drove the rest of the day (Section 12). In the evening, probe scripts for each researched exploit played the same role.
2. **Prefer an honest "not checked" over a confident "safe".** Several changes exist only to stop Arbiter from overstating what it knows: `ast_verified` only on AST findings, `DispatcherUnresolved`, `Info` severity for game-owned assets, review-only patches, and a `Confirmed` status that only a working exploit can set.

| Milestone (11 Dec 2026) | Branch | Tests passing |
| --- | --- | --- |
| Formatting, DOM, taint, patcher, MCP and CLI hardening; README and CI | `claude/affectionate-fermat-i2k7su` | 33 |
| AST taint engine; per-handler ledger attribution | `claude/ledger-ast-taint` | 54 |
| Derived-value guards; following calls into ModuleScripts | `claude/ast-modules-relational` | 63 |
| Bindable and `_G` cross-script following; Rojo module matching; CLI polish | `claude/cli-polish` | 69 |
| **Tow That Car test** run on `cli-polish` (Section 12) |  |  |
| ARB-003, 004, 006, 015 moved onto the AST | `claude/ast-rules-more` | 75 |
| Action-dispatch following; instance names; contract tables | `claude/action-dispatch` | 79 |
| ARB-019 and economy ARB-004, merged | `claude/integration` | 87 |
| Rojo-accurate loading and cache; ARB-005 provenance and patch safety; game-aware fuzzer, merged | `claude/integration` @ 21613ef | 118 |
| Plugin type checks against Roblox definitions; Studio paths in patches; real-Studio checklist, merged | `claude/integration` | 119 |
| **Research** on exploits, engine facts, architecture and tooling |  |  |
| Research rule fixes: ARB-001, 004, 006 widened; ARB-020 to ARB-023; validators, Rojo suffixes, Knit signals | `claude/integration` @ eae429f | 149 |
| Luau runtime and `arbiter confirm`; `Confirmed` ledger status, merged | `claude/integration` @ 63a9d79 | 165 |
| Main's 13 Dec work merged in: `--fail-on`, `--compact`, `--show-waived`, comment-only waivers, link-safe staged `patch --apply`, walk limits, MCP cache (23 Dec) | `claude/combine-main-vibrant` @ e212d0e | 172 |
| Second line of work ported onto the AST: ARB-024 to ARB-028, remote `require` in ARB-005, hidden loaders, redacted session cookies in ARB-010 (23 Dec) | `claude/combine-main-vibrant` @ 870c944 | 188 |
| Research checks built: ARB-029 unfiltered text, ARB-030 client-chosen HTTP URL, replaced `OnServerInvoke` in ARB-026 (23 Dec) | `claude/combine-main-vibrant` | 191 |
| Main's work to 1 Jan merged in (profiler, optimize, review, baseline, explain, Studio MCP summaries, playtest plugin); the plugin's verified patches and per-harness nonces ported onto the new plugin (1 Jan) | `claude/combine-main-jan` | 242 |
| Allow-list gates modelled; ARB-031 to ARB-037 (1 Jan) | `claude/arbiter-checks-jan` | 253 |

One branch is still not in the integration branch: the later part of `claude/outcome-proximity-rules` (the `NeedsReview` status and ARB-019 through wrappers).

## 12. Case study: Tow That Car

Tow That Car is the owner's Roblox game: players pull cars with a tow hook, earn cash and gems, and fill a yard. The tested version is branch `v2/stud-rebuild` at commit 595fff9: 82 source files and about 10,700 lines of Luau, 3,400 of them server code, plus 45 MB of map and wrap models. It is a well-built game. Its single `TowNet.Intent` remote checks that the action is a string on an allow-list and rate-limits each player to 4 actions a second; purchases use ProfileStore session locking and a PurchaseId ledger; every numeric payload is NaN-checked and clamped.

The same project was scanned by the morning build (`claude/cli-polish` at 1c88f8b) and by the evening integration build (63a9d79), on the same 4-core cloud machine, with the cache off. The game's code was not changed.

| Measure | Morning build | Evening build |
| --- | --- | --- |
| Scripts loaded from the Rojo project | 92 (11 from tools and tests outside the project) | 81 (only what the project maps) |
| Surfaces in the ledger | 1 (`intent`, the local name) | 24 (`Intent` definition, dispatcher and 22 actions) |
| Real economy bugs found | 0 of 2 | 2 of 2 (ARB-019) |
| Game-pass grant without an ownership check | not reported | reported as High (ARB-022) |
| Sell action without a location check | not reported | reported as a Medium advisory (ARB-004) |
| `CarPack` asset loader | Critical false positive, with a patch that breaks car loading | Info, no patch |
| `ledger --strict` | passes (no handler checked) | fails (3 surfaces flagged, 1 finding outside a surface) |
| `scan --fail-on-critical` | fails (on the false positive) | passes (no Critical finding) |
| Exploits confirmed by running the game | not possible | 3 (`CommitTiming`, `GrabResult`, the game pass), each as a replay |
| Fuzzer target | a remote called `intent` that does not exist | `TowNet.Intent`, 22 real actions with payload shapes |

### 12.1 The findings

**`Intent:CommitTiming` (ARB-019).** The client sends `cursor01`, its position on the launch meter, and the server turns it into a grade. Sending 1 always gives "Perfect", worth 1.35× distance and 2× hook-bonus cash. Arbiter follows the value from the registration through `task.spawn(PullService.commit, p, c)` into the reward and reports it at `ServerScriptService/Server/PullService:641`.

**`Intent:GrabResult` (ARB-019).** The client reports how many rings it hit. The server clamps the count and checks a minimum time, but an exploiter can always send the maximum and get the full +60% luck on every pull (code in Section 7.1). Reported at `PullService:617`.

**Game-pass perks from `PromptGamePassPurchaseFinished` (ARB-022, High).** `MonetizationService` grants a pass's perks, and the first-purchase bonus, when this signal arrives with `purchased = true`, without calling `UserOwnsGamePassAsync`. The game does check ownership when a player joins, but Roblox documents that the purchase-finished signals do not prove a purchase. Reported at `MonetizationService:720`. Neither the morning build nor the manual review found this; the AI reviews in Section 14 did, and the research turned it into a rule.

**`Intent:SellCar` (ARB-004, advisory).** Selling works from anywhere, not only at the sell stall. This may be intended, since the game has a sell screen, which is why it is an advisory to confirm or waive rather than a Critical.

**`CarPack:115` (ARB-005, Info).** `InsertService:LoadAsset(assetId)` loads ids from the game's own frozen `AssetIds` table. It is reported as information only, with a note to keep the table frozen.

### 12.2 Confirmed by running the game

`arbiter confirm` ran Tow That Car's server for its default 240-second budget (about 4.5 minutes with shrinking, 314 fresh worlds and about 7,700 player steps). It loaded 68,555 instances, exercised all 23 client actions, and confirmed three of the findings above, each shrunk to a short replay:

| Replay | Confirms | Steps | What the game did |
| --- | --- | --- | --- |
| RT-001 | ARB-019 on `Intent:CommitTiming` | Fire `CommitTiming` with 1, wait 1 s | Cash +2,340, against +1,170 for the same step with 0 |
| RT-002 | ARB-019 on `Intent:GrabResult` | `CommitTiming`, wait 15 s, `GrabResult` with `hits = 6` and the `seq` the server sent, wait 1 s | Luck 1.71, against 1.07 with `hits = 0` |
| RT-003 | ARB-022 on `PromptGamePassPurchaseFinished` | Fire the signal for a pass the player does not own, wait 2 s | Gems +100, `GoldenTowCharges` +1, `PassExtraBays` +4, and the pass added to `OwnedPasses` |

`SellCar` and `CarPack` were not confirmed, which is the right answer: selling from a menu is not an economy break the runtime can detect, and the asset loader is not a bug. Two engine members that the game calls, `Workspace.Raycast` and `Player.ReplicationFocus`, are not modelled and returned defaults during the run.

### 12.3 A planted bug, and what it taught

To measure recall on the dispatcher path, a copy of the game was given a deliberately broken action, registered the way the game registers all its actions:

```lua
PlayerService.onIntent("BuyFuelCans", function(p, qty)
    if type(qty) ~= "number" or qty <= 0 then return end   -- NaN passes
    local cash = p:GetAttribute("Cash") or 0
    local cost = 500 * qty
    if cash < cost then return end
    p:SetAttribute("Cash", cash - cost)                    -- Cash becomes NaN
end)
```

The morning build missed it and still marked the only surface safe. The evening build reports ARB-001 Critical at `ShopService:201` on the new `Intent:BuyFuelCans` row, names `qty` with `MAY_BE_NAN` and `MAY_BE_FRACTIONAL`, and offers a guard that parses. It does not claim `MAY_BE_INF`: an infinite `qty` makes `cost` infinite, so `cash < cost` returns early, and the engine knows that.

The two AI reviews in Section 14 pointed out something Arbiter missed: `BuyFuelCans` is not on the game's `NetContracts.Intents` allow-list, so the dispatcher drops it before the handler runs. The bug is real but unreachable today. The static engine follows the registration but does not yet model the allow-list gate in front of it, so it overstates the severity. The runtime is the check for this. Run on the planted copy (305 worlds, 258 seconds), `arbiter confirm` reproduced the same three exploits as on the real game and did not confirm `BuyFuelCans`, which is what the allow-list predicts, since the runtime runs the game's real dispatcher. The static row stays Vulnerable, so the ledger shows both views side by side: a bug in the code, not reachable from a client today.

## 13. Evaluation

All measurements were taken on 11 December 2026 on a 4-core Linux cloud machine with release builds, `ARBITER_TODAY=2026-12-11` and, unless stated, the cache off (`ARBITER_NO_CACHE=1`).

### 13.1 Tests

The integration branch at 63a9d79 passes 165 tests (`cargo test --workspace --locked`), with `rustfmt` and `clippy -D warnings` clean and CI green on Linux, Windows and macOS. The suite grew from 33 to 165 during the day (Section 11.2): 23 of the new tests come from the research probe scripts, each a real exploit that must be reported (or, for the fixed false positive, must not be), and fifteen are runtime tests, six of which run a small game and require the right replay or, for the safe shop, none. The plugin adds 24 mock-Studio tests and two type checks in CI, not counted here. The demo place's static results did not change across any merge: 5 findings (ARB-001, ARB-002, ARB-005, ARB-015, ARB-016), `--fail-on-critical` exit code 1. `arbiter confirm` on the demo confirms the invalid UTF-8 save failure as a one-step replay in under a second.

### 13.2 Speed

| Input | Morning build | Evening build, cold | Evening build, cached |
| --- | --- | --- | --- |
| Tow That Car Rojo project | 1.0 s | 1.8 to 1.9 s | 0.04 s |
| Tow That Car 48 MB `.rbxlx` place (68,554 instances) | 6.2 to 6.5 s | 3.8 to 4.5 s | about 0.05 s |
| `arbiter confirm` on Tow That Car (default budget) | not available | about 260 s | not cached |

The evening timings were taken on a less loaded machine than the midday ones (2.6 to 3.0 s cold for the Rojo project at 21613ef), so the morning column is the fairer comparison only in kind.

The evening build is slower cold on the Rojo project than the morning build for a good reason: it decodes the project's 45 MB of map models, which the morning build skipped, and so it scans scripts and remotes hidden inside them. A second command on an unchanged project reads the cache in about 50 milliseconds, so `scan`, `ledger` and `patch` in a row no longer cost three full loads. The four new rules and the wider ARB-001 did not measurably slow the scan. `arbiter confirm` is a different kind of tool: it spends a fixed budget (240 seconds by default) playing the game, so it belongs in a nightly job or a pre-release check rather than on every save.

### 13.3 Findings on Tow That Car

The issues below are every security-relevant issue found on Tow That Car by any method during the day: the morning manual review, Arbiter, and two independent AI reviews (Section 14). "Yes" means the method reported it; "confirmed" means `arbiter confirm` also reproduced it in the running game.

| Issue | Severity | Manual review | Arbiter (evening) | AI review A | AI review B |
| --- | --- | --- | --- | --- | --- |
| `CommitTiming` trusts the client's meter value | Medium to High | Yes | Yes, confirmed | Yes | Yes |
| `GrabResult` trusts the client's hit count | Medium to High | Yes | Yes, confirmed | Yes | Yes |
| `CinematicDone` can be sent at once, skipping the pull and speeding up farming | Medium to High | No | No (1 Jan: yes, ARB-032) | Yes | Yes |
| Game-pass grant trusts `PromptGamePassPurchaseFinished` without an ownership check | High: Roblox says never to grant from client purchase signals, and a pass owner can fire this one again | No | Yes (ARB-022), confirmed | Yes | Yes |
| Purchase limits checked only when the prompt opens, not in the receipt | Medium (rule bypass, player still pays) | No | No (1 Jan: yes, ARB-031) | Yes | Yes |
| Selling works away from the sell stall | Low, may be intended | Yes | Yes (advisory) | Yes | Yes |
| Planted `BuyFuelCans` NaN bug | Critical if reachable, unreachable today | (planted) | Yes, but overstated; not confirmed at runtime (1 Jan: reported as Info, not on the allow-list) | Yes, unreachable noted | Yes, unreachable noted |
| Receipt ledger keeps only the last 100 purchase ids | Low | Yes | No | No | No |
| Position checks trust the client-owned character position | Low | No | No (left as a guide note, see below) | Yes | Yes |
| `CarPack` asset loader | Not a vulnerability | Noted safe | Info | Low note | Low note |

On this game, Arbiter's rules now catch every issue in their scope, with no false positive at Critical or High except the overstated planted bug, and the runtime confirmed every finding it can test. The AI reviews still found three classes of issue that no Arbiter rule covers: flow and timing abuse, receipt-time business rules, and position trust. The next section discusses what that means.

**Update, 1 January 2027.** Two of those classes now have general rules, written for the shape of the bug rather than for this game. ARB-032 flags a completion message such as `CinematicDone` whose handler moves the player on without reading a clock, in a script that times the step elsewhere; it finds `PullService:624`. ARB-031 flags a same-script check that gates `PromptProductPurchase` and never runs in the receipt; it finds that `blockReason` (one-time, weekend, owned and biome limits) is not rerun from `ProcessReceipt` at `MonetizationService:719`, whose `handlePurchase` re-checks only the region rule. The dispatcher's allow-list is now modelled too, so the planted bug, with `BuyFuelCans` left off `NetContracts.Intents`, is reported as Info with the reason; put back on the list, it is Critical again. A full rescan (folder and place file agree: 81 scripts, 24 surfaces) gives seven findings: the five from 23 December plus these two, and the demo place is unchanged. Position trust stays out. Every server distance check in Roblox reads the character position that the client controls, so a rule would flag every correct distance check; the ARB-004 guide says to pair distance checks with server-side movement checks instead. The receipt-history cap is also still not flagged.

## 14. Arbiter versus asking an AI agent

A developer can paste their scripts into a capable AI agent and ask "find the exploits". It is fair to ask what a dedicated tool adds. To find out, two independent AI agents were each given the Tow That Car source (the server, shared and client scripts and the Rojo project file, with the planted bug, but no maps, assets or documents about exploits) and the same instruction: review it as a Roblox security expert and report every exploitable issue with file, line, severity and fix. Neither saw Arbiter's output or the earlier review. The reviews ran at midday; the Arbiter column below is the evening build, after the research added ARB-022 and the runtime.

### 14.1 What happened

| Measure | Arbiter (evening) | AI review A | AI review B |
| --- | --- | --- | --- |
| Time | 1.8 to 3.0 s cold, 0.04 s cached; about 4.5 min for `confirm` | 4.4 min | 4.9 min |
| Cost | none beyond CPU | about 256,000 tokens | about 261,000 tokens |
| Inputs read | all 81 scripts and 45 MB of map and wrap models | 83 source files | 83 source files |
| Real issues found (of the 9 in Section 13.3) | 4 (6 on 1 Jan) | 8 | 8 |
| Issues proven by running the game | 3, with replay files | 0 | 0 |
| Saw the planted bug was unreachable | Static scan no (1 Jan: yes, from the allow-list); `confirm` did not reproduce it | Yes | Yes |
| Same answer on a re-run | Yes, for the same seed | Not guaranteed | Not guaranteed |
| Proof of what was checked | Ledger row per surface | A list of files read | A list of files read |
| Machine-readable output for CI | SARIF, exit codes, replay files | Prose | Prose |

The two reviews agreed on the important findings but not on every severity: A rated `GrabResult` High, B rated it Medium.

### 14.2 An honest reading

On this game, the AI agents still found more. They understood intent: that a cinematic is meant to take time, that a purchase limit is meant to hold when the receipt arrives, and that a handler not on the allow-list never runs. These are flow and business-rule questions. Arbiter's rules did not ask them, and pattern rules may never ask the game-specific ones well; since 1 January, ARB-031, ARB-032 and the allow-list model ask the general versions of all three. One issue the agents found and the manual review missed, the game-pass grant, is now a rule (ARB-022), and the runtime proved it in the running game. That is the loop this paper argues for: what an agent finds once becomes a check that runs every time.

Arbiter's advantages are different in kind:

1. **It is repeatable.** The same input gives the same findings every time, and `confirm` gives the same replays for the same seed. An AI review can rate the same bug differently on two runs, as A and B did, and can miss a bug it found last time. That makes an AI review a poor gate for merging code.
2. **It says what it checked.** The ledger names every surface and says why each is safe, waived, confirmed or not checked. An AI review says what it found, not what it proved, and a quiet review is not evidence of safety. The morning build's own failure, one row that said "safe" for a game with 22 actions, is exactly the kind of silent gap the ledger now makes visible.
3. **It proves what it finds.** A confirmed finding comes with the exact steps that break the game and what changed (Cash +2,340 against +1,170), and `--replay` shows whether a fix worked. An AI review offers an argument; the runtime offers a reproduction.
4. **It is fast and cheap enough to run on every change.** Two to three seconds and no tokens means the static scan can run on every save, every commit and every pull request, and `confirm` fits a nightly job. Five minutes and a quarter of a million tokens per review does not scale that way.
5. **It reads what people do not paste.** Arbiter decodes binary places and models, including free models and map packs, where backdoors usually hide. The AI reviews only saw what they were given.
6. **It is precise about numbers.** It knows that `qty <= 0` does not stop NaN, that `cash < cost` does stop infinity, that `math.min(nan, 10)` is NaN but `math.min(10, nan)` is not, and that `math.clamp` passes NaN through. Language models often get these IEEE details subtly wrong.
7. **Its fixes are checked.** Every patch is re-parsed, and patches whose effect cannot be verified are shown for review instead of applied.

### 14.3 Use them together

The two approaches are complements, not rivals. The design already points to the combination: Arbiter runs as an MCP server, so an AI agent can call `scan_place`, `check_ledger` and `generate_patch` as tools. The workflow this case study suggests is:

1. Arbiter runs in CI on every change and blocks merges on Critical findings and unchecked surfaces; `arbiter confirm` runs nightly and fails on any confirmed exploit.
2. An AI agent, given Arbiter's ledger, findings and replays, reviews the flow and business rules that no rule covers, and checks reachability before a finding is escalated.
3. Anything the agent finds that a rule could catch becomes a new rule or a fixture, so the deterministic layer grows over time, as ARB-022 did.

Arbiter gives the agent a map, a floor and a way to prove things; the agent brings judgement about intent.

## 15. Limitations and future work

### 15.1 Known limitations

The research on 11 December ran Arbiter against fifteen probe scripts and read its source. It found ten rule gaps, most of them cases the ledger marked `VerifiedSafe` that are real exploits. All ten were fixed the same evening, and each probe is now a regression test (Section 7.3):

| Gap found by the research | Example | Fixed by |
| --- | --- | --- |
| An economy sink cleared by a type check and a NaN check alone | `qty = -1e6` and `Coins -= 10 * qty` | ARB-001 needs a lower bound too |
| No infinity or upper bound required; an integer check treated as finite | `math.huge` into `Gems += qty` | ARB-001 needs an upper bound or proof of finiteness |
| ClickDetector and DragDetector skipped; prompt holds trusted; `Touched` not a surface | Reward on `MouseClick` with no distance check | ARB-004 checks clicks, holds, drags and touches |
| Client string patterns and allocation sizes not checked | `string.find(name, query)`; `string.rep(word, times)` | ARB-020, ARB-021 |
| `math.min` and `math.max` argument order not modelled | `math.max(1, math.min(qty, 99))` flagged | Modelled; false positive gone |
| A client-chosen `math.random` bound treated as safe | `Coins += math.random(1, sides)` | ARB-001 |
| `BindReceiptHandler` not recognised; receipts closed after a failed save not checked | A receipt handler with no `PurchaseId` record | ARB-006 |
| Client purchase signals not checked | A grant inside `PromptProductPurchaseFinished` | ARB-022 |
| Save poisoning beyond invalid UTF-8 | An untyped or NaN value, or a client-chosen key, saved | ARB-023 |
| A project sanitizer counted if its name appeared anywhere; `t.number` trusted to reject infinity | `t.number(qty)` then `Gems += qty` | Validators credited for what they check |

These limitations remain, seen on Tow That Car, in the research, or in the runtime:

- **Gates in front of dispatchers are modelled only for literal lists.** Since 1 January, a dispatcher that returns unless `table.find(List, action)` (or `List[action]`) holds is modelled when `List` is literal strings in the script or a required module; findings in unlisted actions become Info. A list built at run time, or a gate in a helper the dispatcher calls, is not modelled, and a rate limit applied in a shared dispatcher is not credited to the actions behind it (ARB-036 can then over-report).
- **Advisories mark a surface Vulnerable.** There is no softer ledger status on the integration branch, so the `SellCar` advisory fails `ledger --strict`. A `NeedsReview` status exists on an unmerged branch.
- **Purchase signals are not ledger surfaces.** The ARB-022 finding on Tow That Car counts as unattributed in a static scan; only `confirm` gives it a row.
- **Little flow or business-rule reasoning.** ARB-031 and ARB-032 cover limits enforced only at the prompt and completion messages trusted for time, by name and call structure. Other intent-level bugs (a step done out of order, a reward that should depend on a server-side result) are still out of scope (Section 14).
- **Rule classes still missing:** Instance arguments without an ownership check (a table posing as an Instance is caught only through ARB-001), privileged actions without a server identity check, and number keys that make a mixed table in saved data (not flagged, because Roblox's documentation does not say that they break a save).
- **Several rules are still line heuristics:** ARB-007, 008, 009, 010, 013, 014, 016, 017 and 018. Their findings carry no `ast_verified` mark.
- **Analysis limits.** Calls are followed three levels deep, up to 16 modules and 3 levels of `require`, with a 50,000-statement budget per handler. String requires (`./`, `@self`, aliases in `.luaurc`) probably end taint at module boundaries. Batching networking libraries (ByteNet, Zap, Blink, Packet, Warp) can run a handler hundreds of times from one remote fire, so a per-remote debounce is not a rate limit, and build tools can remove checks (darklua's `remove_assertions` deletes `assert`-based guards).
- **The runtime is a mock.** It runs no physics and no client scripts, returns defaults for engine members it does not model (on Tow That Car, `Workspace.Raycast` and `Player.ReplicationFocus`), refuses `LoadAsset`, and does not yet use its DataStore failure injection. A replay has not yet been checked in real Studio, and a surface it did not confirm is not proven safe.
- **The red team links rules by file,** and its verdicts need a trace from a live Studio session, which was not run for this paper. All measurements here come from Linux; the plugin was tested against mocks and type checkers.
- **Smaller gaps:** the MCP server does not use the cache and has no `confirm` tool; `--diff` cannot match scripts inside `.rbxmx` models; the plugin's host application is not in the repository; the receipt-history cap of 100 entries is not flagged.

### 15.2 Future work: from static claims to confirmed exploits

The research's main recommendation is to turn Arbiter into a two-engine system. The static engine finds candidate bugs exhaustively, as today. A new dynamic engine runs the game's real Luau against a mocked Roblox server, and confirms candidates with a replayable exploit trace. A finding confirmed this way is proof rather than opinion, which is the one thing an AI review cannot give.

```
inputs      arbiter-dom (place, Rojo, folder) + arbiter-adapters (entry points)
               |
static      arbiter-ir (new): control-flow graph, SSA, value ranges
 engine     arbiter-taint: function summaries, call graph, rules,
               yield-aware race detection; Roblox API models as data
               |  candidate findings and targets
dynamic     arbiter-runtime (new): Luau VM via mlua, Roblox types via
 engine        lune-roblox, Roblox server shim, controlled scheduler,
               DataStore fault injection
            arbiter-fuzzer: stateful invariant fuzzing, shrinking, replay
               |  confirmed findings with replay traces
confirm     Studio plugin: StudioTestService multiplayer replay
            Open Cloud Luau Execution (separate test universe only)
               v
ledger      Vulnerable -> Confirmed (with trace)
patcher     a patch is accepted only if the replayed trace now fails
```

**Figure 2.** Proposed architecture (research proposal, 11 December 2026); the runtime half now exists (table below).

| # | Component | What it unlocks | Status on 11 Dec 2026 |
| --- | --- | --- | --- |
| 1 | **Runtime core:** the Luau VM embedded through `mlua`, a mock Roblox server for remotes (with Roblox's real argument rules), players, `task`, in-memory DataStores and MarketplaceService | Crashes, hangs and memory blowups on hostile input; the base for everything below | **Built** (`arbiter-runtime`), with Arbiter's own Luau mock instead of Lune's crates |
| 2 | **Stateful invariant fuzzer:** two or three fake players, call sequences built from `game_model.rs`, a hostile value dictionary, economy invariants, shrinking and replay files | Confirmed economy and save bugs; a new `Confirmed` ledger status | **Built** (`arbiter confirm`) |
| 3 | **Controlled scheduler and fault injection:** Arbiter decides which coroutine resumes at each yield, and makes DataStore calls fail on demand | Double spends, trade dupes, receipt races and rollback dupes | **Half built:** races try each resume order; DataStore failures exist in the mock but the fuzzer does not use them yet |
| 4 | **Static IR:** lower `full_moon` to a control-flow graph in SSA form, with value ranges and NaN and infinity flags | Guards on any path shape; negative-after-subtraction and precision past 2^53 | Not started |
| 5 | **Summaries and a whole-game call graph,** with Roblox APIs described as data | Cross-module flows without depth limits; state shared between handlers | Not started |
| 6 | **Sensitivity oracles:** vary one client field or the player's position and watch the reward | Confirms or dismisses ARB-019 and ARB-004 findings at runtime | **Built for client values** (confirmed both ARB-019 findings); position not yet |
| 7 | **Yield-aware check-then-act detector** on the IR | Generalises ARB-003 from names to the real shape | Not started |
| 8 | **State-machine search** over states, players and actions | Skipped steps in multi-step flows such as Tow That Car's pull, grab, commit and sell | **Partly:** the fuzzer's reach pass replays the steps that made other actions work (the GrabResult replay needs CommitTiming and a 15-second wait first) |
| 9 | **Studio confirmation:** the plugin replays a confirmed trace with `StudioTestService` and real replication | Proof on the real engine; physics, prompt and touch spoofing | Not started |
| 10 | **Patch verification:** a patch counts as verified only if its exploit trace now fails | Patches that provably fix the bug | **Possible by hand:** `confirm --replay` exits 0 once a fix works; the patcher does not run it yet |

The runtime landed the same evening as the research that proposed it. On Tow That Car a 240-second run exercised all 23 client actions and confirmed three exploits: `CommitTiming` (ARB-019; sending 1 instead of 0 doubles the cash, +2,340 against +1,170), `GrabResult` (ARB-019; 6 hits instead of 0 raises the luck roll from 1.07 to 1.71), and the game-pass grant from `PromptGamePassPurchaseFinished` (ARB-022; the signal alone gives 100 Gems and the pass's perks to a player who does not own it). The last one is the issue the static rules and the manual review missed and the AI reviews found (Section 13.3); the static rule now flags it, and the runtime proves it.

The research also recommends, in rough order of value:

1. **More rules from the exploit survey:** duplicate item ids and changed offers in trades; Instance arguments without an ownership check; privileged actions without a server identity check; client-to-client relays (data-load failures, unfiltered text and HTTP work without a rate limit became ARB-033, ARB-029 and ARB-036); and security scripts inside the character. Client purchase signals (ARB-022) and save poisoning (ARB-023) are done.
2. **A client and server pairing check:** compare each client `FireServer` call with its server handler, and flag a check (cooldown, price, unlock, distance) that exists only on the client. A reviewer reads one side at a time; this bug is the difference between the two.
3. **Engine facts kept as data, with sources,** so rules read from one table and a wrong fact (like the ClickDetector one) is fixed in one place; and per-surface proof obligations, so `VerifiedSafe` means every required guard was found for every sink.
4. **Ecosystem accuracy:** a resolver for string requires and aliases, a model of vendored packages from `wally.lock` and similar files, adapters for twelve networking libraries, type facts from `luau-lsp`, and warnings when build tools remove checks.
5. **Runtime next steps:** use DataStore failure injection for rollback dupes, add world snapshots so long setups are not replayed from the start, stub physics and raycasts, model cross-server MemoryStore flows, give the MCP server a `confirm` tool, and replay confirmed traces in Studio.
6. **Earlier items still open:** merge the `NeedsReview` status; run against live Studio.
7. **A public benchmark.** The research picked eighteen permissively licensed Roblox games and frameworks with pinned commits, from admin systems (a hard false-positive test for the backdoor rules) to a negative control that should produce almost no findings, so Arbiter can be scored against `luau-shield` and `remotelint` on the same code. No public "vulnerable by design" Roblox game exists; Arbiter could publish one.

One design point is shared by the research and Section 14: an LLM fits best as a proposer, not a judge. It can read a game and suggest which action is "sell", which attribute is currency and which invariants should hold, and the runtime confirms or rejects each one. Only confirmed violations are reported.

## References

1. Roblox. *Securing the client-server boundary.* Roblox Creator Documentation. https://create.roblox.com/docs/scripting/security/client-server-boundary
2. Roblox. *Security tactics.* Roblox Creator Documentation. https://create.roblox.com/docs/scripting/security/security-tactics
3. Roblox. *Server-side detection.* Roblox Creator Documentation. https://create.roblox.com/docs/scripting/security/server-side-detection
4. Roblox. *Network ownership.* Roblox Creator Documentation. https://create.roblox.com/docs/physics/network-ownership
5. Roblox. *MarketplaceService.ProcessReceipt.* Roblox Engine API Reference. https://create.roblox.com/docs/reference/engine/classes/MarketplaceService/ProcessReceipt
6. Roblox. *MarketplaceService.BindReceiptHandler.* Roblox Engine API Reference. https://create.roblox.com/docs/reference/engine/classes/MarketplaceService/BindReceiptHandler
7. Roblox. *Developer products.* Roblox Creator Documentation. https://create.roblox.com/docs/production/monetization/developer-products
8. Roblox. *Data store error codes and limits.* Roblox Creator Documentation. https://create.roblox.com/docs/cloud-services/data-stores/error-codes-and-limits
9. Roblox. *Open Cloud Luau Execution.* https://create.roblox.com/docs/cloud/reference/features/luau-execution.md
10. Roblox. *Creating responsive, cheat-resistant games with Roblox Server Authority.* Roblox Newsroom, 9 July 2026. https://about.roblox.com/newsroom/2026/07/creating-responsive-cheat-resistant-games-roblox-server-authority
11. EtSapientisMagna. *Exploiting: how to prevent exploiters from abusing data store rollbacks.* Roblox Developer Forum, 13 October 2022. https://devforum.roblox.com/t/exploiting-how-to-prevent-exploiters-from-abusing-data-store-rollbacks-and-sanitizing-against-data-store-vulnerabilities/2019989
12. *PromptProductPurchaseFinished vulnerability fix.* Roblox Developer Forum, 23 April 2024. https://devforum.roblox.com/t/promptproductpurchasefinished-vulnerability-fix-free-gamepasses-dev-products/2943231
13. *Touched call: a client can spoof the engine to think that a part is being touched.* Roblox Developer Forum, 6 February 2025, with a staff reply. https://devforum.roblox.com/t/touched-call-a-client-can-use-an-exploit-to-spoof-the-engine-to-think-that-a-part-is-being-touched-on-server-even-if-the-person-is-nowhere-near-it/3448084
14. Luau. *Luau language and sandbox documentation; RFCs.* https://luau.org and https://rfcs.luau.org
15. J. Morganz. *luau-lsp.* https://github.com/JohnnyMorganz/luau-lsp
16. Kampfkarren. *full\_moon: a lossless Lua 5.1 to 5.4 and Luau parser.* https://docs.rs/crate/full\_moon/latest
17. Rojo project. *rbx-dom* (`rbx_dom_weak`, `rbx_binary`, `rbx_xml`) and *Rojo project format.* https://github.com/rojo-rbx/rbx-dom and https://rojo.space/docs/v7/project-format/
18. Lune. *A standalone Luau runtime with Roblox crates.* https://github.com/lune-org/lune
19. mlua. *Rust bindings to Lua and Luau.* https://docs.rs/mlua/latest/mlua/
20. GitHub. *CodeQL: customizing library models.* https://codeql.github.com/docs/codeql-language-guides/customizing-library-models-for-python
21. Meta. *Infer Pulse.* https://fbinfer.com/docs/checker-pulse
22. J. Feist, G. Grieco and A. Groce. *Slither: a static analysis framework for smart contracts.* 2019. https://ar5iv.labs.arxiv.org/html/1908.09878
23. M. Braun et al. *Simple and efficient construction of static single assignment form.* CC 2013. https://bernsteinbear.com/assets/img/braun13cc.pdf
24. M. Musuvathi et al. *Finding and reproducing Heisenbugs in concurrent programs* (CHESS). OSDI 2008. https://www.usenix.org/legacy/event/osdi08/tech/full\_papers/musuvathi/musuvathi\_html/index.html
25. J. Ba, M. Böhme et al. *Stateful greybox fuzzing* (SGFuzz). USENIX Security 2022. https://mboehme.github.io/paper/USENIX22.pdf
26. *PromFuzz: LLM-assisted invariant generation and fuzzing for smart contracts.* 2025. https://arxiv.org/html/2503.23718v2
27. C. Newcombe et al. *How Amazon Web Services uses formal methods.* CACM, April 2015. https://cacm.acm.org/magazines/2015/4/184701-how-amazon-web-services-uses-formal-methods/fulltext
28. C. Sadowski et al. *Lessons from building static analysis tools at Google* (Tricorder). CACM 2018. https://6826.csail.mit.edu/2020/papers/google-analysis-cacm.pdf
29. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0.* https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
30. Model Context Protocol. *Specification.* https://modelcontextprotocol.io/specification
31. IEEE. *IEEE 754-2019, Standard for Floating-Point Arithmetic.*
32. Arbiter source, README and plugin protocol, branch `claude/integration` at 63a9d79. https://github.com/userchrispo/arbiter-cli
33. Tow That Car security test report, 11 December 2026 (project file `arbiter-reports/tow-that-car-test-2026-12-11.md`).
34. Arbiter research reports, 11 December 2026 (project folder `arbiter-research/`): `exploits-and-attacks.md`, `engine-and-luau-rules.md`, `analysis-architecture.md`, `tooling-and-libraries.md` and two appendices with about 150 sourced engine facts. Forum posts are the posters' claims unless a Roblox staff member wrote them.
35. Arbiter runtime replays and confirm output, 11 December 2026 (project folder arbiter-docs/replays/): Tow That Car RT-001 to RT-003 and the demo place's RT-001, each with its ledger.
