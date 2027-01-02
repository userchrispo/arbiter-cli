# Arbiter security engine reference

Pre-release Roblox security scanner, Luau runtime that confirms exploits by running a game's own server scripts (`arbiter confirm`), active Studio / Open Cloud fuzzer harness generator, lossless Luau AST patcher, red-team scenario synthesizer, JSON-RPC 2.0 MCP server (`arbiter mcp`), and open-source Studio Plugin.

For the design, the rules, how Arbiter was built and measured, and how it compares with an AI review, see [the Arbiter paper](docs/arbiter-paper.md).

## Architecture (8 Rust Crates + Studio Plugin)

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| `arbiter-dom` | `crates/arbiter-dom` | Parses binary `.rbxl`/`.rbxm` (`rbx_binary 3.0.1`), XML `.rbxlx`/`.rbxmx` (`rbx_xml 3.0.1`), Rojo projects (built from `default.project.json` as Rojo would), folders and `.luau` scripts into `ProjectGraph`; reads `arbiter.toml`; on-disk load and scan cache |
| `arbiter-adapters` | `crates/arbiter-adapters` | Discovers Raw `RemoteEvent`/`RemoteFunction`, ProximityPrompt (Triggered and hold events)/ClickDetector/DragDetector, server `Touched` connections, Blink `.blink` and Zap `.zap` IDL, ByteNet, Knit, Flamework, and TeleportData surfaces |
| `arbiter-taint` | `crates/arbiter-taint` | 37 Roblox security rules (`ARB-001`–`ARB-037`), an AST taint engine for the input-validation rules, Coverage Ledger, inline waivers, SARIF 2.1.0 output, and a stack-safe `full_moon` parse guard |
| `arbiter-patcher` | `crates/arbiter-patcher` | Lossless Luau patch generator (line endings preserved byte-for-byte) with `full_moon` AST verification, unified diffs, and atomic, stale-checked writes |
| `arbiter-fuzzer` | `crates/arbiter-fuzzer` | Studio / Open Cloud Luau fuzzer harnesses and the red-team engine (Phase-1 explorer, Phase-2 attack harness, 2-client collusion harness, CI regression export) |
| `arbiter-runtime` | `crates/arbiter-runtime` | Sandboxed Luau runtime (`mlua`, Luau VM) with a mock Roblox server: runs the game's own server scripts with fake players, fuzzes their remotes, prompts and purchases, and confirms exploits as replay files |
| `arbiter-mcp` | `crates/arbiter-mcp` | JSON-RPC 2.0 stdio MCP server for Cursor, Claude Code, and Devin |
| `arbiter-cli` | `crates/arbiter-cli` | Unified `arbiter` CLI binary |
| Studio Plugin | `studio-plugin/ArbiterPlugin.server.luau` | Auditable Roblox Studio plugin: loopback-only (`127.0.0.1:49122`) patch bridge with `ChangeHistoryService` undo, trace recorder, and red-team harness installer |

The plugin talks to a local desktop workbench over loopback; that app is not part of this repository. The wire protocol is specified in [`studio-plugin/PROTOCOL.md`](studio-plugin/PROTOCOL.md).

The plugin is type-checked in strict mode with the stock [`luau-analyze`](https://github.com/luau-lang/luau/releases) (both type solvers) in CI. It has no Roblox definitions, so `studio-plugin/typecheck/roblox-shim.luau` declares the Roblox APIs the plugin uses:

```bash
studio-plugin/typecheck/check.sh path/to/luau-analyze
```

CI also checks it against Roblox's own API definitions with [`luau-lsp`](https://github.com/JohnnyMorganz/luau-lsp) (pinned release and definitions file, both checksummed), failing on any warning such as a deprecated API:

```bash
studio-plugin/typecheck/check-roblox.sh path/to/luau-lsp path/to/globalTypes.PluginSecurity.d.luau
```

`studio-plugin/tests/run.sh path/to/luau` loads the plugin into a small mock of Studio (`studio-plugin/tests/mock-studio.luau`) and checks the patch bridge, acks and harness nonces against `PROTOCOL.md`. The mock is not Roblox: run the plugin in Studio before relying on behaviour the tests don't model.

[`studio-plugin/STUDIO-CHECKLIST.md`](studio-plugin/STUDIO-CHECKLIST.md) is the manual check in real Studio. It drives the plugin with `studio-plugin/tools/dev-host.py`, a small stand-in for the desktop app that queues `arbiter patch --json` patches and `arbiter redteam` harnesses, and saves what the plugin sends back.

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

# Run the game's own server scripts with fake players and confirm exploits as replays
./target/release/arbiter confirm /tmp/PetPlaza_Demo.rbxl --budget 60

# Generate a batched Roblox Studio / Open Cloud Luau fuzzer harness
./target/release/arbiter fuzz /tmp/PetPlaza_Demo.rbxl

# Start the MCP server for Cursor / Claude Code / Devin
./target/release/arbiter mcp
```

## Commands

| Command | Purpose |
| :--- | :--- |
| `scan <path>` | Scan for exploits and backdoors. `--format human\|json\|sarif`, `--compact`, `--diff <base-ref>`, `--fail-on critical\|high\|medium`, `--fail-on-critical`, `--show-waived` |
| `ledger <path>` | Coverage Ledger of every client-triggerable surface. `--json`, `--strict`, `--require-handlers` |
| `patch <path>` | Preview merged patches; `--apply` writes them to disk; `--json`. Patches marked review-only are shown but never written (see below) |
| `confirm <path>` | Run the game's server scripts with fake players and confirm exploits as replay files; see [Confirming findings by running the game](#confirming-findings-by-running-the-game) |
| `fuzz <path>` | Emit a fuzzer harness. `--mode studio\|open-cloud`, `--out <file>` |
| `analyze <path>` | Single-pass scan + patches + fuzzer as one JSON document |
| `redteam <path>` | Red-team scenarios from the ledger and an optional Studio `--trace`; see `arbiter redteam --help` |
| `rules` | List all rules (`--json`) |
| `mcp` | Run the MCP server over stdio |
| `init-demo [out]` | Write a demo vulnerable `.rbxl` |

## Inputs: places, Rojo projects, folders, scripts

- **Place and model files** (`.rbxl`, `.rbxlx`, `.rbxm`, `.rbxmx`; the format is read from the file header, not the extension).
- **Rojo projects**: a folder with `default.project.json`, or any `*.project.json` file. Arbiter builds the instance tree the project describes, the way `rojo build` would, and scans only what it maps, so tools, tests and research folders beside `src/` are skipped. Rojo's rules apply: `.server.luau` is a Script, `.client.luau` a LocalScript, any other `.luau`/`.lua` a ModuleScript; `init*.luau` turns its folder into that script; `*.meta.json` (`className`, `Disabled`, `RunContext`), `$properties`, `$path` (including `{ "optional": ... }`), nested project files and `globIgnorePaths` are honoured; `.model.json`, `.rbxm` and `.rbxmx` files are loaded, so scripts and remotes inside map models are scanned too. Scripts get their real instance paths (`ServerScriptService/Server/Shop`), so `require(script.Parent.Shop)` resolves exactly, and findings keep the file on disk for `patch --apply`, SARIF and `--diff`. Data files Rojo turns into StringValues, localization tables or JSON/TOML modules are skipped.
- **Plain folders** of `.luau`/`.lua` files (no project file): where each script runs is guessed from `.server`/`.client` suffixes and folder names.
- **Single scripts**.

In place files and Rojo projects alike, a ModuleScript under a LocalScript, under a Script whose `RunContext` is `Client`, or anywhere in `StarterPlayer.StarterPlayerScripts` is client code: it is not searched for server surfaces, so a client-side `ProximityPrompt.Triggered` listener is not reported as an attack surface. A folder scan and a scan of the place built from the same project see the same scripts.

### Cache

Repeated commands on the same input reuse earlier work. The scripts and remotes extracted from each place or model file are cached by a hash of the file's bytes, and the scan report by a hash of the whole loaded project plus the date (waivers expire), so `scan`, `ledger`, `patch`, `fuzz` and `analyze` on an unchanged project analyze it once. Every key also includes a hash of the `arbiter` executable, so a new build never reads an old entry. On a 48 MB, 68k-instance place, the first command takes about 3 s and the next ones about 0.05 s. In a Rojo project, editing a script leaves the model files' entries valid, so only the analysis reruns (about 0.8 s on the same game). Map models in a Rojo project are decoded in parallel.

The cache lives in `ARBITER_CACHE_DIR`, else `$XDG_CACHE_HOME/arbiter` or `~/.cache/arbiter` (`%LOCALAPPDATA%\arbiter` on Windows), holds at most 256 entries, and is off with `ARBITER_NO_CACHE=1`. `scan --diff` always reruns the analysis. The library's `ProjectGraph::load` never caches; `ProjectGraph::load_cached` does.

Exit codes: `0` success, `1` policy failure (`--fail-on`, `--fail-on-critical`, `ledger --strict`, `ledger --require-handlers`, `redteam --fail-on-verified`, `confirm --fail-on-confirmed`, or `confirm --replay` while the exploit still reproduces), `2` usage, I/O, or git error.

## How the input-validation rules work

ARB-001 (economy NaN/type), ARB-002 (UTF-8 to DataStore), ARB-011 (buffer reads), ARB-012 (non-finite transforms), ARB-020 (client text used as a Lua pattern), ARB-021 (client-sized allocation or loop) and ARB-023 (client value that can break a save) are computed by an AST taint engine (`crates/arbiter-taint/src/ast_taint.rs`). For every handler (`OnServerEvent`/`OnServerInvoke`, Knit `.Client` methods and RemoteSignals (`self.Client.Tip:Connect`), ByteNet `listen`, Zap `SetCallback`, prompts and detectors, including callbacks passed by name) it follows each client parameter through locals, arithmetic, field reads, constructors, calls to functions in the same script and calls into the ModuleScripts it `require`s, and records which guards hold on the path to each sink:

- Guards are scoped to the handler. A check in one handler does not cover another.
- Branch polarity and IEEE comparisons are respected. `if qty <= 0 then return end` bounds `qty` below but lets NaN through (`NaN <= 0` is false). `if qty > 0 then ... end` does not let NaN through.
- An economy sink needs a value that is a number, not NaN, non-negative, and finite or capped above. A type check plus a NaN check is not enough: `-1e6` turns `Coins -= 10 * qty` into a ten-million-coin gift, and `math.huge` survives `math.floor(qty) == qty`. `qty % 1 == 0` and `math.isfinite(qty)` rule out infinity; `math.min(qty, 99)` lets NaN through and `math.max(math.min(qty, 99), 1)` does not.
- Local validators (`if not isValidQty(qty) then return end`), validators exported by a required module, and configured `sanitizers` count for the values they are called with.
- Checks from the `t` and Red Blox `Guard` libraries count for exactly what their source checks, even when listed under `sanitizers`: `t.number` / `Guard.Number` reject non-numbers and NaN but pass ±inf, `t.integer` / `Guard.Integer` also reject inf and fractions, `t.numberConstrained(a, b)(x)` / `Guard.NumberMinMax(a, b)(x)` with literal bounds also bound the value, and `t.string` / `Guard.String` check neither length nor UTF-8. A `t` check counts only when its result guards the branch (`if not t.integer(x) then return end`, `assert(...)`); a `Guard` check, which errors, counts from its call on.
- Guards on a value derived from a parameter count for the parameter when the derivation preserves NaN and infinity (`+`, `-`, `*`, unary minus, `math.floor`/`ceil`/`round`/`abs`, the dividend of `/`, `//` and `%`). With `local cost = item.Price * qty`, a check that rejects a NaN `cost` also rejects a NaN `qty`; a NaN check plus finite lower and upper bounds on `cost` also rule out an infinite `qty`. A comparison between two values (`coins < cost`) constrains both.
- `require` targets are resolved from instance paths (`game:GetService("ServerStorage").Modules.Shop`, `WaitForChild`/`FindFirstChild`, `script.Parent`, and locals bound to any of these). Up to 16 modules and 3 require hops are followed per script. Place files and Rojo projects give scripts their instance paths, so a `require` is matched exactly. Plain folders key scripts by file path, so a `require` there is matched by module name. When several ModuleScripts share the name, the one whose folders match the required path (`ReplicatedStorage.Shared.Shop` -> `src/shared/Shop.luau`) is used, and the call stays unresolved if that does not single one out. A module call whose name reads like an economy call (`Inventory.Grant`) still counts as a sink when its body reaches none.
- Calls that cross into other server scripts are followed too: `Event:Fire(...)` into that BindableEvent's `.Event:Connect` listener, `Fn:Invoke(...)` into its `.OnInvoke` callback (bindables are matched by Roblox path), and `_G.Name(...)` / `shared.Name(...)` into the one server script that defines it. Writes to `leaderstats.<Currency>.Value` and `:SetAttribute("<Currency>", ...)` count as economy sinks.
- Action dispatchers are followed into each action. A handler that looks up a function in a table by a client value and calls it (`local fn = handlers[action]; if fn then fn(player, payload) end`, also `handlers[action](...)`, `task.spawn`/`pcall`) is a dispatcher. The table's entries become one handler each: fields set in the same script (`handlers.Buy = function ...`, `{ Buy = fn }`) and, across scripts, functions registered through a function that stores into that table (`function PlayerService.onIntent(name, fn) intentHandlers[name] = fn end`, called as `PlayerService.onIntent("BuyHook", function(player, id) ... end)` or with a function name). Each action is analyzed with the payload as its client parameter.
- ARB-020 (High): a client value is the pattern of `string.find`/`match`/`gmatch`/`gsub` (or `s:find(p)` and the other method forms). Luau patterns backtrack, and `string.rep(".-", 8) .. "Z"`, 17 characters, stalls `string.find` for over 30 seconds, so a length limit does not help. `string.find(s, p, 1, true)` and a pattern escaped with `p:gsub("%p", "%%%0")` are safe. ARB-021 (Medium): a client number sizes `string.rep`, `table.create`, `buffer.create` or the limit of a numeric `for` loop with no upper bound (`times = 5e7` makes `string.rep("ab", times)` a 100 MB string). It also flags a client table passed to a recursive function (a deep copy or validator) that has no depth counter, since a table nested hundreds of levels deep makes each walk slow. Neither has a heuristic fallback or a patch.
- ARB-023 (High): a client value stored in saved data (`SetAsync`/`UpdateAsync` values or anything written under a `.Data` field) with no type check, or a client number with no NaN and infinity checks, or a client value used as a key under `.Data` that is not first looked up in a server table (`Catalog[itemId]`, `table.find(SLOTS, slot)`, or `local item = Catalog[itemId]; if not item then return end`). Removing a key (`= nil`) is not reported. An Instance, a table with NaN or nil keys, or an over-deep table makes the next save fail so the older save wins (the rollback dupe), NaN or `math.huge` in a saved number stays for good, and a client that picks its own keys can grow the data past the DataStore size limit (Roblox's client-server guide warns against letting clients add arbitrary keys). Number keys that make a mixed table are not reported, because Roblox's docs don't say that they break a save. A saved currency value is ARB-001's and a saved string ARB-002's, so they are not reported twice.
- ARB-024 (High): client-authoritative damage. A client value is the amount of `Humanoid:TakeDamage` or of a `.Health` write (`=`, `-=`, `+=`), even when clamped, since the client always sends the most the clamp allows. A client-chosen Humanoid (or one found from a client Instance) taking damage is reported too, unless the handler checks the hit on the server (`.Magnitude`, a raycast, `GetPartsInPart`, a distance helper) or where the target lives. Damage read from a server table by a client key (`Weapons[name].Damage`) is server data and is not reported.
- ARB-025 (High): the server calls `Destroy`, `Kick`, `Remove`, `ClearAllChildren`, `BreakJoints`, `SetNetworkOwner` or `SetAttribute` on, or writes `Parent`, `Anchored`, `Value`, `CanCollide` or `Transparency` of, an Instance the client passed or that was found from a client value (`workspace.Builds:FindFirstChild(name)`), with no location check (`IsDescendantOf`, `FindFirstAncestor*`, `x.Parent == folder`, `x == other`, `Players:GetPlayerFromCharacter(x)`, `table.find(allowed, x)`) and no permission check (admin, group rank, allow-list) in the handler. An exploiter can otherwise pass any replicated Instance, other players included.
- ARB-005 (Critical), remote code loading: a client value reaches `require`, `loadstring` or `InsertService:GetObjects`, so the client picks which published code the server runs. `require(Modules:FindFirstChild(name))` picks from a server folder and is not reported; a client-chosen `LoadAsset` id is reported by the provenance tracer below.
- ARB-027 (Medium, Advisory): a client value rebroadcast with `FireAllClients` with no type check, so the server relays crafted tables, huge strings or NaN to every player.
- ARB-028 (High): a client value picks the key of a DataStore or MemoryStore `GetAsync`/`SetAsync`/`UpdateAsync`/`RemoveAsync`/`IncrementAsync`, and the key expression does not include the sender's `UserId` and the value is not looked up in a server list or table first (`table.find(SLOTS, slot)`). One player can otherwise read, overwrite or wipe another player's or a guild's data.
- ARB-029 (High): a client string reaches other players through `FireAllClients`, `MessagingService:PublishAsync` or a `.Text` write without going through `TextService:FilterStringAsync`. Roblox's text-filtering guide makes the developer responsible for filtering any text they don't control and says the experience is removed until filtering is added. A filtered result (`result:GetNonChatStringForBroadcastAsync()`) is not client data, so it is not reported.
- ARB-030 (High): a client value sets the URL of `HttpService:GetAsync`, `PostAsync` or `RequestAsync` (`{ Url = ... }`), so any client can point the game's servers at a host of its choice or spend the experience's shared 500-requests-per-minute HTTP budget. A fixed webhook URL with a client value in the body is not reported.
- Allow-list gates in front of a dispatcher are modelled. When the dispatcher returns unless the action is on a list (`if not table.find(NetContracts.Intents, action) then return end`, `if not ALLOWED[action] then return end`, or the dispatch sits inside `if table.find(List, action) then`), and the list is literal strings (or a `{ Name = true }` set, `table.freeze` included) in the same script or in a field of a required ModuleScript, findings in a registered action that is not on the list are reported as Info, with "Unreachable today" and the list's name at the start of the message. No client can reach the action until someone adds it to the list. A list built at run time does not resolve, and the findings keep their severity.
- Values looked up on the server with a client key (`Catalog[itemId]`) are not treated as client data.
- Findings point at a statement inside the handler, and `target_param` names the exact value (`qty`, `data.qty`).

ARB-003, ARB-004, ARB-006, ARB-015, ARB-019 and ARB-022 are decided per handler by `crates/arbiter-taint/src/ast_rules.rs`, which walks each handler body (and the same-script functions it calls, up to three levels) in source order. Each action behind a followed dispatcher is judged as a handler of its own:

- ARB-003: a trade/claim/redeem/reward handler that yields (`task.wait`, `wait`, DataStore calls) before it takes a lock. A lock is a check-then-set on a shared value (`if busy[player] then return end; busy[player] = true`), a write to a lock-named value, or a call to a lock/acquire helper. A lock in another handler, or a local inside this one, does not count.
- ARB-004: a chest/pickup/collect/harvest handler with no distance check of its own (`.Magnitude`, `:GetPivot()`, `:DistanceFromCharacter()`, a distance/range helper). `ProximityPrompt.Triggered` handlers are skipped, since it is the one event whose activation distance the server checks. ClickDetector clicks, prompt hold events (`PromptButtonHoldBegan`/`Ended`, `TriggerEnded`), DragDetector events and `Touched` get no server check (Creator Docs, "Client-triggered instances"): an exploiting client fires them from anywhere, even with `MaxActivationDistance` or `Enabled` set. One of those that grants value (an economy call or a write to a currency field) or performs a pickup is reported as "Click, prompt-hold or touch reward without a distance check" unless it checks distance itself or runs a server region query (`GetPartsInPart`, `GetTouchingParts`).
- ARB-006: a `ProcessReceipt` callback (assigned or declared) or a `MarketplaceService:BindReceiptHandler(type, handler)` handler that never reads `PurchaseId` (or `TransferRequestId` for Robux transfers), itself or in a function it calls. A `PurchaseId` mentioned elsewhere in the script no longer hides it. ARB-006 also flags a receipt callback that returns `PurchaseGranted` (or `Processed`) inside the failure branch of a pcall'd save (`if not ok then`) or after a pcall'd save whose result it drops: Roblox closes the receipt, so the player paid and loses the grant on rejoin.
- ARB-022: a handler on `PromptProductPurchaseFinished` or `PromptPurchaseFinished` that grants anything (an economy call, a currency write, `SetAttribute`, a `Clone`, an unlock helper or setting a shared value to something truthy) is Critical: Roblox documents that these events do not prove a purchase, and exploiters fire them for items never bought. A grant in `PromptGamePassPurchaseFinished` with no `UserOwnsGamePassAsync` call on the handler's path is High. These handlers are MarketplaceService signals, not Coverage Ledger surfaces.
- ARB-004 (economy variant, Medium, Advisory): a sell/buy/purchase/claim/redeem handler that moves currency and names a world location (stall, counter, NPC, pad, anchor and similar) but never checks the player's distance. Titled "Economy action without a location check"; waive it when the action is meant to work from a menu.
- ARB-019 (Medium): a client-authoritative outcome. A client parameter or payload field with an outcome-like name (timing, cursor, hits, score, accuracy, combo, luck, multiplier and similar) flows, through locals, arithmetic, clamps, same-script helpers (also through `task.spawn(fn, ...)`, and a client value passed into a parameter with an outcome-like name counts too) or an `if` that tests it, into a reward call (`addCash`, `roll`, `grant`, `award`...), a currency or luck field, or `SetAttribute`. Clamping does not help: the client can always send the best value. `target_param` names the value, e.g. `payload.hits`. It is AST-only, with no heuristic fallback, and has no patch.
- ARB-015: every `SetAsync`/`UpdateAsync`/`IncrementAsync`/`RemoveAsync` on a DataStore that is not inside `pcall`/`xpcall`, one finding per call. One `pcall` elsewhere in the script no longer hides the rest, and MemoryStore maps are skipped.
- ARB-031 (Medium): a same-script check that runs before `PromptProductPurchase` on a handler's path and whose name says it is a check (`blockReason`, `canBuy`, `isEligible`, `checkLimit`) is never called on the `ProcessReceipt` path. Roblox calls the receipt for every purchase, including one made from a second prompt or after the checked state changed, so one-time, weekly or level-gated products can be bought past their limit. Game-pass prompts are not checked, since a pass can be owned once. The player has already paid by the time the receipt runs, so the fix is to re-check and grant a fallback, not to drop the purchase.
- ARB-032 (Medium): a handler for a client message whose name has two or more words, one of them done, finish(ed), complete(d), end(ed) or skip (`CinematicDone`, `RaceFinished`, `SkipIntro`), that calls into the script's own functions or changes shared state without reading a clock (`os.clock`, `tick`, `time`, `GetServerTimeNow`, `DateTime.now`, `DistributedGameTime`, or an `elapsed`/`deadline` comparison), in a script that times something elsewhere (`os.clock()`, `tick()`, `GetServerTimeNow()` or `task.delay(`). The server then ends the step whenever the client says so.
- ARB-034 (Medium): `TextService:FilterStringAsync`, `FilterAndTranslateStringAsync` or a `TextFilterResult` getter (`GetNonChatStringForBroadcastAsync`, `GetNonChatStringForUserAsync`, `GetChatForUserAsync`) on a handler's path outside `pcall`. The filter is a web call that can fail.
- ARB-035 (Medium): `HttpService:JSONDecode` outside `pcall` after the handler has changed state (a field write, `SetAttribute`, currency, an economy call or a DataStore write). Bad JSON from the client throws there and leaves the work half done. A decode before any change, or inside `pcall`, is not reported.
- ARB-036 (Medium): an `HttpService` `GetAsync`, `PostAsync` or `RequestAsync` on a remote handler's path (helpers and spawned tasks included) with no clock read and no cooldown, limiter, bucket, budget, lock, debounce or last-request value in its conditions, writes or calls. All of a game's HTTP features share 500 requests per minute. Click, touch and prompt events are skipped. A rate limit applied in a shared dispatcher in front of the handler is not seen, so waive the finding when one exists.
- ARB-037 (Medium): a `TextChannel.ShouldDeliverCallback` that reads `TextChatMessage.Metadata`. The sender's client sets `Metadata` with `TextChannel:SendAsync(text, metadata)`, so delivery decided from it is decided by the sender.

Project-wide and line rules:

- ARB-033 (High): a pcall'd DataStore load (`GetAsync`, `UpdateAsync`, `GetVersionAsync`) that falls back to default data when the pcall fails, in a script that also saves. It is reported when, after `local ok, data = pcall(...)` in the same block, a default is assigned (a table constructor, `data or {...}`, or a call or name that says default, template, new, copy, clone, blank or fresh) and no failure exit follows: `if not ok then` (or `ok == false`) with a `return`, `break`, `error`, `Kick` or a flag set to `true`/`false`, `if ok then ... else <exit> end`, or `assert(ok, ...)`. A load inside a `while` or `repeat` loop counts as retried and is skipped. During an outage, defaults saved over the real data are the classic data-loss bug.

- ARB-026 (High): `MarketplaceService.ProcessReceipt` is assigned in more than one server script, or one RemoteFunction's `OnServerInvoke` is assigned more than once (matched by the instance name, which must appear as a place instance or a quoted name in the script). Roblox runs only the last assignment, so products the other receipt callbacks handle are charged but never granted, and the checks in a replaced `OnServerInvoke` never run. One finding per assignment.
- ARB-005 also catches loaders hidden from simple searches: a bare reference to `getfenv`, `setfenv` or `loadstring` (`local f = getfenv`), a reversed name (`("gnirtsdaol"):reverse()`), and `require(id)` where `id` is a local set to an asset-id number.
- ARB-010 also reports a `.ROBLOSECURITY` session cookie in any script, server scripts included, since anyone with the place file or edit access can read it. Every ARB-010 finding shows the line with the secret replaced by `<redacted secret>`, so reports, SARIF and CI logs never copy it.

When a script does not parse, a handler's callback cannot be resolved, or a handler is too expensive to analyze, that script falls back to the line heuristics (for ARB-006, when a `ProcessReceipt` callback cannot be resolved). `ast_verified` is `true` only on findings the AST engine or `ast_rules` computed; heuristic findings, including every other rule, have `ast_verified: false`. `arbiter patch` labels each patch with both facts, for example `[findings: AST-confirmed, patched Luau parses: yes]`; in `--json` output these are `findings_ast_verified` and `ast_verified`.

### ARB-005 and `InsertService:LoadAsset`

ARB-005 flags obfuscated loaders (`getfenv`/`setfenv`, `loadstring`, byte-escaped `require`), `require(<numeric asset id>)` and `InsertService:LoadAsset`. Games also use `LoadAsset` to load their own models, so for a `LoadAsset` call Arbiter (`crates/arbiter-taint/src/asset_provenance.rs`) traces every value the id can take, through locals, `for k, v in t` loops, function parameters (to every call site in the script, and for a ModuleScript to `Module.fn(...)` calls in every script that names it), `require`d module return values and table fields:

- Every value is a literal in the game's own scripts (a number, or a field of a table of literals that is frozen with `table.freeze` or never written to): the finding is `Info` with `Advisory` confidence. A client-chosen key into such a table (`Ids[color]`) still only picks one of the game's ids, so it counts too. `Info` findings never mark a surface vulnerable, never keep the ledger open, never fail `--fail-on-critical`, are reported to SARIF as `note`, and are never patched.
- Some value comes from a remote handler's arguments (`OnServerEvent`, `OnServerInvoke`, Knit `Client` methods): `Critical`, with `CLIENT_ASSET_ID` in `remaining_taint`.
- Anything else (an attribute, a callback nobody visibly calls, a module required by scripts that were not analyzed, an unfrozen table a script writes to): `Critical`, as before.

Scripts under `Workspace` (free models) and scripts that also contain an obfuscated loader always get `Critical`.

### Patches that need review

`arbiter patch` shows every patch, but `--apply` (and the MCP `apply_patch` tool) only writes the ones that are safe to apply without a person looking. An ARB-005 quarantine patch that comments out a line is review-only when the line returns a value (`return InsertService:LoadAsset(id)`), or when it assigns a name that later lines use, because removing it would break the script that relies on it. Quarantining a backdoor in a free model under `Workspace` stays automatic. Review-only patches are listed with the reason and carry `review_required` in `--json`. `Info` findings get no patch at all.

Diff headers name the script's file on disk, relative to the working directory, so `git apply` works on them even when the game path differs (as in a Rojo project). Scripts inside a place file have no file of their own: `--apply` says why it skipped them (for `.rbxlx` and `.rbxl` alike, apply them in Studio with the Arbiter plugin, or patch the Rojo project the place is built from).

## Confirming findings by running the game

A static finding says a handler *may* be exploitable. `arbiter confirm` checks by running the game. It loads the place or Rojo project, boots its server scripts in a sandboxed Luau VM against a mock Roblox server, joins fake players, and drives every client-triggerable surface the ledger lists, the way an exploiter would: remote calls with hostile values (NaN, infinities, negatives, huge numbers, wrong types, invalid UTF-8), prompts, purchases and their receipts, and two players racing the same action. An exploit counts only when the game's own state shows it, such as a leaderstat, attribute, saved DataStore value or ownership that a fair player could not reach.

```bash
arbiter confirm path/to/game                  # fuzz for 240 s, write replays and a ledger
arbiter confirm path/to/game --budget 60 --seed 7 --players 3
arbiter confirm path/to/game --replay arbiter-replays/RT-001.json   # exit 1 while it still reproduces
arbiter confirm path/to/game --json --fail-on-confirmed             # for CI
```

Each confirmed exploit is written to `--out` (default `arbiter-replays/`) as `RT-NNN.json`: the shortest sequence of player actions and waits that still breaks the game, what changed against a fair run, and the rule it confirms. Shrinking is part of the run, so most replays are one to four steps. The same seed on the same game gives the same result, and `--replay` re-runs a replay to check a fix: it exits `0` once the exploit no longer works. `ledger.json` in the same directory is the Coverage Ledger with each proven surface marked `Confirmed`.

What it confirms, and which rule each maps to:

| Runtime finding | Rule |
| :--- | :--- |
| A client-chosen value sets how much the player earns | `ARB-019` |
| NaN, infinite or negative values reach a stat, or a trade that runs backwards | `ARB-001` |
| A client value makes a DataStore save fail, or a non-finite value is saved | `ARB-023` |
| `ProcessReceipt` grants the same receipt twice | `ARB-006` |
| Something is granted from a purchase-finished signal, which does not prove a purchase, or a game pass is granted without checking ownership | `ARB-022` |
| Two players (or two calls) racing a check-then-change across a yield | `ARB-018` |
| A server call on client input never returns | `ARB-021` |
| An economy value passes 2^53, where numbers stop counting exactly | none |

How a run spends its budget: it explores first, then works out which setup reaches each surface, then probes reward values (statically flagged surfaces first, with three times the time), then purchases, then races, and finally shrinks what it found.

The mock is not Roblox. It models instances, the data model and replication of what players can see, `RemoteEvent`/`RemoteFunction`, ProximityPrompt and ClickDetector, a virtual-time scheduler (`task`, `wait`, `Heartbeat`), DataStores (with Roblox's limits on keys, sizes and stored values), MemoryStore, MarketplaceService (receipts, passes, `PromptGamePassPurchaseFinished`), and about thirty other services at the level server scripts use them. Physics, rendering and client scripts are not run. A replay that reproduces here is strong evidence, but check it in Studio before you rely on it, and a surface the runtime did not confirm is not proven safe: the static status still applies.

Environment variables for working on the runtime: `ARBITER_RUNTIME_DEBUG=1` prints each phase, the probes tried and the surfaces reached, and `ARBITER_RUNTIME_PROFILE=1` profiles each script thread (`cargo run --release -p arbiter-runtime --example profile -- path/to/game` times a fresh world). The tests in `crates/arbiter-runtime/tests/fixtures/` are small Rojo games, one per finding kind plus a safe shop that must confirm nothing.

## Coverage Ledger

`arbiter ledger` lists every client-triggerable surface with a status:

| Status | Meaning |
| :--- | :--- |
| `Confirmed` | `arbiter confirm` reproduced an exploit through this surface; the entry's `replay` names the replay file that proves it |
| `Vulnerable` | An unwaived finding lies inside this surface's handler code |
| `Waived` | Every finding inside the handler is waived |
| `VerifiedSafe` | A handler was found and analyzed, and nothing was reported inside it |
| `DispatcherUnresolved` | The handler passes client input on to a function it looks up in a table, and no entries of that table were found, so the code that really handles the input was not checked |
| `NoHandlerFound` | The remote, prompt, IDL event or packet definition exists, but no server handler for it was found in the scanned sources, so nothing about it was verified |

Each action behind a followed dispatcher gets its own row, named `<Remote>:<Action>` (`Intent:BuyHook`) and placed at the registration, so a bug in one action marks that action `Vulnerable`. Surfaces are named by the remote instance, not the local that holds it: `local intent = Net.remote("Intent")` (a helper called with one string), `WaitForChild("Intent")`, `Remotes.Intent` and `Remotes["Intent"]` all give `Intent`. Remotes declared in a contracts table that a helper turns into instances (`ClientToServer = { Intent = "RemoteEvent" }`) are listed as definitions when the table's name says the client sends on it (`ClientToServer`, `ToServer`, `C2S`, `Inbound`, `FromClient`); server-to-client tables are skipped.

Findings are attributed to the handler whose lines contain them, or whose surface sits on their line (an action registered by function name), not to every surface in the same file. Packet and IDL definitions and place instances take the status of the handler with the same name. `unattributed_findings` counts findings in handler scripts that sit outside every handler (module-level code, for example). `all_resolved` requires zero vulnerable surfaces, zero unresolved dispatchers, zero unattributed findings and, in a ledger written by `arbiter confirm`, zero `Confirmed` surfaces. `Info` findings count toward none of these. `--strict` fails when `all_resolved` is false, and `--require-handlers` fails on any `NoHandlerFound` surface.

## CI usage

```bash
# Only report findings in files changed since main (committed, staged, unstaged, and untracked)
arbiter scan . --diff origin/main --fail-on high

# SARIF for GitHub code scanning (relative URIs, security-severity, rule metadata).
# The report is written even when a finding makes the exit code 1.
arbiter scan . --diff origin/main --fail-on high --format sarif --compact > arbiter.sarif
```

`--fail-on critical|high|medium` exits `1` when an unwaived, non-advisory finding is at that severity or above (`Info` never counts). `--fail-on-critical` is the same as `--fail-on critical`. Without either, findings never change the exit code. `--compact` drops JSON and SARIF whitespace. `--show-waived` lists each waived finding with its reason and expiry in human output.

`--diff` still loads every script, so module following and cross-script checks see the whole game; only findings in changed files are reported. Changed files are read from git with NUL separators, so names with spaces or newlines are matched exactly. A change to the target's `arbiter.toml` puts the whole target in scope, because configuration changes how every script is judged.

`--diff` exits with code `2` when git cannot resolve the base ref, or the path is not in a git repository, so a typo can never turn into a silently clean scan; the error names the ref rather than printing git's own output. Human output counts both the scripts loaded and the scripts changed since the base ref, and says so plainly when none changed. For a place file, all of its findings are in scope when the file itself changed.

## Inline waivers

```lua
-- arbiter-ignore ARB-007: legacy lobby prompt, tracked in #123 expires=2027-06-01
local ack = PromptRemote:InvokeClient(player)

local x = r:InvokeClient(p) -- arbiter-ignore ARB-005, ARB-007: reviewed
```

A waiver is a Luau line comment: text inside a string or a block comment never waives anything. A comment at the end of a line covers that line only; a comment alone on its line also covers the line directly below it. Rule ids must match exactly (`ARB-0050` is not `ARB-005`). `expires=` must be a real calendar date, `YYYY-MM-DD`, and is inclusive through that UTC date; an empty `expires=` is malformed, not permanent; once the date has passed (UTC), or if the date is malformed, the finding is reported again with a note. Set `ARBITER_TODAY=YYYY-MM-DD` to pin the date in reproducible CI runs.

## `arbiter.toml`

Placed next to the scanned file or at the root of the scanned directory:

```toml
# Calls that fully validate client input. The AST engine treats the values passed to
# (and returned from) these as sanitized; the heuristic fallback suppresses
# ARB-001/ARB-002 when one is called on the reported value. `t.*` and `Guard.*`
# library checks are credited for what they actually check instead.
sanitizers = [
    "Validate.number",
    "Validate.playerName",
]
conservation = ["Coins", "Gems"]

# Upper bound for generated ARB-001 guards (`qty > 500`). Without it, the guard
# rejects non-numbers, NaN, infinities, non-positive and fractional values, but sets
# no game-specific cap.
max_quantity = 500
# Length limit for generated ARB-002 guards (`#name > 50`). Default: 100.
max_string_length = 50
```

## MCP tools

`scan_place`, `list_rules`, `generate_patch`, `apply_patch`, `generate_fuzz_harness`, `check_ledger`, `get_security_guide`, `redteam_plan`, `redteam_explorer_harness`, `redteam_verify_poc`.

Every tool carries MCP annotations. All of them are read-only except `apply_patch`, which writes to disk. Paths under system directories are refused. Set `ARBITER_MCP_ROOT=/path/to/projects` to confine every tool to one directory tree.

## Applying patches safely

`patch --apply` regenerates patches from the files as they are now and checks every target before it writes anything: the patch must parse, must not be review-only, and the file must be a writable regular file whose bytes still match what was scanned. Symlinks are refused, and on Unix so is a file with more than one hard link, since either could make the patch rewrite a file outside the project. Each patched file is staged beside its destination, the target is checked once more, and the staged file is renamed into place, keeping its permissions. A rename is atomic, but a batch across directories is not one transaction.

## Performance

Release builds strip symbols (`cargo build --release --locked --bin arbiter`). A running MCP server keeps the last `scan_place` result for one small Luau file with default configuration and serves it again only when the freshly loaded graph and the format are identical, so a same-length edit is never served stale; files with waivers are never cached, because a waiver can expire while the server runs. A directory walk stops with an error (exit `2`) beyond 32 levels, 250,000 files or 25,000 source files, rather than reporting a partial scan as clean. `benches/` holds the comparison harness (`benches/compare.py`, `benches/measure.c`) and its results.

## Robustness

Arbiter scans untrusted free models, so a hostile script must not be able to crash it. The `full_moon` parser is recursive and overflows the stack on deeply nested input. A release build dies at a few hundred nested blocks on an 8 MB stack. Every parse therefore goes through `arbiter_taint::luau_parses`, which estimates nesting lexically and rejects input deeper than Roblox's own Luau parser accepts (~1000 levels). Anything non-trivial is parsed on a dedicated large-stack thread.
