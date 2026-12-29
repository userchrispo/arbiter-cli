# Arbiter data flow

This map describes the pinned main at `5b60499` and the separate [10WH proposals](10WH-LEADERBOARD.md). Check the command's PR or `arbiter --help` for availability in a given build.

```text
local files or place → arbiter-dom → ProjectGraph
                                       │
                          ┌────────────┴────────────┐
                   arbiter-adapters           optimize (proposed)
                   + arbiter-taint            selected Luau ASTs
                          │                         │
                   ScanReport                 ranked static leads
                   ├─ CLI review / baseline / thresholds / SARIF
                   ├─ MCP stdio replies
                   ├─ arbiter-patcher → preview → explicit writes
                   └─ arbiter-fuzzer → legacy test artifacts

Developer Console → Script Profiler export → hotspots → CPU rates and changes
Studio playtest → Heartbeat + optional client frame samples → local Studio comparison
                                           └→ optional JSON → profile → p95 gate
```

The last two lanes read separate captures. They share no clock, and their metrics cannot be attributed to each other automatically. None of the performance commands require HTTP, a service account, a database or an always-running daemon.

## Loading and scope

- The CLI resolves `--diff` to a local commit. It gathers tracked and untracked paths with NUL delimiters. A changed root configuration expands the review to the full target. The loader still walks and counts entries before filtering. It skips dependency folders, does not follow nested symlinks, and stops beyond 32 levels, 250,000 files or 25,000 sources. Directory traversal order determines script IDs.
- `arbiter-dom` decodes binary or XML places and models into a temporary WeakDom. Extraction keeps script source, execution context, names, paths, disabled state, selected interactions and server authority. Other graphics and physics properties disappear at this boundary. The loader can hold the decoded tree and copied source simultaneously. File counts do not limit decompressed size.
- Source trees use filename and path heuristics. A Rojo manifest marks the source format. It is not a full Rojo resolver. Direct `.lua` and `.luau` files use different path metadata from a tree. Directory source decoding replaces invalid UTF-8. A single target or configuration can still change between filesystem reads. #16 uses an exact Workspace folder component and considers the selected directory. For a single absolute file it discounts ancestors above the working directory only when a regular Git or Rojo marker identifies that directory as a project root. This changes some inferred paths and fingerprints. Confirm ambiguous results against a saved place.

## Security analysis

`arbiter-adapters` discovers schema declarations, script handlers and remaining DOM surfaces. `arbiter-taint` checks enabled scripts using text patterns and lazy Luau syntax verification. It processes inline waiver comments against UTC, orders findings and associates them with interactions by script path. Multiple interactions can share findings. Identically named instance paths may be ambiguous. The ledger's historical `VerifiedSafe` means no matching finding.

`arbiter-cli` owns new-process execution. Its baseline is a sorted multiset of fingerprints. A duplicate consumes one saved occurrence. Human and Markdown reports summarize findings. JSON can contain source lines. Compact JSON removes formatting. SARIF builds a JSON value in memory.

`arbiter-mcp` is a sequential newline-framed JSON-RPC process. A client can have outstanding requests. The process revalidates paths and loads fresh inputs. Set `ARBITER_MCP_ROOT` to a trusted development directory and grant only the tool access your client needs. The existing single-document response cache skips waiver-bearing files. The proposed directory cache reuses per-script work and rebuilds the global report. Treat responses and in-process excerpts as private. There is no persistent index or file watcher. The separate summary option in #14 runs a fresh scan, sending only count maps and ledger totals on success. #15 caps each request at 1 MiB before the line feed. This covers the input envelope only. Report size and project memory are separate concerns.

`arbiter-patcher` generates per-finding or merged proposals. Applying a merged proposal stages adjacent files and rechecks bytes before individual renames. No cross-file transaction or automatic rollback exists. Review changes on a clean branch and keep a backup. Syntax checks do not guarantee equivalent behavior. The performance workflow never invokes patch application. The legacy `arbiter-fuzzer` artifact generator is outside the performance pipeline.

## Runtime boundaries

The existing plugin's paired trace and editor controls refer to a loopback service on port 49122. This repository does not supply that service. MCP stdio is a different protocol. Leave pairing and legacy automation disabled for profiling. The proposed Heartbeat recorder has a finite lifetime, reads optional Stats snapshots at the endpoints and separately samples client FrameTime, and exports via a text box. It summarizes up to 1,200 intervals after stopping. A comparison needs only one explicitly saved local summary with 24 chart maxima. Clearing it writes a false marker to distinguish deletion from an unavailable setting. A saved bridge token requires manual pairing in each new session. Active tracing or pairing blocks recording. The separate CPU importer accepts Roblox export files directly. Neither requires instrumentation inside a published place.

The rendering estimate uses the reciprocal of mean sampled frame duration. Any missing, failed or invalid read disables the FPS estimate for that recording. The reader validates the optional client-only sum against the interval count. A Heartbeat can miss a rendered frame or sample one twice. Plot bars remain maxima of simulation intervals. The chart and render estimate answer different questions.

## Optional Studio editing boundary

The release builder embeds one explicitly supplied local module. The standalone source omits the Optimize button. In a bundle, selection or a BaseScript query starts only on a click in Edit mode. The query itself materializes a Studio list. The review loop caps entries at 512, scripts at 128 KiB each and eligible source at 4 MiB, and yields between groups. The recognizer accepts only a narrow form of Workspace membership. It never executes project text. It returns a line, changed condition and full proposed buffer. No persistent script cache or HTTP connection is needed.

Apply and Restore require the same object, ancestor identities, path, source, mode and permission checks. The non-yielding UpdateSourceAsync callback repeats those checks because Studio can retry against a more recent buffer. A conflict cancels by returning nil. The plugin uses ChangeHistoryService and retains the last source pair in memory for guarded restoration. An unsuccessful readback leaves a recovery option. Studio Undo and a separate saved project are essential if that session ends. A valid edit could still have different semantics in a game with altered globals or restricted visibility. The workflow never changes animation, physics or quality settings.
