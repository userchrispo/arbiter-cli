# What to verify next

The first [10WH changes](10WH-LEADERBOARD.md) landed in main through `671e7d3`. The next release decision depends on native Studio tests with real games. Use development copies and test accounts.

## Before publishing the skill and playtest comparison

1. Test discovery and removal in current Cursor, Antigravity and Claude Code on Windows and macOS. Confirm that Claude Desktop users follow the connector instructions. Check project trust settings and Git line endings. Codex discovery passed on Linux.
2. Replay a small private project with a developer who has never used Arbiter. Check whether they can distinguish a possible source issue, a measured pause and a confirmed improvement. Test absent commands, no checked scripts and ambiguous CPU locations.
3. Compare at least three matched runs per build on a desktop and a constrained device. Preserve raw exports locally. Include unchanged controls. Validate the longest pause separately from typical FPS. Inspect differences in visuals, state, input and animation before accepting an edit.

## Before recommending Studio budgets

1. **Native capture validation.** In an authorized private place on Studio for Windows and macOS, run a client, server and Run session. Compare Heartbeat samples with MicroProfiler over the same action. Verify pause, unload, cancellation, clipboard length, no HTTP when unpaired, and no changes to saved scripts or instances. Test the UI with existing plugin settings. Record the Studio and plugin versions.
2. **Optional edit review.** In a saved private copy verify all five edits with representative inventory sizes, native Folder measurements, live editor conflicts during retries, disabled and sandboxed targets, undo and restore after a read failure. Confirm that normal hierarchy visibility holds. Check Script Analysis, streaming and animation. Leave a rule out of a release if applicability or recovery is uncertain.
3. **Observer cost.** Alternate unloaded, idle, recording and export runs on the same hardware. Measure endpoint reads, UI, JSON encoding, callback time and retained memory after teardown separately. Reject the design if recording changes the performance decision. The mock cannot settle this.
4. **Device and gameplay checks.** Record a camera path, animation transitions, collision outcomes, purchase and rejoin sequence. Repeat on representative low-end mobile hardware and desktop with fixed quality. Check player-count scaling, delayed and dropped traffic, and sandbox DataStore throttling. Compare exact behavior before adopting any game-side change.
5. **Calibration.** Compare repeated unchanged captures before setting CI tolerances. Record OS, device, graphics, revision, client/server side, frequency, warmup, player count and action outside the exported JSON. A single failure should trigger investigation.

## Before distributing the AI helper

1. Test first launch, keyboard navigation, high display scaling and copying on Windows and macOS. Check both launchers and Python installation guidance. Confirm both configuration locations with current clients. Use test profiles with existing tools and verify restore.
2. Test client pairing, restart, revocation and question replacement in Claude Desktop, Claude Code and Antigravity on a trusted device. Use an authorized test account for each hosted provider. Check local Ollama with outbound access disabled. Record consent, actual model latency, failure handling and retention policy. Never commit credentials.
3. Exercise the handoff with the packaged plugin in Studio. Confirm HTTP permissions, the exact preview, no unintended requests, cancellation, no prior timings in edit questions and no execution of returned text. Test offline operation without installing Python.

## Before the next release

- Repeat the [combined checkout](BENCHMARKS.md) at the then-current main. Check policy migration, path-sensitive baseline changes, the MCP request cap and session pairing. Never reclassify changed diagnostic output as a performance win.
- Decide whether the summary projection can use the same raw directory analysis as a full request now that both paths are available. Benchmark first request, saved edits, cache pressure and emitted bytes. Ensure privacy and UTC-dependent results still match.
- ARB-003 still uses script-wide keywords and yield sites. It cannot establish a specific interleaving or a numeric concurrency multiplier. Review the existing message and calibrate scope before making handler-level assertions. Downstream tools can depend on the existing text.

## Next engineering experiments

| Observation | Next experiment | Acceptance test |
| --- | --- | --- |
| Fresh and config-changed MCP requests can slow down. File reads and full JSON remain. | Replay anonymized, consented saves including renames, changing configuration and long sessions. Separately time file loading, serialization and CPU. | Preserve whole-report equivalence, UTC waivers and bounded retention. Require a repeatable benefit including misses before adding more cache state. |
| Sampled functions and static sites have different locations. | Try an explicit user-supplied Rojo map and revision metadata. Distinguish aliases, duplicate names, multiple closures and moved definitions. | Explain every join and report unmatched records. No guessed blame or token collection. |
| Static ranking is calibrated on fixtures. | Compare against sampled CPU profiles and manually reviewed false positives across diverse developer-owned projects. | Measure top-five precision and missed high-cost sites. Avoid widening rules on the basis of one game. |
| A generated XML hierarchy takes more time than a tiny binary demo. | Compare matched binary and XML versions of the same hierarchy. Investigate bounds on decoded bytes and deep nesting before selective decoding. | Identical paths, metadata, disabled scripts, duplicate names and errors. No silent partial scans. |
| A valid sanitizer can suppress two checks across its entire script. | Evaluate lexical and handler-scoped calls with explicit migration fixtures. | Preserve intended custom validation and flag ambiguous scope. No automatic permission to trust a helper. |
| A workbench bridge is absent here. | Evaluate whether consented local file export is a bottleneck in real sessions before adding a service or dashboard. | Require an explicit use case, bounded data, local authorization and measurable workflow benefit over the existing profiler tools. |

## Deliberate exclusions

No production instrumentation, automatic gameplay rewrites, visual quality reduction or animation throttling. No claimed FPS win from a faster CLI. No automatic causes assigned from coincident spikes. Roll back manual experiments from a known-good source revision and saved place if timing or experience changes adversely.
