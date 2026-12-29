# What to verify next

The immediate release decision is whether the independent [10WH changes](10WH-LEADERBOARD.md) preserve the reports and help a real editing session. Each can be reviewed or reverted separately. None needs access to a production game.

## Before recommending Studio budgets

1. **Native capture validation.** In an authorized private place on Studio for Windows and macOS, run a client, server and Run session. Compare Heartbeat samples with MicroProfiler over the same action. Verify pause, unload, cancellation, clipboard length, no HTTP when unpaired, and no changes to saved scripts or instances. Test the UI with existing plugin settings. Record the Studio and plugin versions.
2. **Optional edit review.** In a saved private copy verify membership queries and native Folder measurements, live editor conflicts during retries, disabled and sandboxed targets, undo and restore after a read failure. Confirm that normal hierarchy visibility holds. Check Script Analysis, streaming and animation. Leave the optional rule out of a release if applicability or recovery is uncertain.
3. **Observer cost.** Alternate unloaded, idle, recording and export runs on the same hardware. Measure endpoint reads, UI, JSON encoding, callback time and retained memory after teardown separately. Reject the design if recording changes the performance decision. The mock cannot settle this.
4. **Device and gameplay checks.** Record a camera path, animation transitions, collision outcomes, purchase and rejoin sequence. Repeat on representative low-end mobile hardware and desktop with fixed quality. Check player-count scaling, delayed and dropped traffic, and sandbox DataStore throttling. Compare exact behavior before adopting any game-side change.
5. **Calibration.** Compare repeated unchanged captures before setting CI tolerances. Record OS, device, graphics, revision, client/server side, frequency, warmup, player count and action outside the exported JSON. A single failure should trigger investigation.

## Before the next release

- Repeat the [combined checkout](BENCHMARKS.md) at the then-current main. Check policy migration, path-sensitive baseline changes, the MCP request cap and session pairing. Never reclassify changed diagnostic output as a performance win.
- Decide whether the summary projection can use the same raw directory analysis as a full request when both branches land. Benchmark first request, saved edits, cache pressure and emitted bytes. Ensure privacy and UTC-dependent results still match.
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
