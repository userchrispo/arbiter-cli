# Compare recorded Luau CPU costs

Use this when a playtest slows down and you need to choose a function to inspect first. The input comes from Roblox's [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler). No plugin or running game is needed to read a saved export.

1. In Developer Console open **ScriptProfiler**, select **Client** or **Server** and start a recording. Start with the default 1 kHz. Higher frequency adds overhead. Leave live polling off for both captures.
2. Repeat a controlled action such as one lap of a track. Stop and **Export** the session locally. Save the revision, recording side, quality, device, player count and sampling settings alongside it.
3. Change one thing. Capture the same action again. Inspect the current leaders, then the largest increases.

```sh
arbiter hotspots after.json --baseline before.json
arbiter hotspots after.json --baseline before.json --growth --limit 5 --format json
```

## Try the synthetic pair

```sh
arbiter hotspots examples/cpu-after.json --baseline examples/cpu-before.json --growth
```

In the example, `Workspace.Track:31` (`updateSigns`) goes from 30,000 µs over 10 s to 160,000 µs over 20 s. That is **3 → 8 ms of CPU per recorded second**. The more expensive `advance` still uses 9 ms/s, down from 10. The growth report singles out `updateSigns`. Inspect callers in Script Profiler's Callgraph, confirm the issue in repeated captures and check frame timing in MicroProfiler. A larger sample can reflect a busier scene or a different execution path.

## Interpretation and limits

- The importer reads the version 2 Functions view. It uses `TotalDuration` in microseconds divided by the session interval in milliseconds. Units cancel to ms/s. It ignores Nodes and Categories. Caller and callee durations can overlap. Summing rows can double count time. Sleeping threads, frame latency and GPU cost require other evidence.
- Deltas require a unique source, positive line, name (if supplied) and flags tuple in both exports. Flags distinguish native code and plugins. Missing locations, duplicate tuples, shifted lines, changed flags, C calls and new functions can be unmatched. Inspect those in the default report. A shared location can still refer to changed code. The export cannot establish that recording conditions matched.
- Output is limited to 10 rows by default, up to 100. Ties preserve input order. JSON `functions` counts all current entries, `compared` counts matches before filtering, and `eligible` counts entries after the growth filter and before truncation. A null delta means no comparison. Tiny positive changes can round to zero in terminal output.
- Each file can contain up to 16 MiB, 100,000 entries and 4 KiB per source or name. Use a shorter session if a limit is exceeded. Use the original JSON export with integer timestamps and durations. Input or output errors exit 2. A successful comparison exits 0 even if a cost increased. No significance claim is made.
- All processing is local. Reports can contain private function names and player-specific paths. Inspect them before sharing. Reproduce importer timings on Linux with `python3 benches/hotspots.py target/release/arbiter` after a release build.
