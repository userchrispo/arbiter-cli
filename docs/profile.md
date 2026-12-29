# Compare Studio playtests

Use `arbiter profile` to check whether a repeatable action has slower Heartbeat intervals after an edit. This command reads a local JSON file. It never runs a game or rewrites scripts.

## Try the CLI first

Build from this checkout with Rust and Cargo. On Windows, use `target\release\arbiter.exe`.

```sh
cargo build --locked --release --bin arbiter
target/release/arbiter profile examples/heartbeat-before.json --fail-on-budget
target/release/arbiter profile examples/heartbeat-after.json --baseline examples/heartbeat-before.json --max-p95-increase-ms 1
```

Both files are synthetic. The first check exits 0. The second reports p95 rising from 16.67 to 18.50 ms and exits 1. The worst interval in the second file starts 583.45 ms into the capture and lasts 50.3 ms.

## Collect your own data

1. Review [the plugin source](../studio-plugin/ArbiterPlugin.server.luau). Follow Roblox’s [Save as Local Plugin](https://create.roblox.com/docs/studio/plugins#save-plugin-script) instructions in a **disposable blank place**. Paste the source into a Script in ServerStorage, save it as a local plugin, then remove the temporary Script. Keep the plugin out of your game and Rojo project.
2. Open a local development copy of your place. Start **Test** or **Run**, let assets load and select one [Studio simulation context](https://create.roblox.com/docs/studio/testing-modes). Open the Arbiter toolbar panel. Leave pairing and the separate trace recorder off.
3. Click **Record Heartbeat (local)** and repeat a specific action, such as opening the inventory, scrolling a page and closing it. Click **Stop Heartbeat** after at least 100 frames, or let it stop at 1,200 (about 20 seconds at 60 Hz). Avoid pausing, switching views or closing the panel.
4. **Before ending Play**, click inside the JSON box, select all and copy. Paste into a local UTF-8 text file named `before.json`. A new recording clears this box. Run `arbiter profile before.json` to check the file.
5. Repeat with the edited game, matching device, graphics level, camera path, input sequence, player count, duration and warmup. Save `after.json`. Collect several pairs and alternate order. Inspect animation, input, game state and visual quality in each run. Keep edits only if behavior and quality hold.

```sh
arbiter profile after.json --baseline before.json
arbiter profile after.json --budget-ms 33.34 --fail-on-budget --format json
arbiter profile after.json --baseline before.json --max-p95-increase-ms 2 --format json
```

## Read the report

- [RunService.Heartbeat](https://create.roblox.com/docs/reference/engine/classes/RunService#Heartbeat) fires after simulation. Arbiter discards the setup interval, rounds `deltaTime` to microseconds, then reports the observed cadence as count divided by elapsed time. A rendered frame, CPU cost and GPU timing each require their own measurement. Studio can skew device performance.
- Percentiles use the nearest rank, rounded up. The default 16.67 ms budget approximates 60 Hz. A 33.34 ms budget approximates 30 Hz. These targets do not emulate mobile hardware. The report counts intervals strictly above the budget and above twice that budget. The first longest interval has a one-based position and offset from capture start.
- [Stats](https://create.roblox.com/docs/reference/engine/classes/Stats) snapshots at start and finish are optional. Memory is the OS-reported session total in MB. Instance count includes objects outside the visible scene. DataReceiveKbps and DataSendKbps are the engine’s approximate aggregate readings at those points. These two samples cannot establish a leak, sustained bandwidth, or cost per player.
- A missed budget tells you where to investigate. Repeat the action in [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler) and inspect slow frames for task, rendering and physics work. For sampled script CPU and call sites, record a separate [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler) session. Neither export is an Arbiter Heartbeat file. Confirm client results on the intended hardware.
- The comparison rejects different Studio contexts. It cannot verify game identity, device or workload. A change in p95 for one pair is an observation. Establish a local noise range before using it to gate releases.

## CI and file format

Both limits are opt-in. `--fail-on-budget` checks current p95. `--max-p95-increase-ms` requires `--baseline` and checks the signed current minus baseline p95 in milliseconds. An equal value passes. Use both flags to require both checks. The CLI always emits the requested report for completed checks. Exit 0 means no requested limit failed, 1 means a limit failed, and 2 means an argument, input or output error. For automation, parse `--format json` and retain only trusted, reviewed baselines.

Each file is limited to 64 KiB. The schema is `arbiter.heartbeat.v1`, context is `client`, `server` or `run`, and `frames_us` holds 100–1,200 positive integer intervals up to 600 seconds each. Optional `start` and `finish` objects contain `memory_mb`, `instances`, `data_receive_kbps` and `data_send_kbps`. Unknown fields, negative metrics and unsupported versions fail. [Example input](../examples/heartbeat-before.json).

## Privacy, limits and recovery

Recording is off by default. It adds a Heartbeat listener and a RunState listener only during capture. It disconnects on completion, cancellation or plugin unload. The recorder takes two Stats snapshots, never walks the scene and never sends a request. The export contains no player identifiers, source, place name, or token. Review telemetry before sharing.

The existing plugin has separate loopback features for paired sessions. Previously saved credentials can enable those features. For an unpaired session, clear the token and click **Pair** to save the empty value before testing. HTTP access is unnecessary for recording. Disable or remove the local plugin in Studio and discard saved files to remove this workflow.

If recording is unavailable, update Studio, enter a running playtest and choose a single simulation context. Pause, Stop, panel closure and invalid intervals cancel the current capture. For an incomplete copy, retry with a shorter recording and select the entire JSON field. Omitted Stats mean the read was unavailable or invalid. Do not substitute zero.

## Reproduce the overhead check

On Linux with Python 3.9+, cc and the [Luau CLI](https://github.com/luau-lang/luau), run from the checkout root after the release build.

```sh
cargo test --locked --release -p arbiter-cli --test profile
python3 benches/profile.py target/release/arbiter --luau /path/to/luau
```

The harness loads the actual plugin into a mock host. It exercises opt-in, interruption, stale callbacks, missing metrics, failure to encode, automatic stop and teardown. It passes a synthetic full-size export through the Rust reader twice per process. One warmup is discarded. The callback comparison alternates the order of idle and recording runs and times 200 batches of 1,199 mock events per sample. It excludes setup, Stats reads, teardown, encoding and GUI work.

Linux x86-64, Rust 1.101.0 release, Luau CLI `658989e`, 21 measured samples. The mock export held 1,200 intervals in 7,443 bytes. The JSON comparison report used 1,371 bytes.

| Synthetic measurement | Median | Population standard deviation |
| --- | ---: | ---: |
| Mock signal, recording off | 44.023 ns | 8.235 ns |
| Mock signal, recording on | 108.443 ns | 22.008 ns |
| Difference within each pair | 64.275 ns | 20.465 ns |
| CLI comparison wall time including startup | 1.589 ms | 1.006 ms |
| CLI CPU time | 1.417 ms | 1.034 ms |
| CLI peak RSS | 2,652 KiB | 55.903 KiB |

These timings only cover the standalone Luau mock and Linux CLI. Studio interaction and device overhead remain untested. To check actual overhead, repeat a fixed route with the plugin disabled, installed and idle, then recording. Use Studio’s Script Profiler to inspect plugin calls and MicroProfiler to check frames around capture start and stop. Repeat on supported Studio platforms before adopting a gate.
