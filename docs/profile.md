# Compare two playtests in Roblox Studio

Use the **Arbiter** toolbar button to answer a simple question. After a change, did the game spend less time waiting between updates? You can use the whole comparison panel without a terminal, account token, HTTP permission or changes to your place.

| First run | After repeating the same action |
| --- | --- |
| ![Three steps to try a playtest](playtest-start.png) | ![Two timing cards and the longest gaps throughout each run](playtest-comparison.png) |

These are simulated layouts of the plugin's own controls, with approximate fonts. The comparison uses the two synthetic example files, slower run first. No Roblox game or device was profiled for this illustration.

## Install locally

1. Save a copy of [the plugin source](../studio-plugin/ArbiterPlugin.server.luau) named **Arbiter.lua**. Use the raw file, with no extra `.txt` extension. Review it before installing. In Studio open **Plugins → Plugins Folder**. Keep that folder open, save your work and close Studio.
2. Put the single **Arbiter.lua** file directly in that folder. Move an old copy outside the folder before replacing it. Keep the file out of the game, Explorer and any Rojo source directory.
3. Reopen Studio and choose **Arbiter** on the Plugins toolbar. If the button is missing, check the file extension and local plugin settings. Use an up-to-date Studio build. Roblox documents the [single-script .lua format](https://github.com/Roblox/creator-docs/blob/main/content/en-us/reference/engine/classes/PluginDebugService.yaml#L175-L177) and [an alternative local install](https://create.roblox.com/docs/studio/plugins#save-plugin-script). Use a disposable blank place for that alternative.
4. Leave **Advanced • Studio bridge** unpaired. The separate bridge requires a local app and can edit game scripts. It is unnecessary for comparing playtests.

## Try one change

1. Start **Play** in a development copy. Wait for the scene to load. Press **Record playtest**. Do something repeatable, such as opening the shop, scrolling once and closing it.
2. Choose **Stop and review** after a few seconds. The first update is skipped. Arbiter needs 100 updates and stops automatically at 1,200. Pausing, closing the panel or stopping Play during recording cancels the measurement. You can also use a single server or Run context.
3. Choose **Save as Before** while still in Play. This saves one small summary in your local Studio plugin settings. It is shared across places. No script, player name, place identifier, raw capture or Stats snapshot is in this setting.
4. Stop Play and make one change. Repeat the same test with the same device, view, graphics settings, warmup and duration. Select **Record another run**. The panel compares the two results. It refuses a different [simulation context](https://create.roblox.com/docs/studio/testing-modes). It cannot tell if you changed places, hardware or actions.
5. Repeat several times. Keep the change only if timing improves consistently and the animation, controls, state and effects still behave correctly. Choose **Clear Before** before switching games or saving a different reference. If a save fails, close extra Studio windows and retry. Studio settings can race across open windows.

## What changed?

- **Before** and **This run** show the 95% mark. At least 95 out of every 100 updates arrived within that time. Smaller values mean shorter waits at that point in the distribution. A millisecond is a thousandth of a second.
- **Shorter waits** means this mark fell. **Longer waits** means it rose. **Mixed results** means another indicator moved in the opposite direction, such as a longer single pause or more updates missing a target. Changes smaller than 0.01 ms are displayed neutrally. This reflects display precision. Even a larger difference can be normal variation.
- Tall bars show longer pauses. Each row splits the updates into 24 consecutive groups and shows each group's longest gap. Both rows use the same scale. The groups align by progress through the update count, not by a shared clock.
- The **Goal** button compares the share of intervals over 33.34 ms or 16.67 ms. Switching goals changes only the displayed threshold. It never changes how fast your game runs. A pause can have many causes. Inspect the same action in MicroProfiler before changing code or settings.
- To uninstall, clear the saved summary, close Studio, remove **Arbiter.lua** from the Plugins folder and discard local exports. The cleared setting contains only an empty marker.

## Optional CLI export

Use **Show recording data** after a completed run. Copy the selected JSON before leaving Play or starting a new recording. Save it in a UTF-8 file. Repeat for the other run. These files can also be checked automatically.

Build from this checkout with Rust and Cargo. On Windows, use `target\release\arbiter.exe`.

```sh
cargo build --locked --release --bin arbiter
target/release/arbiter profile examples/heartbeat-before.json --fail-on-budget
target/release/arbiter profile examples/heartbeat-after.json --baseline examples/heartbeat-before.json --max-p95-increase-ms 1
```

Both files are synthetic. The first check exits 0. The second reports p95 rising from 16.67 to 18.50 ms and exits 1. The worst interval in the second file starts 583.45 ms into the capture and lasts 50.3 ms.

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

The existing plugin has separate loopback features for paired sessions. A remembered token requires explicit pairing in this session. Local recording and the paired bridge or trace recorder cannot run together. To disconnect an active session, clear the token and click **Pair**. HTTP access is unnecessary for recording. Disable or remove the local plugin in Studio and discard saved files to remove this workflow.

If recording is unavailable, update Studio, enter a running playtest and choose a single simulation context. Pause, Stop, panel closure and invalid intervals cancel the current capture. For an incomplete copy, retry with a shorter recording and select the entire JSON field. Omitted Stats mean the read was unavailable or invalid. Do not substitute zero.

## Reproduce the overhead check

On Linux with Python 3.9+, cc and the [Luau CLI](https://github.com/luau-lang/luau), run from the checkout root after the release build.

```sh
cargo test --locked --release -p arbiter-cli --test profile
python3 benches/profile.py target/release/arbiter --luau /path/to/luau
```

The harness loads the actual plugin into a mock host. It checks single-sample and mixed comparisons, both budget settings, local settings round trips, malformed data, read and write failures, offline startup with an old token and stale bridge responses. It exercises opt-in, interruption, stale callbacks, missing metrics, failure to encode, automatic stop and teardown. It passes a synthetic full-size export through the Rust reader twice per process. One warmup is discarded. The callback comparison alternates the order of idle and recording runs and times 200 batches of 1,199 mock events per sample. It excludes setup, Stats reads, teardown, encoding and GUI work.

Linux x86-64, Rust 1.101.0 release, Luau CLI `658989e`, 21 measured samples. The mock export held 1,200 intervals in 7,443 bytes. The JSON comparison report used 1,371 bytes.

| Synthetic measurement | Median | Population standard deviation |
| --- | ---: | ---: |
| Mock signal, recording off | 44.632 ns | 17.328 ns |
| Mock signal, recording on | 126.499 ns | 31.913 ns |
| Difference within each pair | 74.127 ns | 33.515 ns |
| CLI comparison wall time including startup | 1.784 ms | 1.751 ms |
| CLI CPU time | 1.577 ms | 1.715 ms |
| CLI peak RSS | 2,660 KiB | 59.491 KiB |

These timings only cover the standalone Luau mock and Linux CLI. Studio interaction and device overhead remain untested. To check actual overhead, repeat a fixed route with the plugin disabled, installed and idle, then recording. Use Studio’s Script Profiler to inspect plugin calls and MicroProfiler to check frames around capture start and stop. Repeat on supported Studio platforms before adopting a gate.
