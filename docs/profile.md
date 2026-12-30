# Does your game feel smoother after a change?

Record one short action, save it as **Before**, then do the same thing again after one edit. Arbiter shows whether motion got smoother and whether any long pauses appeared. A faster frame rate can still come with worse pauses.

![Arbiter comparing frame rate and game updates on a common scale](playtest-comparison.png)

This is a **simulated Studio layout with synthetic data**. The illustrated FPS change tests the display, with no connection to an actual game or the edit below. The dashboard starts as a floating 780 × 500 window. Resize it or dock it. The chart stacks below the summary in narrow docks.

## Install locally

Choose the version you want. Both run locally. Neither needs Rust, an AI account or an API key.

* **Record and compare only.** Open [the recorder](../studio-plugin/ArbiterPlugin.server.luau), choose **Raw** and save it as **Arbiter.lua**. This version hides **Optimize** and **Game activity**.
* **Record, compare and review edits.** Use the full **Arbiter.lua** if you already have it. To build it yourself, open a terminal in the trusted repository folder and run the command below with Python 3.9 or newer. On Windows replace `python3` with `py -3`.

```sh
python3 studio-plugin/build.py --full --output ../Arbiter.lua
```

The file appears one folder above the repository. The command refuses to overwrite a file. If a previous copy exists, move it somewhere safe or choose another output name ending in `.lua`. Keep the output outside the game and any Rojo source folder.

1. Review the file and check that its name ends in `.lua` with no extra `.txt`. In Studio open **Plugins → Plugins Folder**. Keep that folder open, save your work and close Studio.
2. Put the single **Arbiter.lua** file directly in that folder. Move an old copy outside the folder before replacing it. Keep the file out of the game, Explorer and any Rojo source directory.
3. Reopen Studio and choose **Arbiter** on the Plugins toolbar. If the button is missing, check the file extension and local plugin settings. Use an up-to-date Studio build. Roblox documents the [single-script .lua format](https://github.com/Roblox/creator-docs/blob/main/content/en-us/reference/engine/classes/PluginDebugService.yaml#L175-L177) and [an alternative local install](https://create.roblox.com/docs/studio/plugins#save-plugin-script). Use a disposable blank place for that alternative.
4. Leave **Studio bridge** unpaired. The separate bridge requires a local app and can edit game scripts. It is unnecessary for comparing playtests.

## Try one change

![Three steps to start. Simulated layout of the bundled plugin.](playtest-start.png)

1. Start **Play** in a development copy. Wait for the scene to load. Press **Record playtest**. Do something repeatable, such as opening the shop, scrolling once and closing it.
2. Wait until **Cancel** changes to **Stop and review**. Finish your action and stop. The first update is skipped. Arbiter needs 100 updates and stops automatically at 1,200. Cancelling a retry keeps the last completed result in the current session. Pausing, closing the panel or stopping Play during recording cancels the measurement. You can also use a single server or Run context.
3. Choose **Save as Before** while still in Play. This saves one small summary in your local Studio plugin settings. It is shared across places. No script, player name, place identifier, raw capture or endpoint snapshot is in this setting.
4. Stop Play and make one change. Repeat the same test with the same device, view, graphics settings, warmup and duration. Select **Record again**. The panel compares the two results. It refuses a different [simulation context](https://create.roblox.com/docs/studio/testing-modes). It cannot tell if you changed places, hardware or actions.
5. Repeat several times. Keep the change only if timing improves consistently and the animation, controls, state and effects still behave correctly. Choose **Clear Before** before switching games or saving a different reference. If a save fails, close extra Studio windows and retry. Studio settings can race across open windows.

## What changed?

* **FPS** means frames per second. Higher values can make movement look smoother. **+** means the new reading went up and **−** means it went down. Run the same test several times before deciding. A change in one pair can be normal variation.
* **Time between updates** measures a different thing. Each bar is the longest wait in one of 24 consecutive groups of updates. Shorter bars mean less waiting. Orange is Before and blue is After. Both recordings use the same scale. Groups line up by progress through the update count, even if the recordings lasted different amounts of time.
* **95% took up to** means at least 95 in 100 game updates arrived within that time. A millisecond (ms) is one thousandth of a second. Look at **Longest wait** for a pause that this summary can hide. When client frame data is unavailable in either recording, the large numbers show these 95% times. Lower is better.
* **Mixed results** means the indicators disagree. A higher frame rate may have come with a longer pause or more missed goals. Check the tallest bars. The dashed line shows the selected goal. **Set goal to 60** compares against 16.67 ms, and 30 uses 33.34 ms. These buttons only change how slow updates are counted.
* If the result is worse, restore your saved source and test again. Check both runs in MicroProfiler to find the cause. To uninstall, clear the saved summary, close Studio, remove **Arbiter.lua** and discard the local exports.

## Check scripts and review one edit at a time

**Make a saved development copy first.** After saving Before, stop Play. Choose **Optimize** and **Check scripts**. To narrow the check, select an enabled LocalScript or client Script in Explorer and choose **Selected script**. The check runs locally and may require Studio script permissions. Use **Next** to cycle through up to 20 suggestions. Each shows why the change may help and what to test. If there is no match, nothing changes.

![Simulated review with original and proposed code](playtest-edit.png)

In the example, every new line copies the old text. Building a list of lines and joining them once can help a long menu open faster. A short label can take longer with the extra list. Check the longest menu for missing rows, spacing and order. Other supported edits build reversed lists without shifting every earlier item, avoid repeated searches for duplicate values, and stop at the first object when checking whether a folder is empty.

Sometimes a script builds an entire list of objects to ask whether one belongs to Workspace. Asking that object directly can save work, especially if the check runs repeatedly. See the [rule and its limits](hierarchy-membership.md). This rule cannot establish how often the code runs. Confirm the cost in Script Profiler.

1. Review the script name, line and full proposed change. Start with a working script using ordinary Roblox functions and unrestricted access to the object. If you are unsure, choose **Back** and ask the script owner. The recognizer cannot compile the entire game in Studio.
2. **Apply this edit** changes only the displayed block. The plugin rechecks the object, path, mode and exact editor contents before writing. If Studio refuses a permission or the source changed, check the current script and preview it again. Check Studio Script Analysis before playing.
3. Use **Record again** and check for any difference in behavior, animation, controls, object visibility and frame rate. Include removed, nested and reparented objects. Never keep a change based on a single result.
4. Use **Restore previous code** in Optimize for the last confirmed edit in this plugin session, or Studio Undo. Restore also checks that the source is unchanged. Closing Studio, switching sessions or applying another edit can discard the in-memory backup. Your saved copy is the durable fallback.

### Rebuild the single file

The [full build](#install-locally) includes five review rules in the order shown below and the Game activity sampler. To customize it, list one to eight trusted local rule files in review order and optionally add `--load`. These modules run with plugin permissions. Use only files you have reviewed. Custom selections cannot be mixed with `--full`.

For example, this build reviews only repeated text copying and omits the sampler.

```sh
python3 studio-plugin/build.py studio-plugin/TextWork.luau --output ../ArbiterText.lua
```

To verify the full kit, run these checks from the repository root after building it. The Python tests compare the generated file byte for byte with an explicit build. The last two commands need the [Luau CLI](https://github.com/luau-lang/luau) and exercise the plugin with a simulated Studio host.

```sh
python3 -B -m unittest discover -s tests -p test_studio_build.py
luau-compile -O2 --null ../Arbiter.lua
python3 benches/review.py studio-plugin/HierarchyMembership.luau studio-plugin/TextWork.luau studio-plugin/TableWork.luau studio-plugin/WorldWork.luau studio-plugin/UniqueWork.luau --load studio-plugin/PlaytestLoad.luau --luau luau
```

The full check asks Studio for BaseScript descendants once. Studio materializes that list. Arbiter then considers up to 512 entries and reads up to 4 MiB of accepted source (128 KiB per script). It yields between groups of scripts. It skips disabled or sandboxed targets, inaccessible source, unsupported code, and paths or lines that cannot fit in review. Select one script to bypass an early stop. No background scan runs.

## Game activity

If a recording includes these readings, choose **Game activity**. How long did physics steps take? Did the interface ask the engine to draw many things? Compare the same action with the menu closed and open. A draw call is a request to draw something. More requests can mean more work. The count alone cannot tell how long the GPU took. Confirm the cause in MicroProfiler.

![Simulated activity ranges in the current playtest](playtest-activity.png)

The [optional sampler](playtest-load.md) checks five client properties every 30 accepted updates. It keeps ranges for up to 40 checks and hides unavailable fields. It can miss a brief pause. Neither the saved Before nor the JSON export includes these ranges.

## Ask for an explanation

**Ask AI** works from a recording or an edit preview. Read the question and use **Select question** to copy it into any chat. A direct connection is optional. Pairing checks the code locally. Only **Send question** or **Share question** passes the question to the helper. The dashboard omits source, script paths, game names and player names. Questions about an untested edit leave out previous readings. Answers cannot apply edits.

![Simulated share screen after pairing a local MCP client](playtest-ai.png)

- For **Claude or Google Antigravity**, follow the [MCP setup](studio-mcp.md). Choose **In Claude or Antigravity** in the helper. Use **Choose settings file** if the optional setup module is installed, or **Copy MCP setup** to add the entry yourself. Restart the app. Ask your app to call `arbiter_pair_studio`. Paste its private code into **Ask AI → Connect**. Choose **Share question**, then ask the app to run `arbiter_read_question`. Read the answer in your app.
- For **answers in Studio**, use the [desktop helper](ai-helper.md). Choose **In Roblox Studio** if prompted. Choose Claude, OpenAI or an installed Ollama model. Keep API keys in the helper. Copy only the temporary code into Studio. Select **Send question** after reviewing the preview.
- Use a trusted device. The optional local address is `127.0.0.1:49123`. Providers may charge and retain shared text. Keep the code private. Disconnect in Studio and close the helper or ask your app to run `arbiter_disconnect`. No AI tool is needed for comparisons or edits.

## Optional CLI export

Use **Export data** after a completed run. Copy the selected JSON before leaving Play or starting a new recording. Save it in a UTF-8 file. Repeat for the other run. These files can also be checked automatically.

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
- A client recording attempts to sample [Stats.FrameTime](https://create.roblox.com/docs/reference/engine/classes/Stats#FrameTime), the duration of the most recent rendered frame, once per accepted update. The FPS estimate is one divided by the mean sampled duration in seconds. Updates can sample a frame twice or miss a frame. Only a complete series of valid readings enables FPS. Server, Run and unsupported hosts show update timing. The CLI also reports the unrounded signed difference when both recordings have samples.
- Percentiles use the nearest rank, rounded up. The default 16.67 ms budget approximates 60 Hz. A 33.34 ms budget approximates 30 Hz. These targets do not emulate mobile hardware. The report counts intervals strictly above the budget and above twice that budget. The first longest interval has a one-based position and offset from capture start.
- [Stats](https://create.roblox.com/docs/reference/engine/classes/Stats) snapshots at start and finish are optional. Memory is the OS-reported session total in MB. Instance count includes objects outside the visible scene. DataReceiveKbps and DataSendKbps are the engine’s approximate aggregate readings at those points. These two samples cannot establish a leak, sustained bandwidth, or cost per player.
- A missed budget tells you where to investigate. Repeat the action in [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler) and inspect slow frames for task, rendering and physics work. For sampled script CPU and call sites, record a separate [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler) session. Neither export is an Arbiter Heartbeat file. Confirm client results on the intended hardware.
- The comparison rejects different Studio contexts. It cannot verify game identity, device or workload. A change in p95 for one pair is an observation. Establish a local noise range before using it to gate releases.

## CI and file format

Both limits are opt-in. `--fail-on-budget` checks current p95. `--max-p95-increase-ms` requires `--baseline` and checks the signed current minus baseline p95 in milliseconds. An equal value passes. Use both flags to require both checks. The CLI always emits the requested report for completed checks. Exit 0 means no requested limit failed, 1 means a limit failed, and 2 means an argument, input or output error. For automation, parse `--format json` and retain only trusted, reviewed baselines.

Each file is limited to 64 KiB. The schema is `arbiter.heartbeat.v1`, context is `client`, `server` or `run`, and `frames_us` holds 100–1,200 positive integer intervals up to 600 seconds each. The optional client-only `render_sum_us` is the sum of the rounded frame samples, with the same count and duration bounds. Older readers that reject extra fields need an upgrade. Optional `start` and `finish` objects contain `memory_mb`, `instances`, `data_receive_kbps` and `data_send_kbps`. Unknown fields, negative metrics and unsupported versions fail. [Example input](../examples/heartbeat-before.json).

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

The harness loads the actual plugin into a mock host. It also exercises fake AI responses for all four connection modes, disconnection, expired sessions, duplicate sends and delayed replies. It checks single-sample and mixed comparisons, both budget settings, local settings round trips, malformed data, read and write failures, offline startup with an old token and stale bridge responses. It exercises opt-in, interruption, stale callbacks, missing metrics, failure to encode, automatic stop and teardown. It passes a synthetic full-size export through the Rust reader twice per process. One warmup is discarded. The callback comparison alternates the order of idle and recording runs and times 200 batches of 1,199 mock events per sample. The measured loop includes a mocked client frame-time property read. It excludes setup, native engine calls, teardown, encoding and GUI work.

Linux x86-64, Rust 1.101.0 release, Luau CLI `658989e`, 21 measured samples. The mock export held 1,200 intervals in 7,468 bytes. The JSON comparison report used 1,449 bytes.

| Synthetic measurement | Median | Population standard deviation |
| --- | ---: | ---: |
| Mock signal, recording off | 39.862 ns | 3.114 ns |
| Mock signal, recording on | 168.534 ns | 24.316 ns |
| Difference within each pair | 127.792 ns | 24.062 ns |
| CLI comparison wall time including startup | 1.437 ms | 0.345 ms |
| CLI CPU time | 1.259 ms | 0.270 ms |
| CLI peak RSS | 2,584 KiB | 47.016 KiB |

These timings only cover the standalone Luau mock and Linux CLI. Studio interaction and device overhead remain untested. To check actual overhead, repeat a fixed route with the plugin disabled, installed and idle, then recording. Use Studio’s Script Profiler to inspect plugin calls and MicroProfiler to check frames around capture start and stop. Repeat on supported Studio platforms before adopting a gate.
